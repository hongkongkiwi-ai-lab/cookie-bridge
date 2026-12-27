//! Unified outbound proxy configuration for CLI, stdio MCP, and Streamable HTTP MCP.
//!
//! Precedence:
//! 1. Explicit CLI flags (`--proxy`, `--no-proxy`) - override all proxy env vars.
//!    When both a CLI flag and any proxy env var are set, a redacted warning is printed
//!    to `stderr` (never `stdout`, preserving MCP stdio JSON-RPC framing).
//! 2. `MCP_PROXY` (routes all schemes)
//! 3. Standard environment variables: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//!    `SOCKS_PROXY`, and `NO_PROXY` (uppercase checked before lowercase).
//!
//! Supported schemes: `http://`, `https://`, `socks5://`, `socks5h://`, `socks4://`, `socks4a://`
//! (with optional `user:pass@host:port` credentials).
//!
//! Local loopback CDP and Diting endpoints (`127.0.0.1` / `localhost`) always connect directly
//! via `.no_proxy()` in `cdp.rs` and `diting.rs`, so configuring an outbound proxy never breaks
//! local browser or Diting communication.
//!
//! Credentials are always redacted before logging or returning errors.

use std::sync::OnceLock;

const PROXY_ENV_VARS: &[&str] = &[
    "MCP_PROXY",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "SOCKS_PROXY",
    "socks_proxy",
];

const NO_PROXY_ENV_VARS: &[&str] = &["NO_PROXY", "no_proxy"];

#[derive(Debug, Default, Clone)]
struct CliProxyOverrides {
    proxy: Option<String>,
    no_proxy: Option<String>,
}

static CLI_OVERRIDES: OnceLock<CliProxyOverrides> = OnceLock::new();

/// Register process-wide CLI proxy overrides (`--proxy` / `--no-proxy`).
///
/// If both a CLI flag and corresponding environment variable(s) are set, prints a redacted
/// warning to `stderr` listing the overridden env var names (never printing credentials).
pub fn set_cli_overrides(proxy: Option<String>, no_proxy: Option<String>) {
    let proxy = normalize_opt(proxy);
    let no_proxy = normalize_opt(no_proxy);

    if let Some(warning) = detect_override_warning(proxy.as_deref(), no_proxy.as_deref(), |key| {
        std::env::var(key).ok()
    }) {
        eprintln!("{warning}");
    }

    let _ = CLI_OVERRIDES.set(CliProxyOverrides { proxy, no_proxy });
}

fn cli_overrides() -> CliProxyOverrides {
    CLI_OVERRIDES.get().cloned().unwrap_or_default()
}

fn normalize_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn normalize_opt_ref(val: Option<&str>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn env_first<F>(keys: &[&str], lookup: &F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for key in keys {
        if let Some(val) = normalize_opt(lookup(key)) {
            return Some(val);
        }
    }
    None
}

/// Return a human-readable warning message if CLI flags override one or more
/// set proxy environment variables. Credentials are redacted in the message.
pub fn detect_override_warning<F>(
    cli_proxy: Option<&str>,
    cli_no_proxy: Option<&str>,
    lookup: F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut warnings = Vec::new();

    if let Some(proxy_url) = normalize_opt_ref(cli_proxy) {
        let active_env: Vec<&str> = PROXY_ENV_VARS
            .iter()
            .copied()
            .filter(|k| normalize_opt(lookup(k)).is_some())
            .collect();
        if !active_env.is_empty() {
            warnings.push(format!(
                "warning: --proxy ({}) overrides proxy environment variable(s): {}",
                redact_proxy_url(&proxy_url),
                active_env.join(", ")
            ));
        }
    }

    if normalize_opt_ref(cli_no_proxy).is_some() {
        let active_no_proxy: Vec<&str> = NO_PROXY_ENV_VARS
            .iter()
            .copied()
            .filter(|k| normalize_opt(lookup(k)).is_some())
            .collect();
        if !active_no_proxy.is_empty() {
            warnings.push(format!(
                "warning: --no-proxy overrides environment variable(s): {}",
                active_no_proxy.join(", ")
            ));
        }
    }

    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("\n"))
    }
}

/// Redact `user:pass@` credentials from a proxy URL before logging or returning errors.
pub fn redact_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(authority_end);
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        format!("{scheme}://***@{host_port}{suffix}")
    } else {
        trimmed.to_string()
    }
}

/// Resolved proxy configuration for outbound HTTP requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Explicit single proxy (`--proxy` or `MCP_PROXY`) that overrides all schemes.
    pub explicit_all: Option<String>,
    /// `HTTP_PROXY` / `http_proxy`.
    pub http_proxy: Option<String>,
    /// `HTTPS_PROXY` / `https_proxy`.
    pub https_proxy: Option<String>,
    /// `ALL_PROXY` / `all_proxy`.
    pub all_proxy: Option<String>,
    /// `SOCKS_PROXY` / `socks_proxy`.
    pub socks_proxy: Option<String>,
    /// `NO_PROXY` / `no_proxy` or `--no-proxy`.
    pub no_proxy: Option<String>,
    /// Opt-in insecure TLS flag (`MCP_PROXY_INSECURE=1|true|yes`) for MITM proxies.
    pub insecure_tls: bool,
}

impl ProxyConfig {
    /// Load proxy configuration from CLI overrides + environment variables.
    pub fn from_env() -> Self {
        let overrides = cli_overrides();
        Self::from_sources(
            overrides.proxy.as_deref(),
            overrides.no_proxy.as_deref(),
            |key| std::env::var(key).ok(),
        )
    }

    /// Deterministic constructor for unit tests and custom env lookups.
    pub fn from_sources<F>(cli_proxy: Option<&str>, cli_no_proxy: Option<&str>, lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let cli_proxy = normalize_opt_ref(cli_proxy);
        let cli_no_proxy = normalize_opt_ref(cli_no_proxy);
        let no_proxy = cli_no_proxy.or_else(|| env_first(NO_PROXY_ENV_VARS, &lookup));
        let insecure_tls = env_first(&["MCP_PROXY_INSECURE"], &lookup)
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        if let Some(explicit) = cli_proxy {
            return Self {
                explicit_all: Some(explicit),
                http_proxy: None,
                https_proxy: None,
                all_proxy: None,
                socks_proxy: None,
                no_proxy,
                insecure_tls,
            };
        }

        if let Some(mcp_proxy) = env_first(&["MCP_PROXY"], &lookup) {
            return Self {
                explicit_all: Some(mcp_proxy),
                http_proxy: None,
                https_proxy: None,
                all_proxy: None,
                socks_proxy: None,
                no_proxy,
                insecure_tls,
            };
        }

        Self {
            explicit_all: None,
            http_proxy: env_first(&["HTTP_PROXY", "http_proxy"], &lookup),
            https_proxy: env_first(&["HTTPS_PROXY", "https_proxy"], &lookup),
            all_proxy: env_first(&["ALL_PROXY", "all_proxy"], &lookup),
            socks_proxy: env_first(&["SOCKS_PROXY", "socks_proxy"], &lookup),
            no_proxy,
            insecure_tls,
        }
    }

    /// Apply this proxy configuration to a `reqwest::ClientBuilder`.
    pub fn apply(
        &self,
        mut builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder, String> {
        // Disable reqwest's implicit env reader so our precedence rules
        // (CLI > MCP_PROXY > HTTP/HTTPS/ALL/SOCKS_PROXY) are authoritative.
        builder = builder.no_proxy();

        let no_proxy = self
            .no_proxy
            .as_deref()
            .and_then(reqwest::NoProxy::from_string);

        if let Some(url) = &self.explicit_all {
            let mut proxy = reqwest::Proxy::all(url)
                .map_err(|e| format!("invalid proxy ({}): {e}", redact_proxy_url(url)))?;
            if let Some(np) = no_proxy.clone() {
                proxy = proxy.no_proxy(Some(np));
            }
            builder = builder.proxy(proxy);
        } else {
            if let Some(url) = &self.https_proxy {
                let mut proxy = reqwest::Proxy::https(url)
                    .map_err(|e| format!("invalid HTTPS_PROXY ({}): {e}", redact_proxy_url(url)))?;
                if let Some(np) = no_proxy.clone() {
                    proxy = proxy.no_proxy(Some(np));
                }
                builder = builder.proxy(proxy);
            }
            if let Some(url) = &self.http_proxy {
                let mut proxy = reqwest::Proxy::http(url)
                    .map_err(|e| format!("invalid HTTP_PROXY ({}): {e}", redact_proxy_url(url)))?;
                if let Some(np) = no_proxy.clone() {
                    proxy = proxy.no_proxy(Some(np));
                }
                builder = builder.proxy(proxy);
            }
            if let Some(url) = self.all_proxy.as_ref().or(self.socks_proxy.as_ref()) {
                let mut proxy = reqwest::Proxy::all(url).map_err(|e| {
                    format!("invalid ALL/SOCKS_PROXY ({}): {e}", redact_proxy_url(url))
                })?;
                if let Some(np) = no_proxy.clone() {
                    proxy = proxy.no_proxy(Some(np));
                }
                builder = builder.proxy(proxy);
            }
        }

        if self.insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }

        Ok(builder)
    }
}

/// Apply the active process proxy configuration (CLI overrides + env vars) to a
/// `reqwest::ClientBuilder`.
pub fn apply_proxy(builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder, String> {
    ProxyConfig::from_env().apply(builder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn redacts_credentials_in_proxy_urls() {
        assert_eq!(
            redact_proxy_url("http://alice:s3cr3t@proxy.example:8080"),
            "http://***@proxy.example:8080"
        );
        assert_eq!(
            redact_proxy_url("socks5h://user:pass@127.0.0.1:1080"),
            "socks5h://***@127.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_url("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn cli_proxy_overrides_all_env_vars_and_emits_warning() {
        let env = env_map(&[
            ("HTTPS_PROXY", "http://env-user:env-pass@env-proxy:8080"),
            ("SOCKS_PROXY", "socks5h://127.0.0.1:1080"),
            ("NO_PROXY", "localhost"),
        ]);
        let cfg = ProxyConfig::from_sources(
            Some("socks5h://cli-user:cli-pass@127.0.0.1:9050"),
            Some("127.0.0.1,localhost"),
            |k| env.get(k).cloned(),
        );
        assert_eq!(
            cfg.explicit_all.as_deref(),
            Some("socks5h://cli-user:cli-pass@127.0.0.1:9050")
        );
        assert!(cfg.http_proxy.is_none());
        assert!(cfg.https_proxy.is_none());
        assert!(cfg.socks_proxy.is_none());
        assert_eq!(cfg.no_proxy.as_deref(), Some("127.0.0.1,localhost"));

        let warning = detect_override_warning(
            Some("socks5h://cli-user:cli-pass@127.0.0.1:9050"),
            Some("127.0.0.1,localhost"),
            |k| env.get(k).cloned(),
        )
        .expect("expected override warning");
        assert!(warning.contains("HTTPS_PROXY"));
        assert!(warning.contains("SOCKS_PROXY"));
        assert!(warning.contains("NO_PROXY"));
        assert!(warning.contains("socks5h://***@127.0.0.1:9050"));
        assert!(!warning.contains("cli-pass"));
        assert!(!warning.contains("env-pass"));
    }

    #[test]
    fn no_warning_when_only_cli_or_only_env_is_set() {
        let empty = env_map(&[]);
        assert!(
            detect_override_warning(Some("http://127.0.0.1:8080"), None, |k| empty
                .get(k)
                .cloned())
            .is_none()
        );

        let env = env_map(&[("HTTP_PROXY", "http://127.0.0.1:8080")]);
        assert!(detect_override_warning(None, None, |k| env.get(k).cloned()).is_none());
    }

    #[test]
    fn reads_socks_proxy_and_case_insensitive_env_vars() {
        let env = env_map(&[
            ("http_proxy", "http://127.0.0.1:8081"),
            ("socks_proxy", "socks5h://127.0.0.1:1080"),
            ("no_proxy", "localhost,.internal"),
        ]);
        let cfg = ProxyConfig::from_sources(None, None, |k| env.get(k).cloned());
        assert_eq!(cfg.http_proxy.as_deref(), Some("http://127.0.0.1:8081"));
        assert_eq!(cfg.socks_proxy.as_deref(), Some("socks5h://127.0.0.1:1080"));
        assert_eq!(cfg.no_proxy.as_deref(), Some("localhost,.internal"));
        assert!(cfg.apply(reqwest::Client::builder()).is_ok());
    }

    #[tokio::test]
    async fn routes_http_request_through_configured_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied";
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let cfg = ProxyConfig {
            explicit_all: Some(format!("http://{addr}")),
            ..Default::default()
        };
        let client = cfg
            .apply(reqwest::Client::builder())
            .unwrap()
            .build()
            .unwrap();
        let body = client
            .get("http://example.test/hello")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let captured = server.await.unwrap();

        assert_eq!(body, "proxied");
        assert!(
            captured.starts_with("GET http://example.test/hello HTTP/1.1"),
            "expected proxy request line, got: {captured}"
        );
    }
}
