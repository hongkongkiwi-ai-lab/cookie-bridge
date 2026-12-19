//! MCP stdio server exposing the sync engine to agent clients.

use anyhow::{Result, ensure};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::transport::stdio;
use rmcp::{ErrorData, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use std::path::PathBuf;

use crate::browser::{self, Family};
use crate::cdp;
use crate::config::Settings;
use crate::diting::DitingClient;
use crate::domain::is_blocked;
use crate::embedded;
use crate::firefox;
use crate::profile;
use crate::safari;
use crate::sync::{self, SyncRequest};

#[derive(Debug, Clone)]
pub struct CookieBridgeServer {
    settings: Settings,
    scope: Option<Scope>,
    dry_run: bool,
    profile: Option<PathBuf>,
    chromium: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct Scope {
    domain: String,
    from: String,
    to: String,
}

impl Scope {
    fn enforce(&self, args: &mut SyncCookiesArgs) -> Result<(), ErrorData> {
        if args.domain.trim().trim_matches('.').to_ascii_lowercase() != self.domain
            || args.from.as_ref().is_some_and(|v| v != &self.from)
            || args.to.as_ref().is_some_and(|v| v != &self.to)
            || args.url.is_some()
            || args.source_cdp.is_some()
            || args.target_cdp.is_some()
            || args.cdp_target.is_some()
        {
            return Err(ErrorData::invalid_params(
                "sync outside MCP launch scope",
                None,
            ));
        }
        args.domain.clone_from(&self.domain);
        args.from = Some(self.from.clone());
        args.to = Some(self.to.clone());
        Ok(())
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SyncCookiesArgs {
    #[schemars(
        description = "Domain to sync, e.g. github.com or mail.google.com. Do not include a scheme or path."
    )]
    domain: String,
    #[schemars(
        description = "Optional landing URL; defaults to https://<domain>/ (http for IPv4)."
    )]
    url: Option<String>,
    #[schemars(
        description = "Only list the cookie names/count and do not create a Diting session."
    )]
    dry_run: Option<bool>,
    #[schemars(
        description = "Source browser id or profile path, e.g. chrome, edge, arc, firefox. Defaults to the first detected browser."
    )]
    from: Option<String>,
    #[schemars(
        description = "Target: diting (default), cdp for a live app target, or a Chromium-family browser id such as edge, brave or atlas. Profile targets require write_profile=true and a closed browser."
    )]
    to: Option<String>,
    #[schemars(description = "Required to confirm writing into an existing browser profile.")]
    write_profile: Option<bool>,
    #[schemars(
        description = "Source DevTools URL for a running app (or from=cdp), e.g. http://127.0.0.1:9222."
    )]
    source_cdp: Option<String>,
    #[schemars(
        description = "Target DevTools URL for a running app (or to=cdp), e.g. http://127.0.0.1:9223."
    )]
    target_cdp: Option<String>,
    #[schemars(
        description = "Live target id, title or URL substring; call list_targets with cdp_url first."
    )]
    cdp_target: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ListTargetsArgs {
    #[schemars(
        description = "Filter the built-in app inventory by name or ID, e.g. t3. Omit with cdp_url."
    )]
    app: Option<String>,
    #[schemars(
        description = "Optional running app DevTools URL to list live page targets instead of known built-in apps."
    )]
    cdp_url: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ListDomainsArgs {
    #[schemars(
        description = "Source browser id or profile path, e.g. chrome, edge, arc, firefox."
    )]
    from: Option<String>,
    #[schemars(description = "Include domains that are on the blocklist, marked as blocked.")]
    include_blocked: Option<bool>,
}

#[tool_router]
impl CookieBridgeServer {
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            scope: None,
            dry_run: false,
            profile: None,
            chromium: None,
        }
    }

    pub fn scoped(mut self, domain: &str, from: String, to: String) -> Result<Self> {
        let host = domain.trim().trim_matches('.').to_ascii_lowercase();
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                && !host.contains("..")
                && url::Host::parse(&host)?.to_string() == host,
            "expected a single ASCII hostname"
        );
        ensure!(
            !is_blocked(&host, &self.settings.blocked_domains),
            "domain blocked by policy"
        );
        for selector in [&from, &to] {
            ensure!(
                !selector.trim().is_empty() && !selector.trim().eq_ignore_ascii_case("cdp"),
                "scoped MCP requires explicit non-CDP selectors"
            );
        }
        self.scope = Some(Scope {
            domain: host,
            from,
            to,
        });
        Ok(self)
    }

    #[tool(
        description = "Copy cookies for one domain from one browser into a Diting session, another Chromium profile, or a live CDP target (built-in app browsers such as T3 Code, Codex, Antigravity, Cursor). Only the named domain and its parent-domain cookies are exported. 1Password and related domains are always blocked. Cookie values are never returned."
    )]
    async fn sync_cookies(
        &self,
        Parameters(args): Parameters<SyncCookiesArgs>,
    ) -> Result<String, ErrorData> {
        let request = self.sync_request(args)?;
        let results = sync::run(&self.settings, request)
            .await
            .map_err(mcp_error)?;
        serde_json::to_string_pretty(&results).map_err(mcp_error)
    }

    #[tool(
        description = "Check detected browsers, built-in app targets, the blocklist, and whether Diting is reachable. Use this before syncing cookies."
    )]
    async fn check_status(&self) -> Result<String, ErrorData> {
        let diting = DitingClient::new(&self.settings.diting_url).map_err(mcp_error)?;
        let health = diting.health().await;
        let detected = browser::detect_all();
        let payload = json!({
            "diting": {
                "url": self.settings.diting_url,
                "reachable": health.is_ok(),
                "status": health.as_ref().ok().map(|h| &h.status),
                "version": health.as_ref().ok().and_then(|h| h.version.as_deref()),
                "engine": health.as_ref().ok().and_then(|h| h.engine.as_deref()),
                "error": health.err().map(|e| format!("{e:#}")),
            },
            "browsers": detected,
            "blocked_domains": self.settings.blocked_domains,
            "security": "Cookies are bearer credentials. Only sync sites you trust this agent to drive. 1Password is always blocked. Browser targets require a closed browser and write_profile=true.",
        });
        serde_json::to_string_pretty(&payload).map_err(mcp_error)
    }

    #[tool(
        description = "Review built-in app browsers (T3 Code, Codex, Antigravity, Cursor, Windsurf, PandaCode) and their partitions. With cdp_url, list live page targets at a running app's DevTools endpoint."
    )]
    async fn list_targets(
        &self,
        Parameters(args): Parameters<ListTargetsArgs>,
    ) -> Result<String, ErrorData> {
        if self.scope.is_some() && args.cdp_url.is_some() {
            return Err(ErrorData::invalid_params(
                "live targets disabled by MCP launch scope",
                None,
            ));
        }
        if let Some(base) = args.cdp_url {
            if args.app.is_some() {
                return Err(ErrorData::invalid_params(
                    "app and cdp_url are mutually exclusive",
                    None,
                ));
            }
            let targets = cdp::live_targets(&base).await.map_err(mcp_error)?;
            return serde_json::to_string_pretty(&json!({
                "cdp_url": base,
                "targets": targets,
            }))
            .map_err(mcp_error);
        }
        serde_json::to_string_pretty(&embedded::matching(args.app.as_deref())).map_err(mcp_error)
    }

    #[tool(
        description = "List detected browsers and whether each is available as a cookie source or a profile target."
    )]
    async fn list_browsers(&self) -> Result<String, ErrorData> {
        serde_json::to_string_pretty(&browser::detect_all()).map_err(mcp_error)
    }

    #[tool(
        description = "List cookie domains and counts from a browser profile without decrypting values. Domains on the blocklist are marked. This reveals browsing destinations to the caller."
    )]
    async fn list_cookie_domains(
        &self,
        Parameters(args): Parameters<ListDomainsArgs>,
    ) -> Result<String, ErrorData> {
        if self.scope.is_some() {
            return Err(ErrorData::invalid_params(
                "domain listing disabled by MCP launch scope",
                None,
            ));
        }
        let include_blocked = args.include_blocked.unwrap_or(false);
        let source = browser::resolve(args.from.as_deref(), None, None).map_err(mcp_error)?;
        let profile_path = source
            .profile
            .as_deref()
            .ok_or_else(|| mcp_error("source browser has no profile"))?;
        let domains = match source.family {
            Family::Chromium => profile::list_domains(profile_path, &self.settings.blocked_domains),
            Family::Firefox => firefox::list_domains(profile_path, &self.settings.blocked_domains),
            Family::Safari => safari::list_domains(profile_path, &self.settings.blocked_domains),
        }
        .map_err(mcp_error)?;
        let filtered: Vec<_> = domains
            .into_iter()
            .filter(|domain| include_blocked || !domain.blocked)
            .collect();
        serde_json::to_string_pretty(&json!({
            "source": source.name,
            "profile": profile_path,
            "domains": filtered,
        }))
        .map_err(mcp_error)
    }
}

#[allow(clippy::unused_async_trait_impl)]
#[tool_handler]
impl ServerHandler for CookieBridgeServer {
    fn get_info(&self) -> ServerConfig {
        let mut instructions = if let Some(scope) = &self.scope {
            format!(
                "Only sync {} with the launch-time source and destination. Omit from, to, url and CDP options. Domain and live tab listings are disabled. Never sync without explicit user authorization.",
                scope.domain
            )
        } else {
            "Move browser logins for one named domain. Never sync a site the user did not explicitly name. Browser profile writes require write_profile=true and a closed browser.".to_owned()
        };
        if self.dry_run {
            instructions.push_str(" All syncs are dry runs.");
        }
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(instructions)
    }
}

pub async fn serve(settings: Settings) -> Result<()> {
    CookieBridgeServer::new(settings)
        .serve_stdio(false, None, None)
        .await
}

impl CookieBridgeServer {
    fn sync_request(&self, mut args: SyncCookiesArgs) -> Result<SyncRequest, ErrorData> {
        if let Some(scope) = &self.scope {
            scope.enforce(&mut args)?;
        }
        Ok(SyncRequest {
            source_profile: self.profile.clone(),
            source_binary: self.chromium.clone(),
            domains: vec![args.domain],
            url: args.url,
            dry_run: self.dry_run || args.dry_run.unwrap_or(false),
            from: args.from,
            to: args.to,
            write_profile: args.write_profile.unwrap_or(false),
            source_cdp: args.source_cdp,
            target_cdp: args.target_cdp,
            cdp_target: args.cdp_target,
            ..SyncRequest::default()
        })
    }

    pub async fn serve_stdio(
        mut self,
        dry_run: bool,
        profile: Option<PathBuf>,
        chromium: Option<PathBuf>,
    ) -> Result<()> {
        self.dry_run = dry_run;
        self.profile = profile;
        self.chromium = chromium;
        let service = self.serve(stdio()).await?;
        tracing::info!("cookie-bridge MCP server listening on stdio");
        service.waiting().await?;
        Ok(())
    }
}

fn mcp_error(error: impl std::fmt::Display) -> ErrorData {
    ErrorData::internal_error(error.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Overrides};

    fn server() -> CookieBridgeServer {
        CookieBridgeServer::new(Config::default().resolve(&Overrides::default()).unwrap())
            .scoped("Example.COM", "chrome".into(), "diting".into())
            .unwrap()
    }

    #[test]
    fn launch_choices_override_defaults_and_force_preview() {
        let mut server = server();
        server.dry_run = true;
        server.profile = Some("test-profile".into());
        server.chromium = Some("test-binary".into());
        let args =
            serde_json::from_value(json!({"domain":"example.com.", "dry_run":false})).unwrap();
        let request = server.sync_request(args).unwrap();
        assert_eq!(request.domains, ["example.com"]);
        assert_eq!(request.from.as_deref(), Some("chrome"));
        assert_eq!(request.to.as_deref(), Some("diting"));
        assert_eq!(request.source_profile, server.profile);
        assert_eq!(request.source_binary, server.chromium);
        assert!(request.dry_run);
    }

    #[test]
    fn rejects_out_of_scope_calls() {
        let server = server();
        for (key, value) in [
            ("domain", "sub.example.com"),
            ("domain", "other.test"),
            ("from", "/another/profile"),
            ("to", "edge"),
            ("url", "https://sub.example.com/"),
            ("source_cdp", "endpoint"),
            ("target_cdp", "endpoint"),
            ("cdp_target", "tab"),
        ] {
            let mut args = json!({"domain":"example.com"});
            args[key] = json!(value);
            assert!(
                server
                    .sync_request(serde_json::from_value(args).unwrap())
                    .is_err(),
                "{key}"
            );
        }
    }

    #[tokio::test]
    async fn scoped_inventory_rejects_history_and_live_tabs() {
        let server = server();
        let domains = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            server
                .list_cookie_domains(Parameters(domains))
                .await
                .unwrap_err()
                .code
                .0,
            -32602
        );
        let targets = serde_json::from_value(json!({"cdp_url":"invalid"})).unwrap();
        assert_eq!(
            server
                .list_targets(Parameters(targets))
                .await
                .unwrap_err()
                .code
                .0,
            -32602
        );
    }
}
