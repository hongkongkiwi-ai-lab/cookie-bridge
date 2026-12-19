//! Minimal Diting HTTP client for session creation and cookie verification.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;

use crate::cookie::CdpCookie;

#[derive(Debug, Clone)]
pub struct DitingClient {
    base: String,
    http: Client,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Health {
    pub status: String,
    pub version: Option<String>,
    pub engine: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub session_id: String,
    pub url: String,
    pub cookie_count: usize,
    pub verified_count: usize,
    pub missing: Vec<String>,
}

impl DitingClient {
    pub fn new(base: &str) -> Result<Self> {
        let base = normalize_base(base)?;
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .context("building Diting HTTP client")?;
        Ok(Self { base, http })
    }

    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    pub async fn health(&self) -> Result<Health> {
        let response = self
            .http
            .get(format!("{}/health", self.base))
            .send()
            .await
            .with_context(|| format!("Diting is not answering at {}", self.base))?;
        if !response.status().is_success() {
            bail!("Diting /health returned {}", response.status());
        }
        response.json().await.context("parsing Diting /health")
    }

    /// Create a session with cookies injected before navigation.
    pub async fn create_session(
        &self,
        landing_url: &str,
        cookies: &[CdpCookie],
    ) -> Result<SyncOutcome> {
        if cookies.is_empty() {
            bail!("no cookies to import");
        }
        let payload = json!({
            "url": landing_url,
            "keepalive": true,
            "cookies": cookies.iter().map(crate::cookie::diting_cookie).collect::<Vec<_>>(),
        });
        let response = self
            .http
            .post(format!("{}/session/create", self.base))
            .json(&payload)
            .send()
            .await
            .context("calling Diting POST /session/create")?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("Diting /session/create returned {status}");
        }
        let created: CreatedSession =
            serde_json::from_str(&body).context("parsing Diting /session/create response")?;

        let (verified_count, missing) = self.verify(&created.session_id, cookies).await?;
        Ok(SyncOutcome {
            session_id: created.session_id,
            url: created.url.unwrap_or_else(|| landing_url.to_string()),
            cookie_count: cookies.len(),
            verified_count,
            missing,
        })
    }

    async fn verify(
        &self,
        session_id: &str,
        cookies: &[CdpCookie],
    ) -> Result<(usize, Vec<String>)> {
        let url = format!(
            "{}/session/{}/cookies?meta=true",
            self.base,
            url_escape(session_id)
        );
        let response = self
            .http
            .get(url)
            .send()
            .await
            .context("verifying Diting session cookies")?;
        if !response.status().is_success() {
            // A successful create is still useful even if the metadata route is
            // unavailable in an older Diting build.
            tracing::warn!("Diting cookie verification returned {}", response.status());
            return Ok((0, Vec::new()));
        }
        let meta: CookiesMeta = response
            .json()
            .await
            .context("parsing Diting cookie metadata")?;
        let present: std::collections::HashSet<&str> = meta
            .cookies
            .iter()
            .map(|cookie| cookie.name.as_str())
            .collect();
        let missing = cookies
            .iter()
            .filter(|cookie| !present.contains(cookie.name.as_str()))
            .map(|cookie| cookie.name.clone())
            .collect::<Vec<_>>();
        Ok((cookies.len() - missing.len(), missing))
    }
}

#[derive(Debug, Deserialize)]
struct CreatedSession {
    session_id: String,
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CookiesMeta {
    #[serde(default)]
    cookies: Vec<CookieMeta>,
}

#[derive(Debug, Deserialize)]
struct CookieMeta {
    name: String,
}

fn url_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Parse a Diting URL and return a normalised base. Used by tests and callers.
pub fn normalize_base(value: &str) -> Result<String> {
    let parsed = crate::domain::local_endpoint(value, &["http", "https"])?;
    if parsed.query().is_some() {
        bail!("unexpected query in Diting URL");
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_is_trimmed_and_validated() {
        assert_eq!(
            normalize_base("http://127.0.0.1:8089/").unwrap(),
            "http://127.0.0.1:8089"
        );
        assert!(normalize_base("ftp://example.com").is_err());
        assert!(DitingClient::new("https://example.com").is_err());
    }

    #[test]
    fn escape_is_path_safe() {
        assert_eq!(url_escape("s_1"), "s_1");
        assert_eq!(url_escape("a/b"), "a%2Fb");
    }
}
