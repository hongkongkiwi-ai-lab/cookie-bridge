//! Chromium cookie records and conversion to Diting's session payload.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::domain::{cookie_domain_matches, is_blocked};

/// A cookie object as returned by CDP `Network.getCookies`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default)]
    pub expires: f64,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub session: bool,
    #[serde(default)]
    pub same_site: String,
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub source_scheme: String,
    #[serde(default)]
    pub source_port: i64,
}

fn default_path() -> String {
    "/".to_string()
}

/// Select cookies that a browser would send to `requested`, minus blocked
/// domains, preserving first-seen order and de-duplicating by name/path/domain.
#[must_use]
pub fn select_cookies(
    cookies: Vec<CdpCookie>,
    requested: &str,
    blocked: &[String],
) -> Vec<CdpCookie> {
    let mut seen = HashSet::new();
    cookies
        .into_iter()
        .filter(|cookie| cookie_domain_matches(&cookie.domain, requested))
        .filter(|cookie| !is_blocked(&cookie.domain, blocked))
        .filter(|cookie| {
            let key = (
                cookie.domain.to_ascii_lowercase(),
                cookie.path.clone(),
                cookie.name.clone(),
            );
            seen.insert(key)
        })
        .collect()
}

/// Build the JSON object Diting accepts in `POST /session/create`'s `cookies`.
///
/// Host-only cookies omit `domain` so Diting anchors them at the landing URL's
/// host. Domain cookies keep their leading dot, which Diting treats as a
/// `Domain=` attribute. Diting currently ignores expiry, so these are session
/// cookies inside the Diting session.
#[must_use]
pub fn diting_cookie(cookie: &CdpCookie) -> Value {
    let mut out = json!({
        "name": cookie.name,
        "value": cookie.value,
        "path": if cookie.path.is_empty() { "/" } else { &cookie.path },
        "secure": cookie.secure,
        "httpOnly": cookie.http_only,
    });
    if cookie.domain.starts_with('.') {
        out["domain"] = Value::String(cookie.domain.clone());
    }
    if !cookie.same_site.is_empty() && cookie.same_site != "Unspecified" {
        out["sameSite"] = Value::String(cookie.same_site.clone());
    }
    out
}

/// Values are intentionally not part of the summary.
#[must_use]
pub fn cookie_names(cookies: &[CdpCookie]) -> Vec<String> {
    cookies.iter().map(|cookie| cookie.name.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie(domain: &str, name: &str, value: &str) -> CdpCookie {
        CdpCookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: domain.to_string(),
            path: "/".to_string(),
            expires: 0.0,
            size: 0,
            http_only: false,
            secure: false,
            session: true,
            same_site: "Lax".to_string(),
            priority: String::new(),
            source_scheme: "Secure".to_string(),
            source_port: 443,
        }
    }

    #[test]
    fn selects_parent_domain_and_requested_host() {
        let cookies = vec![
            cookie(".github.com", "logged_in", "yes"),
            cookie("github.com", "_gh_sess", "secret"),
            cookie("api.github.com", "api_only", "no"),
            cookie(".1password.com", "_tsession", "blocked"),
        ];
        let selected = select_cookies(cookies, "github.com", &["1password.com".to_string()]);
        let names = cookie_names(&selected);
        assert_eq!(names, vec!["logged_in", "_gh_sess"]);
    }

    #[test]
    fn keeps_host_only_scope_for_diting() {
        let host_only = cookie("github.com", "_gh_sess", "secret");
        let domain = cookie(".github.com", "logged_in", "yes");
        assert!(diting_cookie(&host_only).get("domain").is_none());
        assert_eq!(diting_cookie(&domain)["domain"], ".github.com");
    }

    #[test]
    fn never_emits_values_in_summary() {
        let cookies = vec![cookie("example.com", "a", "top-secret")];
        assert_eq!(cookie_names(&cookies), vec!["a"]);
    }
}
