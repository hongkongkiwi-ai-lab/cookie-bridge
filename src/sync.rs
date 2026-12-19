//! Orchestration: select source and target, extract cookies, and sync.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use url::Url;

use crate::browser::{self, Family};
use crate::cdp::{self, DomainRequest, ExportOptions};
use crate::config::Settings;
use crate::cookie::{CdpCookie, cookie_names};
use crate::diting::DitingClient;
use crate::domain::{is_blocked, normalize_domain};
use crate::firefox;
use crate::safari;
use crate::target_chromium;
use crate::target_firefox;

#[derive(Debug, Clone, Default)]
pub struct SyncRequest {
    pub from: Option<String>,
    pub to: Option<String>,
    pub domains: Vec<String>,
    pub url: Option<String>,
    pub dry_run: bool,
    pub source_profile: Option<PathBuf>,
    pub source_binary: Option<PathBuf>,
    pub target_profile: Option<PathBuf>,
    pub target_binary: Option<PathBuf>,
    pub write_profile: bool,
    pub source_cdp: Option<String>,
    pub target_cdp: Option<String>,
    pub cdp_target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Diting,
    Chromium,
    Firefox,
    Cdp,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainResult {
    pub domain: String,
    pub source: String,
    pub target: String,
    pub landing_url: String,
    pub cookie_count: usize,
    pub cookie_names: Vec<String>,
    pub session_id: Option<String>,
    pub backup: Option<PathBuf>,
    pub profile_written: bool,
    pub verified: bool,
    pub missing: Vec<String>,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn run(settings: &Settings, request: SyncRequest) -> Result<Vec<DomainResult>> {
    let source_is_cdp = request
        .from
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("cdp"));
    let target_is_cdp = request
        .to
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cdp"));
    if target_is_cdp && request.domains.len() != 1 {
        bail!("a live target requires exactly one domain");
    }
    if request.source_cdp.is_some() != source_is_cdp
        || request.target_cdp.is_some() != target_is_cdp
        || (request.cdp_target.is_some() && !source_is_cdp && !target_is_cdp)
    {
        bail!("CDP endpoints require matching --from cdp or --to cdp selectors");
    }
    for base in request.source_cdp.iter().chain(&request.target_cdp) {
        crate::domain::local_endpoint(base, &["http", "https"])?;
    }
    let source_browser = if source_is_cdp {
        None
    } else {
        let source = browser::resolve(
            request.from.as_deref(),
            request.source_profile.as_deref(),
            request.source_binary.as_deref(),
        )?;
        if !source.can_source() {
            bail!(
                "{} has no readable cookie store; pass --source-profile or choose another --from",
                source.name
            );
        }
        Some(source)
    };
    let source_name = if let Some(source) = &source_browser {
        source.name.clone()
    } else {
        format!(
            "cdp {}",
            request
                .source_cdp
                .as_deref()
                .context("--source-cdp is required with --from cdp")?
        )
    };

    let to = request.to.as_deref().unwrap_or("diting").trim();
    if (to.eq_ignore_ascii_case("diting") || target_is_cdp)
        && (request.target_profile.is_some() || request.target_binary.is_some())
    {
        bail!("target profile and binary options require a browser profile destination");
    }
    let (target_kind, target_browser) = if to.eq_ignore_ascii_case("diting") {
        if request.write_profile {
            bail!("--write-profile only applies to a browser profile target");
        }
        (TargetKind::Diting, None)
    } else if to.eq_ignore_ascii_case("cdp") {
        if request.write_profile {
            bail!("--write-profile is not used with a live CDP target");
        }
        if request.target_cdp.is_none() {
            bail!("--target-cdp is required with --to cdp");
        }
        (TargetKind::Cdp, None)
    } else {
        let target = browser::resolve(
            Some(to),
            request.target_profile.as_deref(),
            request.target_binary.as_deref(),
        )?;
        if !request.write_profile {
            bail!(
                "refusing to modify {} without --write-profile; close the browser first and re-run",
                target.name
            );
        }
        let kind = match target.family {
            Family::Chromium => TargetKind::Chromium,
            Family::Firefox => TargetKind::Firefox,
            Family::Safari => bail!("Safari profile writes are not supported"),
        };
        (kind, Some(target))
    };

    let mut domains = Vec::new();
    for input in &request.domains {
        let domain =
            normalize_domain(input).with_context(|| format!("invalid domain or URL: {input}"))?;
        if is_blocked(&domain, &settings.blocked_domains) {
            bail!(
                "refusing {domain}: blocked by policy ({})",
                settings.blocked_domains.join(", ")
            );
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if domains.is_empty() {
        bail!("no domains supplied");
    }
    if request.url.is_some() && domains.len() > 1 {
        bail!("--url accepts only one domain");
    }

    let mut landing = Vec::with_capacity(domains.len());
    for domain in &domains {
        landing.push(DomainRequest {
            domain: domain.clone(),
            landing_url: landing_url(domain, request.url.as_deref())?,
        });
    }

    let by_domain = if source_is_cdp {
        let base = request
            .source_cdp
            .as_deref()
            .context("--source-cdp is required with --from cdp")?;
        let mut map = std::collections::HashMap::new();
        for domain in &domains {
            let cookies =
                cdp::live_get_cookies(base, request.cdp_target.as_deref(), domain).await?;
            map.insert(
                domain.clone(),
                crate::cookie::select_cookies(cookies, domain, &settings.blocked_domains),
            );
        }
        map
    } else {
        let source = source_browser.as_ref().expect("resolved above");
        match source.family {
            Family::Chromium => {
                let chromium = source
                    .binary
                    .as_deref()
                    .context("source Chromium browser has no binary; pass --source-binary")?;
                let profile = source
                    .profile
                    .as_deref()
                    .context("source Chromium browser has no profile")?;
                cdp::export(
                    &ExportOptions {
                        chromium,
                        profile,
                        blocked: &settings.blocked_domains,
                        wait_ms: settings.navigation_wait_ms,
                        timeout: Duration::from_secs(settings.chromium_timeout_secs),
                    },
                    &landing,
                )
                .await?
                .by_domain
            }
            Family::Firefox => {
                let profile = source
                    .profile
                    .as_deref()
                    .context("source Firefox browser has no profile")?;
                firefox::read_cookies(profile, &domains, &settings.blocked_domains)?
            }
            Family::Safari => {
                let cookie_file = source
                    .profile
                    .as_deref()
                    .context("source Safari browser has no cookie file")?;
                safari::read_cookies(cookie_file, &domains, &settings.blocked_domains)?
            }
        }
    };

    let dry_run = request.dry_run;
    if dry_run {
        return Ok(landing
            .into_iter()
            .map(|request| {
                let cookies = by_domain.get(&request.domain).cloned().unwrap_or_default();
                DomainResult {
                    domain: request.domain,
                    source: source_name.clone(),
                    target: to.to_string(),
                    landing_url: request.landing_url,
                    cookie_count: cookies.len(),
                    cookie_names: cookie_names(&cookies),
                    session_id: None,
                    backup: None,
                    profile_written: false,
                    verified: false,
                    missing: Vec::new(),
                    dry_run,
                    error: None,
                }
            })
            .collect());
    }

    match target_kind {
        TargetKind::Diting => {
            let client = DitingClient::new(&settings.diting_url)?;
            client.health().await.context(
                "Diting is not running or not reachable; start it with `DITING_BIND=127.0.0.1:8089 diting`",
            )?;
            let mut results = Vec::with_capacity(landing.len());
            for request in &landing {
                let cookies = by_domain.get(&request.domain).cloned().unwrap_or_default();
                let mut result = base_result(&source_name, "diting", request, &cookies, dry_run);
                if cookies.is_empty() {
                    result.error = Some("no cookies found for this domain".to_string());
                    results.push(result);
                    continue;
                }
                match client.create_session(&request.landing_url, &cookies).await {
                    Ok(outcome) => {
                        result.session_id = Some(outcome.session_id);
                        result.verified = outcome.missing.is_empty()
                            && outcome.verified_count == outcome.cookie_count;
                        result.missing = outcome.missing;
                        result.cookie_count = outcome.cookie_count;
                    }
                    Err(error) => result.error = Some(format!("{error:#}")),
                }
                results.push(result);
            }
            Ok(results)
        }
        TargetKind::Firefox => {
            let target = target_browser.expect("resolved above");
            let mut all = Vec::new();
            for request in &landing {
                if let Some(cookies) = by_domain.get(&request.domain) {
                    all.extend(cookies.iter().cloned());
                }
            }
            if all.is_empty() {
                bail!("no cookies found for the requested domains");
            }
            let written = target_firefox::write_profile(&target, &all)?;
            Ok(landing
                .into_iter()
                .map(|request| {
                    let cookies = by_domain.get(&request.domain).cloned().unwrap_or_default();
                    let mut result =
                        base_result(&source_name, &target.name, &request, &cookies, dry_run);
                    result.backup = Some(written.backup.clone());
                    result.profile_written = true;
                    result.verified = written.missing.is_empty();
                    result.missing.clone_from(&written.missing);
                    result
                })
                .collect())
        }
        TargetKind::Cdp => {
            let base = request
                .target_cdp
                .as_deref()
                .context("--target-cdp is required with --to cdp")?;
            let domain = landing
                .first()
                .map(|request| request.domain.as_str())
                .unwrap_or_default();
            let mut all = Vec::new();
            for request in &landing {
                if let Some(cookies) = by_domain.get(&request.domain) {
                    all.extend(cookies.iter().cloned());
                }
            }
            if all.is_empty() {
                bail!("no cookies found for the requested domains");
            }
            let written =
                cdp::live_set_cookies(base, request.cdp_target.as_deref(), domain, &all).await?;
            Ok(landing
                .into_iter()
                .map(|request| {
                    let cookies = by_domain.get(&request.domain).cloned().unwrap_or_default();
                    let mut result = base_result(
                        &source_name,
                        &format!("cdp {base}"),
                        &request,
                        &cookies,
                        dry_run,
                    );
                    result.verified = written.missing.is_empty();
                    result.missing.clone_from(&written.missing);
                    result
                })
                .collect())
        }
        TargetKind::Chromium => {
            let target = target_browser.expect("resolved above");
            let mut all = Vec::new();
            for request in &landing {
                if let Some(cookies) = by_domain.get(&request.domain) {
                    all.extend(cookies.iter().cloned());
                }
            }
            if all.is_empty() {
                bail!("no cookies found for the requested domains");
            }
            let written = target_chromium::write_profile(
                &target,
                &all,
                Duration::from_secs(settings.chromium_timeout_secs),
            )
            .await?;
            Ok(landing
                .into_iter()
                .map(|request| {
                    let cookies = by_domain.get(&request.domain).cloned().unwrap_or_default();
                    let mut result =
                        base_result(&source_name, &target.name, &request, &cookies, dry_run);
                    result.backup = Some(written.backup.clone());
                    result.profile_written = true;
                    result.verified = written.missing.is_empty();
                    result.missing.clone_from(&written.missing);
                    result
                })
                .collect())
        }
    }
}

fn base_result(
    source: &str,
    target: &str,
    request: &DomainRequest,
    cookies: &[CdpCookie],
    dry_run: bool,
) -> DomainResult {
    DomainResult {
        domain: request.domain.clone(),
        source: source.to_string(),
        target: target.to_string(),
        landing_url: request.landing_url.clone(),
        cookie_count: cookies.len(),
        cookie_names: cookie_names(cookies),
        session_id: None,
        backup: None,
        profile_written: false,
        verified: false,
        missing: Vec::new(),
        dry_run,
        error: None,
    }
}

fn landing_url(domain: &str, override_url: Option<&str>) -> Result<String> {
    if let Some(url) = override_url {
        let parsed = Url::parse(url).with_context(|| format!("invalid --url {url:?}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("--url must be http or https");
        }
        let host = parsed.host_str().context("--url has no host")?;
        let host = normalize_domain(host).context("--url has an invalid host")?;
        if host != domain || !parsed.username().is_empty() || parsed.password().is_some() {
            bail!("--url host {host} does not match domain {domain}");
        }
        return Ok(url.to_string());
    }
    if domain.parse::<Ipv4Addr>().is_ok() {
        return Ok(format!("http://{domain}/"));
    }
    Ok(format!("https://{domain}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landing_uses_https_for_names_and_http_for_ipv4() {
        assert_eq!(
            landing_url("example.com", None).unwrap(),
            "https://example.com/"
        );
        assert_eq!(landing_url("127.0.0.1", None).unwrap(), "http://127.0.0.1/");
    }

    #[test]
    fn landing_rejects_non_http() {
        assert!(landing_url("example.com", Some("ftp://example.com")).is_err());
    }

    #[test]
    fn landing_host_must_match_domain() {
        assert!(landing_url("github.com", Some("https://evil.example/")).is_err());
        assert!(landing_url("github.com", Some("https://api.github.com/")).is_err());
        assert!(landing_url("api.github.com", Some("https://github.com/")).is_err());
    }
}
