//! Orchestration: select source and target, extract cookies, and sync.

use std::net::Ipv4Addr;
#[cfg(feature = "remote-sync")]
use std::path::Path;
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
    #[cfg(feature = "remote-sync")]
    {
        let from_ssh = request
            .from
            .as_deref()
            .is_some_and(crate::ssh_transport::SshEndpoint::is_ssh);
        let to_ssh = request
            .to
            .as_deref()
            .is_some_and(crate::ssh_transport::SshEndpoint::is_ssh);
        if from_ssh || to_ssh {
            return run_ssh(settings, request, from_ssh, to_ssh).await;
        }
    }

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
        let from = request.from.clone();
        let source_profile = request.source_profile.clone();
        let source_binary = request.source_binary.clone();
        let source = tokio::task::spawn_blocking(move || {
            browser::resolve(
                from.as_deref(),
                source_profile.as_deref(),
                source_binary.as_deref(),
            )
        })
        .await
        .context("browser resolution task failed")??;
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
        let to_owned = to.to_string();
        let target_profile = request.target_profile.clone();
        let target_binary = request.target_binary.clone();
        let target = tokio::task::spawn_blocking(move || {
            browser::resolve(
                Some(&to_owned),
                target_profile.as_deref(),
                target_binary.as_deref(),
            )
        })
        .await
        .context("target browser resolution task failed")??;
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
                    .clone()
                    .context("source Firefox browser has no profile")?;
                let domains_clone = domains.clone();
                let blocked_domains = settings.blocked_domains.clone();
                tokio::task::spawn_blocking(move || {
                    firefox::read_cookies(&profile, &domains_clone, &blocked_domains)
                })
                .await
                .context("Firefox cookie read task failed")??
            }
            Family::Safari => {
                let cookie_file = source
                    .profile
                    .clone()
                    .context("source Safari browser has no cookie file")?;
                let domains_clone = domains.clone();
                let blocked_domains = settings.blocked_domains.clone();
                tokio::task::spawn_blocking(move || {
                    safari::read_cookies(&cookie_file, &domains_clone, &blocked_domains)
                })
                .await
                .context("Safari cookie read task failed")??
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
            let target_for_write = target.clone();
            let written = tokio::task::spawn_blocking(move || {
                target_firefox::write_profile(&target_for_write, &all)
            })
            .await
            .context("Firefox profile write task failed")??;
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

/// Export cookies for the given domains from a local browser into a portable bundle.
#[cfg(feature = "remote-sync")]
pub async fn export_cookies_bundle(
    settings: &Settings,
    from: Option<&str>,
    source_profile: Option<&std::path::Path>,
    source_binary: Option<&std::path::Path>,
    raw_domains: &[String],
) -> Result<crate::remote_proto::CookieBundle> {
    let domains = crate::remote_proto::validate_domains(raw_domains, &settings.blocked_domains)?;
    let from_owned = from.map(str::to_string);
    let profile_owned = source_profile.map(Path::to_path_buf);
    let binary_owned = source_binary.map(Path::to_path_buf);
    let source = tokio::task::spawn_blocking(move || {
        browser::resolve(
            from_owned.as_deref(),
            profile_owned.as_deref(),
            binary_owned.as_deref(),
        )
    })
    .await
    .context("browser resolution task failed")??;
    if !source.can_source() {
        bail!(
            "{} has no readable cookie store; pass --source-profile or choose another --from",
            source.name
        );
    }
    let landing: Vec<DomainRequest> = domains
        .iter()
        .map(|domain| {
            Ok(DomainRequest {
                domain: domain.clone(),
                landing_url: landing_url(domain, None)?,
            })
        })
        .collect::<Result<_>>()?;

    let by_domain = match source.family {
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
                .clone()
                .context("source Firefox browser has no profile")?;
            let domains_clone = domains.clone();
            let blocked_domains = settings.blocked_domains.clone();
            tokio::task::spawn_blocking(move || {
                firefox::read_cookies(&profile, &domains_clone, &blocked_domains)
            })
            .await
            .context("Firefox cookie read task failed")??
        }
        Family::Safari => {
            let cookie_file = source
                .profile
                .clone()
                .context("source Safari browser has no cookie file")?;
            let domains_clone = domains.clone();
            let blocked_domains = settings.blocked_domains.clone();
            tokio::task::spawn_blocking(move || {
                safari::read_cookies(&cookie_file, &domains_clone, &blocked_domains)
            })
            .await
            .context("Safari cookie read task failed")??
        }
    };

    let mut cookies = Vec::new();
    for domain in &domains {
        if let Some(list) = by_domain.get(domain) {
            cookies = crate::remote_proto::merge_cookies(cookies, list.clone());
        }
    }
    Ok(crate::remote_proto::CookieBundle {
        version: crate::remote_proto::PROTO_VERSION,
        generated_at: crate::remote_proto::now_unix_secs(),
        domains,
        cookies,
    })
}

/// Import validated incoming cookies into a local destination (`diting`, Chromium, or Firefox).
#[cfg(feature = "remote-sync")]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn import_cookies_bundle(
    settings: &Settings,
    to: Option<&str>,
    target_profile: Option<&std::path::Path>,
    target_binary: Option<&std::path::Path>,
    write_profile: bool,
    dry_run: bool,
    allowed_domains: &[String],
    source_label: &str,
    cookies: Vec<CdpCookie>,
) -> Result<(Vec<DomainResult>, usize)> {
    let domains =
        crate::remote_proto::validate_domains(allowed_domains, &settings.blocked_domains)?;
    let (accepted, rejected) =
        crate::remote_proto::filter_incoming(cookies, &domains, &settings.blocked_domains);
    let by_domain =
        crate::remote_proto::group_by_domain(&accepted, &domains, &settings.blocked_domains);
    let to_str = to.unwrap_or("diting").trim();

    let landing: Vec<DomainRequest> = domains
        .iter()
        .map(|domain| {
            Ok(DomainRequest {
                domain: domain.clone(),
                landing_url: landing_url(domain, None)?,
            })
        })
        .collect::<Result<_>>()?;

    if dry_run {
        let results = landing
            .into_iter()
            .map(|req| {
                let list = by_domain.get(&req.domain).cloned().unwrap_or_default();
                base_result(source_label, to_str, &req, &list, true)
            })
            .collect();
        return Ok((results, rejected));
    }

    let (target_kind, target_browser) = if to_str.eq_ignore_ascii_case("diting") {
        (TargetKind::Diting, None)
    } else {
        let to_owned = to_str.to_string();
        let profile_owned = target_profile.map(Path::to_path_buf);
        let binary_owned = target_binary.map(Path::to_path_buf);
        let target = tokio::task::spawn_blocking(move || {
            browser::resolve(
                Some(&to_owned),
                profile_owned.as_deref(),
                binary_owned.as_deref(),
            )
        })
        .await
        .context("target browser resolution task failed")??;
        if !write_profile {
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

    match target_kind {
        TargetKind::Diting => {
            let client = DitingClient::new(&settings.diting_url)?;
            client.health().await.context(
                "Diting is not running or not reachable; start it with `DITING_BIND=127.0.0.1:8089 diting`",
            )?;
            let mut results = Vec::with_capacity(landing.len());
            for req in &landing {
                let list = by_domain.get(&req.domain).cloned().unwrap_or_default();
                let mut result = base_result(source_label, "diting", req, &list, false);
                if list.is_empty() {
                    result.error = Some("no cookies found for this domain".to_string());
                    results.push(result);
                    continue;
                }
                match client.create_session(&req.landing_url, &list).await {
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
            Ok((results, rejected))
        }
        TargetKind::Firefox => {
            let target = target_browser.expect("resolved above");
            if accepted.is_empty() {
                bail!("no accepted cookies to write");
            }
            let target_for_write = target.clone();
            let written = tokio::task::spawn_blocking(move || {
                target_firefox::write_profile(&target_for_write, &accepted)
            })
            .await
            .context("Firefox profile write task failed")??;
            let results = landing
                .into_iter()
                .map(|req| {
                    let list = by_domain.get(&req.domain).cloned().unwrap_or_default();
                    let mut result = base_result(source_label, &target.name, &req, &list, false);
                    result.backup = Some(written.backup.clone());
                    result.profile_written = true;
                    result.verified = written.missing.is_empty();
                    result.missing.clone_from(&written.missing);
                    result
                })
                .collect();
            Ok((results, rejected))
        }
        TargetKind::Chromium => {
            let target = target_browser.expect("resolved above");
            if accepted.is_empty() {
                bail!("no accepted cookies to write");
            }
            let written = target_chromium::write_profile(
                &target,
                &accepted,
                Duration::from_secs(settings.chromium_timeout_secs),
            )
            .await?;
            let results = landing
                .into_iter()
                .map(|req| {
                    let list = by_domain.get(&req.domain).cloned().unwrap_or_default();
                    let mut result = base_result(source_label, &target.name, &req, &list, false);
                    result.backup = Some(written.backup.clone());
                    result.profile_written = true;
                    result.verified = written.missing.is_empty();
                    result.missing.clone_from(&written.missing);
                    result
                })
                .collect();
            Ok((results, rejected))
        }
        TargetKind::Cdp => bail!("live CDP import is not supported for remote bundles"),
    }
}

#[cfg(feature = "remote-sync")]
async fn run_ssh(
    settings: &Settings,
    request: SyncRequest,
    from_ssh: bool,
    to_ssh: bool,
) -> Result<Vec<DomainResult>> {
    use crate::ssh_transport::{SshEndpoint, pull_bundle, push_bundle};

    let domains =
        crate::remote_proto::validate_domains(&request.domains, &settings.blocked_domains)?;
    let source_label = request.from.clone().unwrap_or_else(|| "local".to_string());
    let target_label = request.to.clone().unwrap_or_else(|| "diting".to_string());

    let bundle = if from_ssh {
        let ep = SshEndpoint::parse(request.from.as_deref().unwrap_or_default())?;
        pull_bundle(&ep, &domains).await?
    } else {
        export_cookies_bundle(
            settings,
            request.from.as_deref(),
            request.source_profile.as_deref(),
            request.source_binary.as_deref(),
            &domains,
        )
        .await?
    };

    if to_ssh {
        let ep = SshEndpoint::parse(request.to.as_deref().unwrap_or_default())?;
        let ack = push_bundle(
            &ep,
            &domains,
            &bundle,
            request.write_profile,
            request.dry_run,
        )
        .await?;
        if !ack.ok {
            bail!(
                "remote import on {} failed: {}",
                ep.destination(),
                ack.message.unwrap_or_else(|| "unknown error".to_string())
            );
        }
        let by_domain = crate::remote_proto::group_by_domain(
            &bundle.cookies,
            &domains,
            &settings.blocked_domains,
        );
        return Ok(domains
            .iter()
            .map(|domain| {
                let list = by_domain.get(domain).cloned().unwrap_or_default();
                let req = DomainRequest {
                    domain: domain.clone(),
                    landing_url: landing_url(domain, request.url.as_deref())
                        .unwrap_or_else(|_| format!("https://{domain}/")),
                };
                let mut res =
                    base_result(&source_label, &target_label, &req, &list, request.dry_run);
                res.verified = true;
                res
            })
            .collect());
    }

    let (results, _rejected) = import_cookies_bundle(
        settings,
        request.to.as_deref(),
        request.target_profile.as_deref(),
        request.target_binary.as_deref(),
        request.write_profile,
        request.dry_run,
        &domains,
        &source_label,
        bundle.cookies.clone(),
    )
    .await?;
    Ok(results)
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
