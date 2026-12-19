//! Launch a temporary headless Chromium and read decrypted cookies over CDP.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::cookie::{CdpCookie, select_cookies};
use crate::profile;

#[derive(Debug, Clone)]
pub struct DomainRequest {
    pub domain: String,
    pub landing_url: String,
}

pub struct ExportOptions<'a> {
    pub chromium: &'a Path,
    pub profile: &'a Path,
    pub blocked: &'a [String],
    pub wait_ms: u64,
    pub timeout: Duration,
}

#[derive(Debug, Default)]
pub struct ExportResult {
    pub by_domain: HashMap<String, Vec<CdpCookie>>,
}

/// Copy the profile, launch headless Chromium, and read cookies for each domain.
pub async fn export(opts: &ExportOptions<'_>, requests: &[DomainRequest]) -> Result<ExportResult> {
    let user_data = TempDir::new().context("creating temporary Chromium profile")?;
    profile::copy_profile(opts.profile, user_data.path())?;

    let port = free_port()?;
    let mut child = launch(opts.chromium, user_data.path(), port)?;
    let stderr = Arc::new(Mutex::new(String::new()));
    capture_stderr(&mut child, Arc::clone(&stderr));

    let outcome = async {
        let ws_url = wait_for_target(port, opts.timeout, &mut child, &stderr).await?;
        let mut cdp = Cdp::connect(&ws_url).await?;
        cdp.command("Network.enable", json!({})).await?;
        cdp.command("Page.enable", json!({})).await?;

        let mut result = ExportResult::default();
        for request in requests {
            let navigation = cdp
                .command("Page.navigate", json!({ "url": request.landing_url }))
                .await;
            if let Err(error) = navigation {
                tracing::warn!(
                    domain = %request.domain,
                    %error,
                    "navigation failed; cookie read may still work"
                );
            }
            sleep(Duration::from_millis(opts.wait_ms)).await;

            let urls = cookie_urls(&request.domain, &request.landing_url);
            let response = cdp
                .command("Network.getCookies", json!({ "urls": urls }))
                .await
                .with_context(|| format!("reading cookies for {}", request.domain))?;
            let cookies: Vec<CdpCookie> = serde_json::from_value(
                response
                    .get("cookies")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
            )
            .with_context(|| format!("parsing cookies for {}", request.domain))?;
            let selected = select_cookies(cookies, &request.domain, opts.blocked);
            tracing::debug!(
                domain = %request.domain,
                count = selected.len(),
                "read cookies"
            );
            result.by_domain.insert(request.domain.clone(), selected);
        }
        Ok::<_, anyhow::Error>(result)
    }
    .await;

    let _ = child.kill().await;
    let _ = child.wait().await;
    drop(user_data);
    outcome
}

fn launch(chromium: &Path, user_data: &Path, port: u16) -> Result<Child> {
    let mut command = Command::new(chromium);
    command
        .arg("--headless=new")
        .arg("--disable-gpu")
        .arg("--disable-dev-shm-usage")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-background-networking")
        .arg("--disable-sync")
        .arg("--disable-component-update")
        .arg(format!("--user-data-dir={}", user_data.display()))
        .arg(format!("--remote-debugging-port={port}"))
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
        .spawn()
        .with_context(|| format!("launching {}", chromium.display()))
}

fn capture_stderr(child: &mut Child, buffer: Arc<Mutex<String>>) {
    let Some(stderr) = child.stderr.take() else {
        return;
    };
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let mut guard = buffer.lock().expect("stderr lock poisoned");
            guard.push_str(&line);
            guard.push('\n');
            if guard.len() > 8_192 {
                let mut keep = guard.len() - 4_096;
                while !guard.is_char_boundary(keep) {
                    keep += 1;
                }
                guard.drain(..keep);
            }
        }
    });
}

fn stderr_snapshot(buffer: &Arc<Mutex<String>>) -> String {
    buffer
        .lock()
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

async fn wait_for_target(
    port: u16,
    timeout: Duration,
    child: &mut Child,
    stderr: &Arc<Mutex<String>>,
) -> Result<String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .context("building DevTools HTTP client")?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let details = stderr_snapshot(stderr);
            bail!(
                "Chromium exited with {status} before DevTools was ready{}{}",
                if details.is_empty() { "" } else { ": " },
                details
            );
        }
        for host in ["127.0.0.1", "[::1]"] {
            let url = format!("http://{host}:{port}/json/list");
            let Ok(response) = client.get(&url).send().await else {
                continue;
            };
            if !response.status().is_success() {
                continue;
            }
            let Ok(targets) = response.json::<Vec<DevToolsTarget>>().await else {
                continue;
            };
            if let Some(page) = targets
                .into_iter()
                .find(|target| target.kind == "page" && target.web_socket_url.is_some())
            {
                return Ok(page.web_socket_url.expect("checked above"));
            }
        }
        if Instant::now() >= deadline {
            let details = stderr_snapshot(stderr);
            bail!(
                "timed out waiting for Chromium DevTools{}{}",
                if details.is_empty() { "" } else { ": " },
                details
            );
        }
        sleep(Duration::from_millis(150)).await;
    }
}

#[derive(Debug, Deserialize)]
struct DevToolsTarget {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    web_socket_url: Option<String>,
}

fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .context("reserving a local port for Chromium")?;
    let port = listener
        .local_addr()
        .context("reading reserved port")?
        .port();
    drop(listener);
    Ok(port)
}

fn cookie_urls(domain: &str, landing: &str) -> Vec<String> {
    let mut urls = vec![landing.to_string()];
    for scheme in ["http", "https"] {
        let url = format!("{scheme}://{domain}/");
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    urls
}

struct Cdp {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
}

impl Cdp {
    async fn connect(url: &str) -> Result<Self> {
        crate::domain::local_endpoint(url, &["ws", "wss"])?;
        let (socket, _) = connect_async(url)
            .await
            .with_context(|| format!("connecting to Chromium DevTools at {url}"))?;
        Ok(Self { socket, next_id: 0 })
    }

    async fn command(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();
        self.socket
            .send(Message::Text(payload.into()))
            .await
            .with_context(|| format!("sending CDP {method}"))?;

        loop {
            let message = tokio::time::timeout(Duration::from_secs(20), self.socket.next())
                .await
                .with_context(|| format!("timed out waiting for CDP {method}"))?;
            match message {
                Some(Ok(Message::Text(text))) => {
                    let value: Value = serde_json::from_str(text.as_str())
                        .with_context(|| format!("parsing CDP {method} response"))?;
                    if value.get("id").and_then(Value::as_u64) != Some(id) {
                        continue;
                    }
                    if value.get("error").is_some() {
                        bail!("CDP {method} failed");
                    }
                    return Ok(value.get("result").cloned().unwrap_or(Value::Null));
                }
                Some(Ok(Message::Ping(payload))) => {
                    self.socket.send(Message::Pong(payload)).await?;
                }
                Some(Ok(Message::Close(_))) | None => {
                    bail!("Chromium closed the CDP connection during {method}");
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error).context("CDP websocket error"),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub written: usize,
    pub missing: Vec<String>,
}

/// Write cookies into a copied Chromium profile via CDP.
///
/// The caller is responsible for copying the profile and for copying the
/// resulting cookie database back after this function returns.
pub async fn import_cookies(
    chromium: &Path,
    user_data: &Path,
    cookies: &[CdpCookie],
    timeout: Duration,
) -> Result<ImportReport> {
    if cookies.is_empty() {
        bail!("no cookies to import");
    }
    let port = free_port()?;
    let mut child = launch(chromium, user_data, port)?;
    let stderr = Arc::new(Mutex::new(String::new()));
    capture_stderr(&mut child, Arc::clone(&stderr));

    let outcome = async {
        let ws_url = wait_for_target(port, timeout, &mut child, &stderr).await?;
        let mut cdp = Cdp::connect(&ws_url).await?;
        cdp.command("Network.enable", json!({})).await?;
        cdp.command("Page.enable", json!({})).await?;
        let payload = cookies.iter().map(chromium_cookie).collect::<Vec<_>>();
        cdp.command("Network.setCookies", json!({ "cookies": payload }))
            .await?;

        let urls = cookies
            .iter()
            .filter_map(cookie_url)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let response = cdp
            .command("Network.getCookies", json!({ "urls": urls }))
            .await?;
        let present: Vec<CdpCookie> = serde_json::from_value(
            response
                .get("cookies")
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new())),
        )
        .context("parsing target cookies after import")?;
        let names: std::collections::HashSet<&str> =
            present.iter().map(|cookie| cookie.name.as_str()).collect();
        let missing = cookies
            .iter()
            .filter(|cookie| !names.contains(cookie.name.as_str()))
            .map(|cookie| cookie.name.clone())
            .collect::<Vec<_>>();
        Ok::<_, anyhow::Error>(ImportReport {
            written: cookies.len() - missing.len(),
            missing,
        })
    }
    .await;

    let _ = close_browser(port).await;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .context("Chromium did not shut down cleanly")??;
    if !status.success() {
        bail!("Chromium import exited with {status}");
    }
    outcome
}

async fn close_browser(port: u16) -> Result<()> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()?;
    let response = client
        .get(format!("http://localhost:{port}/json/version"))
        .send()
        .await?;
    let version: Value = response.json().await?;
    let Some(ws_url) = version.get("webSocketDebuggerUrl").and_then(Value::as_str) else {
        return Ok(());
    };
    let mut cdp = Cdp::connect(ws_url).await?;
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        cdp.command("Browser.close", json!({})),
    )
    .await;
    Ok(())
}

fn chromium_cookie(cookie: &CdpCookie) -> Value {
    let mut value = json!({
        "name": cookie.name,
        "value": cookie.value,
        "path": if cookie.path.is_empty() { "/" } else { &cookie.path },
        "secure": cookie.secure,
        "httpOnly": cookie.http_only,
        "url": cookie_url(cookie),
    });
    if cookie.domain.starts_with('.') {
        value["domain"] = Value::String(cookie.domain.clone());
    }
    if !cookie.same_site.is_empty() && cookie.same_site != "Unspecified" {
        value["sameSite"] = Value::String(cookie.same_site.clone());
    }
    if !cookie.session && cookie.expires.is_finite() && cookie.expires > 0.0 {
        value["expires"] = json!(cookie.expires);
    }
    value
}

fn cookie_url(cookie: &CdpCookie) -> Option<String> {
    let host = cookie.domain.trim_start_matches('.');
    if host.is_empty() {
        return None;
    }
    let scheme = if cookie.secure { "https" } else { "http" };
    let path = if cookie.path.is_empty() {
        "/"
    } else {
        &cookie.path
    };
    Some(format!("{scheme}://{host}{path}"))
}

/// A live page target exposed by `http://<host>:<port>/json/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTarget {
    pub id: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    pub web_socket_url: String,
}

/// List page targets from an already-running Chromium or Electron `DevTools` endpoint.
///
/// Start apps with `--remote-debugging-port=<port>` and pass
/// `--cdp-url http://127.0.0.1:<port>`.
pub async fn live_targets(base: &str) -> Result<Vec<LiveTarget>> {
    let parsed = crate::domain::local_endpoint(base, &["http", "https"])?;
    if parsed.query().is_some() {
        bail!("unexpected query in DevTools URL");
    }
    let base = parsed.as_str().trim_end_matches('/');
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .get(format!("{base}/json/list"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .with_context(|| format!("connecting to DevTools at {base}"))?;
    if !response.status().is_success() {
        bail!("DevTools at {base} returned {}", response.status());
    }
    let mut targets: Vec<LiveTarget> = response.json().await.context("parsing DevTools targets")?;
    targets.retain(|target| {
        matches!(target.kind.as_str(), "page" | "webview") && !target.web_socket_url.is_empty()
    });
    Ok(targets)
}

/// Pick a live target by id/title/URL substring, or by the requested domain.
#[must_use]
pub fn select_live_target<'a>(
    targets: &'a [LiveTarget],
    selector: Option<&str>,
    domain: &str,
) -> Option<&'a LiveTarget> {
    if let Some(selector) = selector.map(str::trim).filter(|value| !value.is_empty()) {
        if let Some(target) = targets.iter().find(|target| target.id == selector) {
            return Some(target);
        }
        let needle = selector.to_ascii_lowercase();
        let mut matches = targets.iter().filter(|target| {
            target.title.to_ascii_lowercase().contains(&needle)
                || target.url.to_ascii_lowercase().contains(&needle)
        });
        let first = matches.next()?;
        return (first.kind == "page" && matches.next().is_none()).then_some(first);
    }
    let mut matches = targets.iter().filter(|target| {
        url::Url::parse(&target.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .is_some_and(|host| host == domain || host.ends_with(&format!(".{domain}")))
    });
    if let Some(first) = matches.next() {
        return (first.kind == "page" && matches.next().is_none()).then_some(first);
    }
    if targets.len() == 1 && targets[0].kind == "page" {
        let target = &targets[0];
        let url = target.url.trim();
        if url.is_empty()
            || url == "about:blank"
            || url.starts_with("chrome://newtab")
            || url.starts_with("chrome://new-tab-page")
        {
            return Some(target);
        }
    }
    None
}

/// Read cookies for `domain` from a live app target.
pub async fn live_get_cookies(
    base: &str,
    selector: Option<&str>,
    domain: &str,
) -> Result<Vec<CdpCookie>> {
    let targets = live_targets(base).await?;
    let target = select_live_target(&targets, selector, domain).with_context(|| {
        format!(
            "no unique live target matches {domain:?}; pass --cdp-target with one of: {}",
            target_list(&targets)
        )
    })?;
    let mut cdp = Cdp::connect(&target.web_socket_url).await?;
    cdp.command("Network.enable", json!({})).await?;
    let urls = domain_urls(domain);
    let response = cdp
        .command("Network.getCookies", json!({ "urls": urls }))
        .await?;
    let cookies: Vec<CdpCookie> = serde_json::from_value(
        response
            .get("cookies")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
    )
    .context("parsing live cookies")?;
    Ok(cookies)
}

/// Write cookies into a live app target, such as T3 Code, Codex, Antigravity,
/// Cursor or Windsurf launched with `--remote-debugging-port`.
pub async fn live_set_cookies(
    base: &str,
    selector: Option<&str>,
    domain: &str,
    cookies: &[CdpCookie],
) -> Result<ImportReport> {
    if cookies.is_empty() {
        bail!("no cookies to import");
    }
    let targets = live_targets(base).await?;
    let target = select_live_target(&targets, selector, domain).with_context(|| {
        format!(
            "no unique live target matches {domain:?}; pass --cdp-target with one of: {}",
            target_list(&targets)
        )
    })?;
    let mut cdp = Cdp::connect(&target.web_socket_url).await?;
    cdp.command("Network.enable", json!({})).await?;
    let payload = cookies.iter().map(chromium_cookie).collect::<Vec<_>>();
    cdp.command("Network.setCookies", json!({ "cookies": payload }))
        .await?;
    let urls = domain_urls(domain);
    let response = cdp
        .command("Network.getCookies", json!({ "urls": urls }))
        .await?;
    let present: Vec<CdpCookie> = serde_json::from_value(
        response
            .get("cookies")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
    )
    .context("parsing live cookies after import")?;
    let names: std::collections::HashSet<&str> =
        present.iter().map(|cookie| cookie.name.as_str()).collect();
    let missing = cookies
        .iter()
        .filter(|cookie| !names.contains(cookie.name.as_str()))
        .map(|cookie| cookie.name.clone())
        .collect::<Vec<_>>();
    Ok(ImportReport {
        written: cookies.len() - missing.len(),
        missing,
    })
}

fn domain_urls(domain: &str) -> Vec<String> {
    vec![format!("https://{domain}/"), format!("http://{domain}/")]
}

fn target_list(targets: &[LiveTarget]) -> String {
    targets
        .iter()
        .map(|target| format!("{} ({})", target.title, target.url))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod live_tests {
    use super::{LiveTarget, select_live_target};

    fn target(id: &str, title: &str, url: &str) -> LiveTarget {
        LiveTarget {
            id: id.to_string(),
            kind: "page".to_string(),
            title: title.to_string(),
            url: url.to_string(),
            web_socket_url: format!("ws://localhost/devtools/page/{id}"),
        }
    }

    #[test]
    fn selects_by_domain_before_single_app_ui() {
        let targets = vec![
            target(
                "ui",
                "T3 Code",
                "file:///Applications/T3%20Code.app/index.html",
            ),
            target("site", "GitHub", "https://github.com/"),
        ];
        let selected = select_live_target(&targets, None, "github.com").unwrap();
        assert_eq!(selected.id, "site");
        assert!(select_live_target(&targets, None, "example.com").is_none());
    }

    #[test]
    fn selects_explicit_selector() {
        let targets = vec![
            target("ui", "T3 Code", "file:///index.html"),
            target("site", "GitHub", "https://github.com/"),
        ];
        let selected = select_live_target(&targets, Some("T3 Code"), "github.com").unwrap();
        assert_eq!(selected.id, "ui");
    }

    #[test]
    fn exact_id_wins_and_ambiguous_matches_fail() {
        let targets = [
            target("a", "site b", "https://example.com"),
            target("b", "site", "https://example.com"),
        ];
        assert_eq!(
            select_live_target(&targets, Some("b"), "example.com")
                .unwrap()
                .id,
            "b"
        );
        assert!(select_live_target(&targets, Some("site"), "example.com").is_none());
        assert!(select_live_target(&targets, None, "example.com").is_none());
    }

    #[test]
    fn webview_requires_an_explicit_id() {
        let mut view = target("view-id", "Editor", "https://example.com");
        view.kind = "webview".into();
        let targets = [view];
        assert!(select_live_target(&targets, None, "example.com").is_none());
        assert!(select_live_target(&targets, Some("Editor"), "example.com").is_none());
        assert!(select_live_target(&targets, Some("view-id"), "example.com").is_some());
    }

    #[test]
    fn falls_back_to_blank_browser_page() {
        let targets = vec![target("blank", "", "about:blank")];
        assert!(select_live_target(&targets, None, "github.com").is_some());
    }
}
