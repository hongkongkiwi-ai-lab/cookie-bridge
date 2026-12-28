//! MCP stdio and Streamable HTTP server exposing the sync engine to agent clients.

use anyhow::{Context, Result, bail, ensure};
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::transport::stdio;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use rmcp::{ErrorData, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::browser::{self, Family};
use crate::cdp;
use crate::config::Settings;
use crate::diting::DitingClient;
use crate::domain::{is_blocked, normalize_domain};
use crate::embedded;
use crate::firefox;
use crate::profile;
use crate::safari;
use crate::sync::{self, SyncRequest};

/// Hard cap on Streamable HTTP MCP request bodies.
pub const MAX_BODY: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct HttpServeOptions {
    pub host: String,
    pub port: u16,
    pub api_key: Option<String>,
    pub allow_unauthenticated: bool,
    pub allowed_origins: Vec<String>,
    pub dry_run: bool,
    pub profile: Option<PathBuf>,
    pub chromium: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct CookieBridgeServer {
    settings: Settings,
    scope: Option<Scope>,
    allow_remote_sync: bool,
    dry_run: bool,
    profile: Option<PathBuf>,
    chromium: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct Scope {
    domains: BTreeSet<String>,
    from: BTreeSet<String>,
    to: BTreeSet<String>,
}

impl Scope {
    fn select(
        allowed: &BTreeSet<String>,
        choice: &mut Option<String>,
        field: &str,
    ) -> Result<(), ErrorData> {
        match choice {
            Some(value) if allowed.contains(value) => Ok(()),
            Some(_) => Err(ErrorData::invalid_params(
                "sync outside MCP launch scope",
                None,
            )),
            None if allowed.len() == 1 => {
                *choice = allowed.first().cloned();
                Ok(())
            }
            None => Err(ErrorData::invalid_params(
                format!("choose an allowed {field} explicitly"),
                None,
            )),
        }
    }

    fn enforce(&self, args: &mut SyncCookiesArgs) -> Result<(), ErrorData> {
        args.domain = args.domain.trim().trim_matches('.').to_ascii_lowercase();
        if !self.domains.contains(&args.domain)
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
        Self::select(&self.from, &mut args.from, "from")?;
        Self::select(&self.to, &mut args.to, "to")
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
        description = "Target: diting (default), cdp for a live app target, or a Chromium or Firefox profile selector. Profile targets require write_profile=true and a closed browser."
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
            allow_remote_sync: false,
            dry_run: false,
            profile: None,
            chromium: None,
        }
    }

    #[must_use]
    pub fn with_remote_sync(mut self, allow: bool) -> Self {
        self.allow_remote_sync = allow;
        self
    }

    pub fn scoped(self, domain: &str, from: String, to: String) -> Result<Self> {
        self.with_allowlists(vec![domain.to_owned()], vec![from], vec![to])
    }

    pub fn with_allowlists(
        mut self,
        domains: Vec<String>,
        from: Vec<String>,
        to: Vec<String>,
    ) -> Result<Self> {
        ensure!(
            !domains.is_empty() && !from.is_empty() && !to.is_empty(),
            "all three allowlists are required"
        );
        let mut hosts = BTreeSet::new();
        for domain in domains {
            let host = domain.trim().trim_matches('.').to_ascii_lowercase();
            ensure!(
                normalize_domain(&host).as_deref() == Some(host.as_str()),
                "expected a single ASCII hostname"
            );
            ensure!(
                !is_blocked(&host, &self.settings.blocked_domains),
                "domain blocked by policy"
            );
            hosts.insert(host);
        }
        for selector in from.iter().chain(&to) {
            ensure!(
                !selector.trim().is_empty() && !selector.trim().eq_ignore_ascii_case("cdp"),
                "scoped MCP requires explicit non-CDP selectors"
            );
        }
        self.scope = Some(Scope {
            domains: hosts,
            from: from.into_iter().collect(),
            to: to.into_iter().collect(),
        });
        Ok(self)
    }

    #[tool(
        description = "Copy cookies for one domain from one browser into a Diting session, another Chromium profile, or a live CDP target (built-in app browsers such as T3 Code, Codex, Antigravity, Cursor). Only the named domain and its parent-domain cookies are exported. 1Password and related domains are always blocked. Cookie values are never returned.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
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
        description = "Check detected browsers, built-in app targets, the blocklist, and whether Diting is reachable. Use this before syncing cookies.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn check_status(&self) -> Result<String, ErrorData> {
        let diting = DitingClient::new(&self.settings.diting_url).map_err(mcp_error)?;
        let health = diting.health().await;
        let detected = tokio::task::spawn_blocking(browser::detect_all)
            .await
            .map_err(mcp_error)?;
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
        description = "Review app browser candidates and partitions. With cdp_url, list live pages and webviews on an authorized local DevTools endpoint. Scoped servers disable live discovery.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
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
        let app = args.app;
        let targets = tokio::task::spawn_blocking(move || embedded::matching(app.as_deref()))
            .await
            .map_err(mcp_error)?;
        serde_json::to_string_pretty(&targets).map_err(mcp_error)
    }

    #[tool(
        description = "List detected browsers and whether each is available as a cookie source or a profile target.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_browsers(&self) -> Result<String, ErrorData> {
        let browsers = tokio::task::spawn_blocking(browser::detect_all)
            .await
            .map_err(mcp_error)?;
        serde_json::to_string_pretty(&browsers).map_err(mcp_error)
    }

    #[tool(
        description = "List cookie domains and counts from a browser profile without decrypting values. Domains on the blocklist are marked. This reveals browsing destinations to the caller.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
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
        let from = args.from;
        let profile = self.profile.clone();
        let chromium = self.chromium.clone();
        let blocked_domains = self.settings.blocked_domains.clone();
        let payload = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
            let source =
                browser::resolve(from.as_deref(), profile.as_deref(), chromium.as_deref())?;
            let profile_path = source
                .profile
                .as_deref()
                .context("source browser has no profile")?;
            let domains = match source.family {
                Family::Chromium => profile::list_domains(profile_path, &blocked_domains),
                Family::Firefox => firefox::list_domains(profile_path, &blocked_domains),
                Family::Safari => safari::list_domains(profile_path, &blocked_domains),
            }?;
            let filtered: Vec<_> = domains
                .into_iter()
                .filter(|domain| include_blocked || !domain.blocked)
                .collect();
            Ok(json!({
                "source": source.name,
                "profile": profile_path,
                "domains": filtered,
            }))
        })
        .await
        .map_err(mcp_error)?
        .map_err(mcp_error)?;
        serde_json::to_string_pretty(&payload).map_err(mcp_error)
    }
}

#[allow(clippy::unused_async_trait_impl)]
#[tool_handler]
impl ServerHandler for CookieBridgeServer {
    fn get_info(&self) -> ServerConfig {
        let mut instructions = if let Some(scope) = &self.scope {
            format!(
                "Sync one authorized host from {} per call. Choose from and to explicitly when multiple options are allowed. Omit url and CDP options. Domain and live tab listings are disabled. Never sync without explicit user authorization.",
                scope.domains.iter().cloned().collect::<Vec<_>>().join(", ")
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
        } else if !self.allow_remote_sync
            && (args.from.as_deref().is_some_and(is_ssh_selector)
                || args.to.as_deref().is_some_and(is_ssh_selector))
        {
            return Err(ErrorData::invalid_params(
                "remote ssh:// sync is disabled in MCP mode; pass --allow-remote-sync (or set COOKIE_BRIDGE_ALLOW_REMOTE_SYNC=1) or configure an explicit launch scope allowlist",
                None,
            ));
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

    fn configure_runtime(
        &mut self,
        dry_run: bool,
        profile: Option<PathBuf>,
        chromium: Option<PathBuf>,
    ) -> Result<()> {
        if self
            .scope
            .as_ref()
            .is_some_and(|scope| scope.from.len() > 1)
        {
            ensure!(
                profile.is_none() && chromium.is_none(),
                "multiple sources cannot share --profile or --chromium"
            );
        }
        self.dry_run = dry_run;
        self.profile = profile;
        self.chromium = chromium;
        Ok(())
    }

    pub async fn serve_stdio(
        mut self,
        dry_run: bool,
        profile: Option<PathBuf>,
        chromium: Option<PathBuf>,
    ) -> Result<()> {
        self.configure_runtime(dry_run, profile, chromium)?;
        let service = self.serve(stdio()).await?;
        tracing::info!("cookie-bridge MCP server listening on stdio");
        service.waiting().await?;
        Ok(())
    }

    pub async fn serve_http(
        self,
        host: &str,
        port: u16,
        api_key: Option<String>,
        dry_run: bool,
        profile: Option<PathBuf>,
        chromium: Option<PathBuf>,
    ) -> Result<()> {
        self.serve_http_with_options(HttpServeOptions {
            host: host.to_owned(),
            port,
            api_key,
            allow_unauthenticated: false,
            allowed_origins: Vec::new(),
            dry_run,
            profile,
            chromium,
        })
        .await
    }

    pub async fn serve_http_with_options(mut self, options: HttpServeOptions) -> Result<()> {
        validate_bind_auth(
            &options.host,
            options.api_key.as_deref(),
            options.allow_unauthenticated,
        )?;
        self.configure_runtime(options.dry_run, options.profile, options.chromium)?;
        let addr: SocketAddr = format!("{}:{}", options.host, options.port)
            .parse()
            .with_context(|| format!("invalid listen address {}:{}", options.host, options.port))?;
        let router = build_http_router_with_origins(self, options.api_key, options.allowed_origins);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding Streamable HTTP MCP server on {addr}"))?;
        tracing::info!("cookie-bridge Streamable HTTP MCP server listening on http://{addr}/mcp");
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("running Streamable HTTP MCP server")?;
        Ok(())
    }
}

fn is_ssh_selector(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("ssh://")
}

/// Returns `true` if `host` refers to a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Refuse binding to a non-loopback address without an API key unless explicitly overridden.
pub fn validate_bind_auth(
    host: &str,
    api_key: Option<&str>,
    allow_unauthenticated: bool,
) -> Result<()> {
    let has_api_key = api_key.map(str::trim).is_some_and(|k| !k.is_empty());
    if !is_loopback_host(host) && !has_api_key && !allow_unauthenticated {
        bail!(
            "refusing to bind non-loopback address ({host}) without --api-key / MCP_API_KEY \
             (pass --allow-unauthenticated or set MCP_ALLOW_UNAUTHENTICATED=1 to override)"
        );
    }
    Ok(())
}

/// Validate an HTTP `Origin` header to protect against DNS rebinding and cross-site requests.
#[must_use]
pub fn valid_origin(origin: &str, allowed: &[String]) -> bool {
    let origin = origin.trim();
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
        return false;
    }
    let normalized = origin.trim_end_matches('/');
    if allowed.iter().any(|item| {
        item.trim()
            .trim_end_matches('/')
            .eq_ignore_ascii_case(normalized)
    }) {
        return true;
    }
    let Some((scheme, rest)) = normalized.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@'])
        || rest.chars().any(char::is_whitespace)
    {
        return false;
    }
    let host = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || port.parse::<u16>().is_err() {
                return false;
            }
        }
        ipv6
    } else if let Some((h, port)) = rest.rsplit_once(':') {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        rest
    };
    is_loopback_host(host)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Build the Axum router exposing `/health` and Streamable HTTP `/mcp`.
pub fn build_http_router(server: CookieBridgeServer, api_key: Option<String>) -> Router {
    build_http_router_with_origins(server, api_key, Vec::new())
}

/// Build the Axum router exposing `/health` and Streamable HTTP `/mcp` with an explicit origin allowlist.
pub fn build_http_router_with_origins(
    server: CookieBridgeServer,
    api_key: Option<String>,
    allowed_origins: Vec<String>,
) -> Router {
    let api_key = api_key
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());
    let allowed_origins: Vec<String> = allowed_origins
        .into_iter()
        .map(|o| o.trim().trim_end_matches('/').to_string())
        .filter(|o| !o.is_empty())
        .collect();

    let mcp_service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );

    let mcp_router = Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn(enforce_body_limit));
    let mcp_router = if let Some(expected_key) = api_key {
        mcp_router.layer(middleware::from_fn_with_state(
            Arc::new(expected_key),
            require_api_key,
        ))
    } else {
        mcp_router
    };
    let mcp_router = mcp_router.layer(middleware::from_fn_with_state(
        Arc::new(allowed_origins),
        require_valid_origin,
    ));

    Router::new()
        .route("/health", get(health_handler))
        .merge(mcp_router)
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

async fn enforce_body_limit(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    match to_bytes(body, MAX_BODY).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(_) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": format!("request body exceeds maximum size of {MAX_BODY} bytes"),
            })),
        )
            .into_response(),
    }
}

async fn require_valid_origin(
    State(allowed_origins): State<Arc<Vec<String>>>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(raw) = request.headers().get(header::ORIGIN) {
        let Ok(origin) = raw.to_str() else {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "forbidden: invalid Origin header" })),
            )
                .into_response();
        };
        if !valid_origin(origin, &allowed_origins) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "forbidden: Origin not allowed" })),
            )
                .into_response();
        }
    }
    next.run(request).await
}

async fn health_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn require_api_key(
    State(expected): State<Arc<String>>,
    request: Request,
    next: Next,
) -> Response {
    let bearer = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        });
    let header_key = request
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok());

    let provided = bearer.or(header_key);
    if provided.is_some_and(|candidate| constant_time_eq(candidate.as_bytes(), expected.as_bytes()))
    {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "unauthorized" })),
        )
            .into_response()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
    fn multiple_choices_must_be_explicit_and_in_the_correct_list() {
        let server = server()
            .with_allowlists(
                vec!["example.com".into(), "Second.test".into()],
                vec!["chrome".into(), "firefox".into()],
                vec!["diting".into(), "edge".into()],
            )
            .unwrap();
        let request = |value| server.sync_request(serde_json::from_value(value).unwrap());
        for domain in ["example.com", "second.test"] {
            for from in ["chrome", "firefox"] {
                for to in ["diting", "edge"] {
                    let result = request(json!({"domain":domain,"from":from,"to":to})).unwrap();
                    assert_eq!(result.domains, [domain]);
                    assert_eq!(result.from.as_deref(), Some(from));
                    assert_eq!(result.to.as_deref(), Some(to));
                }
            }
        }
        for args in [
            json!({"domain":"example.com","from":"chrome"}),
            json!({"domain":"example.com","to":"edge"}),
            json!({"domain":"example.com","from":"edge","to":"chrome"}),
            json!({"domain":"sub.second.test","from":"chrome","to":"edge"}),
        ] {
            assert!(request(args).is_err());
        }
    }

    #[test]
    fn validates_every_entry_and_collapses_duplicates() {
        let scoped = |host: &str, source: &str, dest: &str| {
            server().with_allowlists(
                vec!["example.com".into(), host.into()],
                vec!["chrome".into(), source.into()],
                vec!["edge".into(), dest.into()],
            )
        };
        assert!(scoped("1password.com", "chrome", "edge").is_err());
        assert!(scoped("example.com", "cdp", "edge").is_err());
        assert!(scoped("example.com", "chrome", " ").is_err());
        let server = scoped("EXAMPLE.com.", "chrome", "edge").unwrap();
        let args = serde_json::from_value(json!({"domain":"example.com"})).unwrap();
        assert!(server.sync_request(args).is_ok());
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

    async fn spawn_http_server(api_key: Option<String>) -> String {
        spawn_http_server_with_origins(api_key, Vec::new()).await
    }

    async fn spawn_http_server_with_origins(
        api_key: Option<String>,
        allowed_origins: Vec<String>,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_http_router_with_origins(server(), api_key, allowed_origins);
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    fn init_payload() -> serde_json::Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        })
    }

    #[tokio::test]
    async fn http_health_and_unauthenticated_mcp_work() {
        let base = spawn_http_server(None).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let health = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let body: serde_json::Value = health.json().await.unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], env!("CARGO_PKG_NAME"));

        let init = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(init.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn http_mcp_enforces_api_key_while_health_stays_public() {
        let base = spawn_http_server(Some("secret-token".to_string())).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let health = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let missing = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let wrong = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("authorization", "Bearer wrong-token")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let bearer_ok = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("authorization", "Bearer secret-token")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(bearer_ok.status(), StatusCode::OK);

        let header_ok = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("x-api-key", "secret-token")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(header_ok.status(), StatusCode::OK);
    }

    #[test]
    fn non_loopback_bind_requires_api_key_unless_opted_in() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.20"));

        assert!(validate_bind_auth("127.0.0.1", None, false).is_ok());
        assert!(validate_bind_auth("localhost", None, false).is_ok());
        assert!(validate_bind_auth("::1", None, false).is_ok());
        assert!(validate_bind_auth("0.0.0.0", None, false).is_err());
        assert!(validate_bind_auth("0.0.0.0", Some("   "), false).is_err());
        assert!(validate_bind_auth("0.0.0.0", Some("secret"), false).is_ok());
        assert!(validate_bind_auth("0.0.0.0", None, true).is_ok());
    }

    #[tokio::test]
    async fn http_mcp_validates_origin_header() {
        assert!(valid_origin("http://localhost:3000", &[]));
        assert!(valid_origin("https://localhost", &[]));
        assert!(valid_origin("http://127.0.0.1:8080", &[]));
        assert!(valid_origin("http://[::1]:8080", &[]));
        assert!(!valid_origin("https://evil.example", &[]));
        assert!(!valid_origin("http://localhost.evil.example", &[]));
        assert!(!valid_origin("http://127.0.0.1.evil.example", &[]));
        assert!(!valid_origin("null", &[]));
        assert!(!valid_origin("javascript:alert(1)", &[]));
        assert!(valid_origin(
            "https://trusted.example",
            &["https://trusted.example/".to_string()],
        ));

        let base =
            spawn_http_server_with_origins(None, vec!["https://trusted.example".to_string()]).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let foreign = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("origin", "https://evil.example")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);

        let loopback = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("origin", "http://127.0.0.1:3000")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(loopback.status(), StatusCode::OK);

        let allowlisted = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("origin", "https://trusted.example")
            .json(&init_payload())
            .send()
            .await
            .unwrap();
        assert_eq!(allowlisted.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn http_mcp_enforces_body_limit() {
        let base = spawn_http_server(None).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let oversized = "x".repeat(MAX_BODY + 128);
        let resp = client
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .body(oversized)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn ssh_remote_sync_blocked_by_default_and_allowed_on_opt_in_or_scope() {
        let settings = Config::default().resolve(&Overrides::default()).unwrap();
        let unscoped = CookieBridgeServer::new(settings.clone());

        for payload in [
            json!({"domain": "example.com", "from": "ssh://devbox", "to": "diting"}),
            json!({"domain": "example.com", "from": "chrome", "to": "ssh://devbox"}),
            json!({"domain": "example.com", "from": "chrome", "to": "SSH://devbox"}),
        ] {
            let args: SyncCookiesArgs = serde_json::from_value(payload).unwrap();
            let err = unscoped.sync_request(args).unwrap_err();
            assert_eq!(err.code.0, -32602);
        }

        let opted_in = CookieBridgeServer::new(settings.clone()).with_remote_sync(true);
        let opt_in_args: SyncCookiesArgs = serde_json::from_value(json!({
            "domain": "example.com",
            "from": "chrome",
            "to": "ssh://devbox"
        }))
        .unwrap();
        let req = opted_in.sync_request(opt_in_args).unwrap();
        assert_eq!(req.to.as_deref(), Some("ssh://devbox"));

        let scoped = CookieBridgeServer::new(settings)
            .with_allowlists(
                vec!["example.com".into()],
                vec!["chrome".into()],
                vec!["ssh://devbox".into()],
            )
            .unwrap();
        let scoped_ok: SyncCookiesArgs = serde_json::from_value(json!({
            "domain": "example.com",
            "from": "chrome",
            "to": "ssh://devbox"
        }))
        .unwrap();
        assert!(scoped.sync_request(scoped_ok).is_ok());

        let scoped_other: SyncCookiesArgs = serde_json::from_value(json!({
            "domain": "example.com",
            "from": "chrome",
            "to": "ssh://other"
        }))
        .unwrap();
        assert!(scoped.sync_request(scoped_other).is_err());
    }

    #[test]
    fn all_mcp_tools_expose_annotations() {
        let tools = CookieBridgeServer::tool_router().list_all();
        assert_eq!(tools.len(), 5);
        for tool in tools {
            let ann = tool
                .annotations
                .as_ref()
                .unwrap_or_else(|| panic!("missing annotations on tool {}", tool.name));
            if tool.name == "sync_cookies" {
                assert_eq!(ann.read_only_hint, Some(false));
                assert_eq!(ann.destructive_hint, Some(true));
                assert_eq!(ann.idempotent_hint, Some(false));
                assert_eq!(ann.open_world_hint, Some(true));
            } else {
                assert_eq!(ann.read_only_hint, Some(true));
                assert_eq!(ann.destructive_hint, Some(false));
                assert_eq!(ann.idempotent_hint, Some(true));
                assert_eq!(ann.open_world_hint, Some(false));
            }
        }
    }
}
