//! MCP stdio and Streamable HTTP server exposing the sync engine to agent clients.

use anyhow::{Context, Result, ensure};
use axum::extract::{Request, State};
use axum::http::StatusCode;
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
            dry_run: false,
            profile: None,
            chromium: None,
        }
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
        description = "Review app browser candidates and partitions. With cdp_url, list live pages and webviews on an authorized local DevTools endpoint. Scoped servers disable live discovery."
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
        let source = browser::resolve(
            args.from.as_deref(),
            self.profile.as_deref(),
            self.chromium.as_deref(),
        )
        .map_err(mcp_error)?;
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
        mut self,
        host: &str,
        port: u16,
        api_key: Option<String>,
        dry_run: bool,
        profile: Option<PathBuf>,
        chromium: Option<PathBuf>,
    ) -> Result<()> {
        self.configure_runtime(dry_run, profile, chromium)?;
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .with_context(|| format!("invalid listen address {host}:{port}"))?;
        let router = build_http_router(self, api_key);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding Streamable HTTP MCP server on {addr}"))?;
        tracing::info!("cookie-bridge Streamable HTTP MCP server listening on http://{addr}/mcp");
        axum::serve(listener, router)
            .await
            .context("running Streamable HTTP MCP server")?;
        Ok(())
    }
}

/// Build the Axum router exposing `/health` and Streamable HTTP `/mcp`.
pub fn build_http_router(server: CookieBridgeServer, api_key: Option<String>) -> Router {
    let api_key = api_key
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());

    let mcp_service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );

    let mcp_router = Router::new().nest_service("/mcp", mcp_service);
    let mcp_router = if let Some(expected_key) = api_key {
        mcp_router.layer(middleware::from_fn_with_state(
            Arc::new(expected_key),
            require_api_key,
        ))
    } else {
        mcp_router
    };

    Router::new()
        .route("/health", get(health_handler))
        .merge(mcp_router)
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_http_router(server(), api_key);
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
}
