//! CLI entry point for cookie-bridge.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use cookie_bridge::config::{Config, Overrides};
use cookie_bridge::diting::DitingClient;
use cookie_bridge::{banner, browser, cdp, embedded, firefox, mcp, profile, safari, sync};

#[derive(Debug, Parser)]
#[command(
    name = "cookie-bridge",
    version,
    about = "Sync browser cookies and login sessions across Chrome, Firefox, Safari, Diting, and AI IDEs",
    long_about = "Copy cookies for a named site between Chromium-family browsers, Firefox-family browsers, Safari (read-only), Diting, and AI IDE built-in preview browsers over local CDP. Cookies are decrypted by the source browser itself and never printed. 1Password is always blocked."
)]
struct Cli {
    /// Path to config.toml (default: platform config directory)
    #[arg(long, global = true, env = "COOKIE_BRIDGE_CONFIG", value_name = "PATH")]
    config: Option<PathBuf>,
    /// Suppress the interactive terminal ASCII banner
    #[arg(long, global = true)]
    no_banner: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sync one or more domains to Diting or another browser profile
    Sync(SyncArgs),
    /// Run the MCP stdio server
    Mcp(McpArgs),
    /// Show detected browsers, Diting health, and the effective blocklist
    Doctor(DoctorArgs),
    /// List cookie domains in a browser profile without decrypting values
    List(ListArgs),
    /// Print or initialise config.toml
    Config(ConfigArgs),
    /// List detected browsers and their source/target capability
    Browsers(BrowsersArgs),
    /// Review built-in app browsers and live CDP targets
    Targets(TargetsArgs),
    /// Relaunch a built-in app with a local `DevTools` port
    Launch(LaunchArgs),
}

#[derive(Debug, Args, Clone)]
struct RuntimeArgs {
    /// Source profile directory (usually .../Default)
    #[arg(long, alias = "source-profile")]
    profile: Option<PathBuf>,
    /// Source browser binary (Chromium-family sources)
    #[arg(long, alias = "source-binary")]
    chromium: Option<PathBuf>,
    /// Diting base URL
    #[arg(long)]
    diting_url: Option<String>,
}

impl RuntimeArgs {
    fn overrides(&self) -> Overrides {
        Overrides {
            profile: self.profile.clone(),
            chromium: self.chromium.clone(),
            diting_url: self.diting_url.clone(),
        }
    }
}

#[derive(Debug, Args)]
struct SyncArgs {
    /// Domains to sync, e.g. github.com or mail.google.com
    #[arg(required = true, value_name = "DOMAIN")]
    domains: Vec<String>,
    /// Landing URL for the Diting session (one domain only)
    #[arg(long)]
    url: Option<String>,
    /// Read cookies and print names/counts without creating a session
    #[arg(long)]
    dry_run: bool,
    /// Emit JSON instead of a human-readable summary
    #[arg(long)]
    json: bool,
    /// Source browser id or profile path (default: first detected)
    #[arg(long)]
    from: Option<String>,
    /// Target: diting (default), cdp, or a Chromium/Firefox browser ID or profile
    #[arg(long)]
    to: Option<String>,
    /// Target profile directory (for a browser target)
    #[arg(long)]
    target_profile: Option<PathBuf>,
    /// Target browser binary
    #[arg(long)]
    target_binary: Option<PathBuf>,
    /// Required to confirm writing into an existing browser profile
    #[arg(long)]
    write_profile: bool,
    /// Source `DevTools` URL for a running app, e.g. <http://127.0.0.1:9222>
    #[arg(long)]
    source_cdp: Option<String>,
    /// Target `DevTools` URL for a running app, e.g. <http://127.0.0.1:9222>
    #[arg(long)]
    target_cdp: Option<String>,
    /// CDP target id, title or URL substring (for built-in app browsers)
    #[arg(long)]
    cdp_target: Option<String>,
    #[command(flatten)]
    runtime: RuntimeArgs,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// Allow an exact hostname (repeatable, requires --from and --to)
    #[arg(long, requires_all = ["from", "to"])]
    domain: Vec<String>,
    /// Allow a source browser or profile (repeatable, no live CDP)
    #[arg(long, requires = "domain")]
    from: Vec<String>,
    /// Allow a destination browser, profile or Diting (repeatable, no live CDP)
    #[arg(long, requires = "domain")]
    to: Vec<String>,
    /// Force every sync to preview only, even if the client requests a write
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    runtime: RuntimeArgs,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

#[derive(Debug, Args)]
struct BrowsersArgs {
    /// Emit JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LaunchArgs {
    /// Built-in app ID from cookie-bridge targets, e.g. t3code, cursor, qoder
    id: String,
    /// Local `DevTools` port
    #[arg(long, default_value_t = 9222)]
    port: u16,
}

#[derive(Debug, Args)]
struct TargetsArgs {
    /// Only show one built-in app by name or ID (e.g. t3)
    #[arg(long, conflicts_with = "cdp_url")]
    app: Option<String>,
    /// Show live page targets at this `DevTools` URL
    #[arg(long)]
    cdp_url: Option<String>,
    /// Emit JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Source browser id or profile path
    #[arg(long)]
    from: Option<String>,
    /// Include blocked domains in the output
    #[arg(long)]
    include_blocked: bool,
    /// Emit JSON
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    runtime: RuntimeArgs,
}

#[derive(Debug, Args)]
struct ConfigArgs {
    /// Write a sample config if one does not exist
    #[arg(long)]
    init: bool,
}

impl Cli {
    fn should_show_banner(&self) -> bool {
        if self.no_banner || !banner::should_display_interactive() {
            return false;
        }
        match &self.command {
            Command::Mcp(_) => false,
            Command::Sync(args) => !args.json,
            Command::Doctor(_) | Command::Launch(_) => true,
            Command::List(args) => !args.json,
            Command::Config(args) => args.init,
            Command::Browsers(args) => !args.json,
            Command::Targets(args) => !args.json,
        }
    }
}

fn parse_cli() -> Cli {
    let mut cmd = Cli::command();
    if banner::should_attach_help_banner(
        std::env::args_os().map(|arg| arg.to_string_lossy().into_owned()),
    ) {
        cmd = cmd.before_help(banner::render(banner::color_enabled()));
    }
    let matches = cmd.get_matches();
    Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.exit())
}

fn main() -> ExitCode {
    let cli = parse_cli();
    let interactive = !matches!(cli.command, Command::Mcp(_));
    friendly_crash::builder!()
        .interactive(interactive)
        .run(|| run_cli(cli))
}

#[tokio::main]
async fn run_cli(cli: Cli) -> ExitCode {
    init_tracing();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

async fn run(cli: Cli) -> Result<()> {
    banner::print_if_enabled(cli.should_show_banner());
    match cli.command {
        Command::Sync(args) => sync_command(args, cli.config.as_deref()).await,
        Command::Mcp(args) => mcp_command(args, cli.config.as_deref()).await,
        Command::Doctor(args) => doctor_command(args, cli.config.as_deref()).await,
        Command::List(args) => list_command(&args, cli.config.as_deref()),
        Command::Config(args) => config_command(&args, cli.config.as_deref()),
        Command::Browsers(args) => browsers_command(&args),
        Command::Targets(args) => targets_command(&args).await,
        Command::Launch(args) => launch_command(&args).await,
    }
}

fn load_settings(
    config_path: Option<&std::path::Path>,
    runtime: &RuntimeArgs,
) -> Result<(Config, cookie_bridge::config::Settings)> {
    let loaded = Config::load(config_path)?;
    let settings = loaded.config.resolve(&runtime.overrides())?;
    Ok((loaded.config, settings))
}

async fn sync_command(args: SyncArgs, config_path: Option<&std::path::Path>) -> Result<()> {
    let (config, settings) = load_settings(config_path, &args.runtime)?;
    let mut runtime = args.runtime;
    if args.from.is_none() {
        runtime.profile = runtime.profile.or(config.chromium_profile);
        runtime.chromium = runtime.chromium.or(config.chromium_binary);
    }
    let results = sync::run(
        &settings,
        sync::SyncRequest {
            from: args.from,
            to: args.to,
            source_profile: runtime.profile,
            source_binary: runtime.chromium,
            target_profile: args.target_profile,
            target_binary: args.target_binary,
            write_profile: args.write_profile,
            source_cdp: args.source_cdp,
            target_cdp: args.target_cdp,
            cdp_target: args.cdp_target,
            domains: args.domains,
            url: args.url,
            dry_run: args.dry_run,
        },
    )
    .await?;

    print_results(results, args.json)
}

fn print_results(results: Vec<sync::DomainResult>, json: bool) -> Result<()> {
    let status = if results.iter().any(|r| r.error.is_some()) {
        Err(anyhow::anyhow!("one or more domains failed"))
    } else {
        Ok(())
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return status;
    }

    for result in results {
        if result.cookie_count == 0 {
            match result.error {
                Some(error) => println!("{}: {error}", result.domain),
                None => println!("{}: no cookies found", result.domain),
            }
            continue;
        }
        let names = result.cookie_names.join(", ");
        if result.dry_run {
            println!(
                "{}: {} cookie{} ({names}) [dry run]",
                result.domain,
                result.cookie_count,
                plural(result.cookie_count)
            );
            continue;
        }
        if let Some(session) = result.session_id {
            let verification = if result.verified {
                "verified".to_string()
            } else if result.missing.is_empty() {
                "not verified".to_string()
            } else {
                format!("missing: {}", result.missing.join(", "))
            };
            println!(
                "{}: {} cookie{} ({names})",
                result.domain,
                result.cookie_count,
                plural(result.cookie_count)
            );
            println!(
                "  -> Diting session {session} for {} ({verification})",
                result.landing_url
            );
        } else if result.profile_written {
            println!(
                "{}: {} cookie{} ({names})",
                result.domain,
                result.cookie_count,
                plural(result.cookie_count)
            );
            println!(
                "  -> {} ({} written{})",
                result.target,
                result.cookie_count,
                result
                    .backup
                    .as_ref()
                    .map(|backup| format!("; backup {}", backup.display()))
                    .unwrap_or_default()
            );
        } else if result.target.starts_with("cdp ") {
            let verification = if result.verified {
                "verified".to_string()
            } else if result.missing.is_empty() {
                "not verified".to_string()
            } else {
                format!("missing: {}", result.missing.join(", "))
            };
            println!(
                "{}: {} cookie{} ({names})",
                result.domain,
                result.cookie_count,
                plural(result.cookie_count)
            );
            println!("  -> {} ({verification})", result.target);
        } else if let Some(error) = result.error {
            println!("{}: {error}", result.domain);
        }
    }
    status
}

async fn mcp_command(args: McpArgs, config_path: Option<&std::path::Path>) -> Result<()> {
    let (_, settings) = load_settings(config_path, &args.runtime)?;
    let mut server = mcp::CookieBridgeServer::new(settings);
    if !args.domain.is_empty() {
        server = server.with_allowlists(args.domain, args.from, args.to)?;
    }
    server
        .serve_stdio(args.dry_run, args.runtime.profile, args.runtime.chromium)
        .await
}

async fn doctor_command(args: DoctorArgs, config_path: Option<&std::path::Path>) -> Result<()> {
    let loaded = Config::load(config_path)?;
    let settings = loaded.config.resolve(&args.runtime.overrides())?;
    println!("config: {}", loaded.path.display());
    println!(
        "config file: {}",
        if loaded.existed {
            "loaded"
        } else {
            "not present (using defaults)"
        }
    );
    println!("diting url: {}", settings.diting_url);
    println!("blocked domains: {}", settings.blocked_domains.join(", "));
    let diting = DitingClient::new(&settings.diting_url)?;
    match diting.health().await {
        Ok(health) => println!(
            "diting: {} ({})",
            health.status,
            health.version.as_deref().unwrap_or("unknown version")
        ),
        Err(error) => println!("diting: unreachable ({error:#})"),
    }
    let browsers = browser::detect_all();
    if browsers.is_empty() {
        println!("browsers: none detected; pass --from or --source-profile");
    } else {
        println!("browsers:");
        for item in browsers {
            println!(
                "  {:<12} {:<9} source={:<3} target={:<3} {}",
                item.id,
                match item.family {
                    browser::Family::Chromium => "chromium",
                    browser::Family::Firefox => "firefox",
                    browser::Family::Safari => "safari",
                },
                if item.can_source() { "yes" } else { "no" },
                if item.can_target() { "yes" } else { "no" },
                item.profile.as_deref().map_or_else(
                    || item.name.clone(),
                    |path| format!("{} ({})", item.name, path.display())
                )
            );
        }
    }
    Ok(())
}

fn list_command(args: &ListArgs, config_path: Option<&std::path::Path>) -> Result<()> {
    let (config, settings) = load_settings(config_path, &args.runtime)?;
    let mut runtime = args.runtime.clone();
    if args.from.is_none() {
        runtime.profile = runtime.profile.or(config.chromium_profile);
        runtime.chromium = runtime.chromium.or(config.chromium_binary);
    }
    let source = browser::resolve(
        args.from.as_deref(),
        runtime.profile.as_deref(),
        runtime.chromium.as_deref(),
    )?;
    let profile_path = source
        .profile
        .as_deref()
        .context("source browser has no profile")?;
    let domains = match source.family {
        browser::Family::Chromium => {
            profile::list_domains(profile_path, &settings.blocked_domains)?
        }
        browser::Family::Firefox => firefox::list_domains(profile_path, &settings.blocked_domains)?,
        browser::Family::Safari => safari::list_domains(profile_path, &settings.blocked_domains)?,
    };
    let domains: Vec<_> = domains
        .into_iter()
        .filter(|domain| args.include_blocked || !domain.blocked)
        .collect();
    if args.json {
        println!("{}", serde_json::to_string_pretty(&domains)?);
        return Ok(());
    }
    if domains.is_empty() {
        println!("no cookie domains found for {}", source.name);
        return Ok(());
    }
    println!("source: {}", source.name);
    println!("{:<40} {:>6}  STATUS", "DOMAIN", "COOKIES");
    for domain in domains {
        println!(
            "{:<40} {:>6}  {}",
            domain.domain,
            domain.count,
            if domain.blocked { "blocked" } else { "" }
        );
    }
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(clippy::unused_async))]
async fn launch_command(args: &LaunchArgs) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = args;
        anyhow::bail!(
            "launch helper is macOS-only; start the app with --remote-debugging-port manually"
        );
    }
    #[cfg(target_os = "macos")]
    {
        let target = embedded::detect()
            .into_iter()
            .find(|target| target.matches(&args.id))
            .with_context(|| {
                format!(
                    "unknown built-in app {:?}; run `cookie-bridge targets`",
                    args.id
                )
            })?;
        if target.launch.is_none() {
            anyhow::bail!(
                "{} has no supported DevTools launch integration",
                target.app
            );
        }
        let app = target.app_path.as_deref().with_context(|| {
            format!(
                "no app bundle detected for {}; launch it manually with --remote-debugging-port={}",
                target.app, args.port
            )
        })?;
        let output = std::process::Command::new("ps")
            .args(["-ax", "-o", "command="])
            .output()
            .context("listing processes")?;
        let processes = String::from_utf8_lossy(&output.stdout);
        if processes.contains(&app.to_string_lossy().to_string()) {
            anyhow::bail!(
                "{} is running; quit it, then run this command again",
                target.app
            );
        }
        anyhow::ensure!(args.port != 0, "choose a nonzero DevTools port");
        std::net::TcpListener::bind(("127.0.0.1", args.port))
            .context("DevTools port is already in use or unavailable")?;
        let status = std::process::Command::new("open")
            .arg("-a")
            .arg(app)
            .arg("--args")
            .arg(format!("--remote-debugging-port={}", args.port))
            .status()
            .context("running open")?;
        if !status.success() {
            anyhow::bail!("open exited with {status}");
        }
        let base = format!("http://127.0.0.1:{}", args.port);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        loop {
            match cdp::live_targets(&base).await {
                Ok(targets) if !targets.is_empty() => {
                    println!("{} is listening at {base}", target.app);
                    for live in targets {
                        println!("{}\t{}\t{}", live.id, live.title, live.url);
                    }
                    return Ok(());
                }
                _ if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Ok(_) => {
                    println!(
                        "{base} is reachable but has no page targets yet; open the embedded browser."
                    );
                    return Ok(());
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("could not reach {base}, the app may not support local DevTools")
                    });
                }
            }
        }
    }
}

async fn targets_command(args: &TargetsArgs) -> Result<()> {
    if let Some(base) = &args.cdp_url {
        let targets = cdp::live_targets(base).await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&targets)?);
        } else if targets.is_empty() {
            println!("no live page targets at {base}");
        } else {
            for target in targets {
                println!("{}\t{}\t{}", target.id, target.title, target.url);
            }
        }
        return Ok(());
    }
    let targets = embedded::matching(args.app.as_deref());
    if args.json {
        println!("{}", serde_json::to_string_pretty(&targets)?);
        return Ok(());
    }
    if targets.is_empty() {
        println!("no built-in app browsers detected");
        return Ok(());
    }
    for target in targets {
        println!("{} ({})", target.app, target.id);
        if let Some(path) = target.app_path {
            println!("  app: {}", path.display());
        }
        if let Some(path) = target.data_dir {
            println!("  data: {}", path.display());
        }
        if let Some(partition) = target.partition {
            println!("  partition: {partition}");
        }
        if let Some(path) = target.cookie_db {
            println!("  cookie db: {}", path.display());
        }
        if let Some(launch) = target.launch {
            println!("  launch: {launch}");
        }
        if let Some(note) = target.note {
            println!("  note: {note}");
        }
    }
    println!();
    println!("Launch helper: cookie-bridge launch <id> --port 9222");
    println!("Live sync: launch the app with --remote-debugging-port, run");
    println!("  cookie-bridge targets --cdp-url http://127.0.0.1:<port>");
    println!("then pass --to cdp --target-cdp <url> --cdp-target <id|title|url>.");
    Ok(())
}

fn browsers_command(args: &BrowsersArgs) -> Result<()> {
    let browsers = browser::detect_all();
    if args.json {
        println!("{}", serde_json::to_string_pretty(&browsers)?);
        return Ok(());
    }
    if browsers.is_empty() {
        println!("no browsers detected");
        return Ok(());
    }
    for item in browsers {
        println!(
            "{} ({}) family={:?} source={} target={}",
            item.name,
            item.id,
            item.family,
            item.can_source(),
            item.can_target()
        );
        if let Some(profile) = item.profile {
            println!("  profile: {}", profile.display());
        }
        if let Some(binary) = item.binary {
            println!("  binary:  {}", binary.display());
        }
    }
    Ok(())
}

fn config_command(args: &ConfigArgs, config_path: Option<&std::path::Path>) -> Result<()> {
    let loaded = Config::load(config_path)?;
    if args.init {
        if loaded.path.exists() {
            println!("config already exists: {}", loaded.path.display());
            return Ok(());
        }
        if let Some(parent) = loaded.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(&loaded.path, Config::sample_toml())
            .with_context(|| format!("writing {}", loaded.path.display()))?;
        println!("wrote {}", loaded.path.display());
        return Ok(());
    }
    println!("# {}", loaded.path.display());
    print!("{}", toml::to_string_pretty(&loaded.config)?);
    Ok(())
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}
