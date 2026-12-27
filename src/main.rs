//! CLI entry point for cookie-bridge.

#[cfg(feature = "remote-sync")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use cookie_bridge::config::{Config, Overrides};
use cookie_bridge::diting::DitingClient;
use cookie_bridge::{banner, browser, cdp, embedded, firefox, mcp, profile, proxy, safari, sync};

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
    /// Outbound proxy URL (http, https, socks5, socks5h, socks4, socks4a); overrides proxy env vars
    #[arg(long, global = true, value_name = "URL")]
    proxy: Option<String>,
    /// Comma-separated hostnames/CIDRs that bypass the proxy; overrides `NO_PROXY`/`no_proxy`
    #[arg(long, global = true, value_name = "LIST")]
    no_proxy: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sync one or more domains to Diting or another browser profile
    Sync(SyncArgs),
    /// Run the MCP server (stdio or Streamable HTTP)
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
    /// Manage the end-to-end encrypted (E2EE) sync vault for offline two-machine sync
    #[cfg(feature = "remote-sync")]
    Vault(VaultArgs),
    /// Show local X25519 identity and trusted remote peers
    #[cfg(feature = "remote-sync")]
    Peers(PeersArgs),
    /// Internal: export a framed cookie bundle to stdout (invoked over SSH)
    #[cfg(feature = "remote-sync")]
    #[command(name = "_pipe-export", hide = true)]
    PipeExport(PipeExportArgs),
    /// Internal: import a framed cookie bundle from stdin (invoked over SSH)
    #[cfg(feature = "remote-sync")]
    #[command(name = "_pipe-import", hide = true)]
    PipeImport(PipeImportArgs),
    /// Manage optional post-quantum, zero-knowledge encrypted backups
    #[cfg(feature = "pq-backup")]
    Backup(BackupArgs),
}

#[cfg(feature = "pq-backup")]
#[derive(Debug, Args)]
struct BackupArgs {
    #[command(subcommand)]
    command: BackupCommand,
}

#[cfg(feature = "pq-backup")]
#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Generate a hybrid ML-KEM-768 + X25519 backup keypair (optionally Argon2id-wrapped)
    Keygen {
        /// Output path for the local keyfile (default: ~/.config/cookie-bridge/backup.key)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Protect keyfile at rest with an Argon2id passphrase (prompted or env var)
        #[arg(long)]
        passphrase: bool,
        /// Store the passphrase in the OS keyring (`security` / `secret-tool`)
        #[arg(long)]
        keyring: bool,
        /// Overwrite an existing keyfile
        #[arg(long)]
        force: bool,
    },
    /// Configure an encrypted backup backend (folder, git, gist, or s3)
    Init {
        /// Storage backend: folder, git, gist, or s3
        #[arg(long)]
        backend: String,
        /// Destination (directory path, git remote URL, gist ID/"new", or `<s3://bucket/prefix>`)
        #[arg(long)]
        target: String,
        /// Path to the local backup keyfile
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Use OS keyring to retrieve keyfile passphrase
        #[arg(long = "use-keyring")]
        use_keyring: bool,
        /// Strictly opt-in: automatically push an encrypted backup after each `sync`
        #[arg(long = "auto-on-sync")]
        auto_on_sync: bool,
        /// Rolling snapshots to retain for folder/git backends (0 = keep all)
        #[arg(long = "keep-snapshots", default_value_t = 3)]
        keep_snapshots: usize,
        /// Optional S3-compatible endpoint (e.g. Cloudflare R2 / `MinIO`)
        #[arg(long = "s3-endpoint")]
        s3_endpoint: Option<String>,
        /// Optional S3 region
        #[arg(long = "s3-region")]
        s3_region: Option<String>,
        /// Optional GitHub Gist ID for in-place updates
        #[arg(long = "gist-id")]
        gist_id: Option<String>,
        /// Default domain allowlist for backups (repeatable)
        #[arg(long = "allow-domains")]
        allow_domains: Vec<String>,
    },
    /// Encrypt and upload a cookie snapshot to the configured backup backend
    Push {
        /// Domains to include (defaults to backup.toml `allowed_domains`)
        #[arg(long = "domains")]
        domains: Vec<String>,
        /// Source browser (defaults to auto-detected)
        #[arg(long, alias = "source")]
        from: Option<String>,
        /// Override backup keyfile path
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        #[command(flatten)]
        runtime: RuntimeArgs,
    },
    /// Download, decrypt, and import the latest matching backup snapshot
    Pull {
        /// Domains to restore (defaults to all domains in snapshot, still filtered by policy)
        #[arg(long = "domains")]
        domains: Vec<String>,
        /// Destination browser (diting, chrome, brave, firefox, ...)
        #[arg(long, alias = "target")]
        to: Option<String>,
        /// Write cookies into the target browser profile DB instead of CDP
        #[arg(long = "write-profile")]
        write_profile: bool,
        /// Preview without writing cookies
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Override backup keyfile path
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        #[command(flatten)]
        runtime: RuntimeArgs,
    },
    /// Show backup config, local key status, and remote opaque blob inventory
    Status {
        /// Emit JSON output
        #[arg(long)]
        json: bool,
        /// Override backup keyfile path
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
    },
    /// Download and cryptographically verify backup snapshots without importing cookies
    Verify {
        /// Override backup keyfile path
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
    },
    /// Generate a new hybrid backup keypair and rotate the keyfile (backs up old key)
    RotateKey {
        /// Override backup keyfile path
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Protect the new keyfile with an Argon2id passphrase
        #[arg(long)]
        passphrase: bool,
        /// Store the new passphrase in the OS keyring
        #[arg(long)]
        keyring: bool,
    },
}

#[cfg(feature = "remote-sync")]
#[derive(Debug, Args)]
struct PeersArgs {
    /// Emit JSON instead of a human-readable summary
    #[arg(long)]
    json: bool,
}

#[cfg(feature = "remote-sync")]
#[derive(Debug, Args)]
struct PipeExportArgs {
    #[arg(long = "domains", required = true)]
    domains: Vec<String>,
    #[command(flatten)]
    runtime: RuntimeArgs,
    #[arg(long, alias = "source")]
    from: Option<String>,
}

#[cfg(feature = "remote-sync")]
#[derive(Debug, Args)]
struct PipeImportArgs {
    #[arg(long = "domains", required = true)]
    domains: Vec<String>,
    #[command(flatten)]
    runtime: RuntimeArgs,
    #[arg(long, alias = "target")]
    to: Option<String>,
    #[arg(long = "target-profile")]
    target_profile: Option<PathBuf>,
    #[arg(long = "target-binary")]
    target_binary: Option<PathBuf>,
    #[arg(long = "write-profile")]
    write_profile: bool,
    #[arg(long = "dry-run")]
    dry_run: bool,
}

#[cfg(feature = "remote-sync")]
#[derive(Debug, Args)]
struct VaultArgs {
    #[command(subcommand)]
    command: VaultCommand,
}

#[cfg(feature = "remote-sync")]
#[derive(Debug, Subcommand)]
enum VaultCommand {
    /// Initialize a local identity and point cookie-bridge at a synced vault directory
    Init {
        /// Synced folder path (`iCloud` Drive, Dropbox, `OneDrive`, Syncthing, or private Git repo)
        #[arg(long)]
        dir: PathBuf,
        /// Friendly name for this machine (defaults to hostname or "local")
        #[arg(long)]
        name: Option<String>,
        /// Default snapshot TTL (e.g. 24h, 7d, 30m)
        #[arg(long, default_value = "24h")]
        ttl: String,
    },
    /// Trust another machine's public key and optionally scope its allowed domains
    Pair {
        /// Peer's `cb-key:<base64>` public key
        #[arg(long)]
        key: String,
        /// Friendly name for the peer (e.g. home, office)
        #[arg(long)]
        name: String,
        /// Domains allowed from this peer (repeatable)
        #[arg(long = "allow-domains")]
        allow_domains: Vec<String>,
    },
    /// Remove a trusted peer by name
    Unpair {
        /// Peer name to remove
        name: String,
    },
    /// Show vault directory, local identity fingerprint, paired peers, and snapshot counts
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Encrypt and write a snapshot for trusted peer(s) into the vault directory
    Push {
        /// Domains to export (e.g. github.com vercel.com)
        #[arg(required = true)]
        domains: Vec<String>,
        /// Source browser (defaults to auto-detected)
        #[arg(long, alias = "source")]
        from: Option<String>,
        /// Override snapshot TTL (e.g. 12h, 24h, 7d)
        #[arg(long)]
        ttl: Option<String>,
        /// Encrypt only for this named peer (default: all paired peers)
        #[arg(long = "to-peer")]
        to_peer: Option<String>,
        #[command(flatten)]
        runtime: RuntimeArgs,
    },
    /// Decrypt valid snapshots addressed to this machine and import them locally
    Pull {
        /// Restrict import to these domains (intersected with each peer's allowlist)
        #[arg(long = "domains")]
        domains: Vec<String>,
        /// Destination (diting, chrome, brave, firefox, ...)
        #[arg(long, alias = "target")]
        to: Option<String>,
        #[arg(long = "write-profile")]
        write_profile: bool,
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Keep snapshot files after importing (default deletes them on success)
        #[arg(long)]
        keep: bool,
        #[command(flatten)]
        runtime: RuntimeArgs,
    },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum McpTransport {
    /// Standard input/output JSON-RPC transport (default)
    Stdio,
    /// Streamable HTTP transport exposing `/mcp` and `/health`
    Http,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct McpArgs {
    /// MCP transport mode (`stdio` or `http`)
    #[arg(long, value_enum, default_value_t = McpTransport::Stdio)]
    transport: McpTransport,
    /// Shorthand for `--transport http`
    #[arg(long)]
    http: bool,
    /// Bind host for Streamable HTTP mode
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Bind port for Streamable HTTP mode
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Optional Bearer / X-API-Key required on `/mcp` in Streamable HTTP mode
    #[arg(long, env = "MCP_API_KEY")]
    api_key: Option<String>,
    /// Allow binding to a non-loopback host without `MCP_API_KEY` (unsafe; default: false)
    #[arg(long, env = "MCP_ALLOW_UNAUTHENTICATED", default_value_t = false)]
    allow_unauthenticated: bool,
    /// Additional comma-separated allowed Origin headers for browser/DNS-rebinding protection
    #[arg(long, env = "MCP_ALLOWED_ORIGINS", value_delimiter = ',')]
    allowed_origins: Vec<String>,
    /// Allow remote `ssh://` endpoints in MCP `sync_cookies` without an explicit launch scope
    #[arg(long, env = "COOKIE_BRIDGE_ALLOW_REMOTE_SYNC", default_value_t = false)]
    allow_remote_sync: bool,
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
            #[cfg(feature = "remote-sync")]
            Command::Vault(args) => !matches!(args.command, VaultCommand::Status { json: true }),
            #[cfg(feature = "remote-sync")]
            Command::Peers(args) => !args.json,
            #[cfg(feature = "remote-sync")]
            Command::PipeExport(_) | Command::PipeImport(_) => false,
            #[cfg(feature = "pq-backup")]
            Command::Backup(args) => {
                !matches!(args.command, BackupCommand::Status { json: true, .. })
            }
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
    match Box::pin(run(cli)).await {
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
    proxy::set_cli_overrides(cli.proxy.clone(), cli.no_proxy.clone());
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
        #[cfg(feature = "remote-sync")]
        Command::Vault(args) => vault_command(args, cli.config.as_deref()).await,
        #[cfg(feature = "remote-sync")]
        Command::Peers(args) => peers_command(&args),
        #[cfg(feature = "remote-sync")]
        Command::PipeExport(args) => pipe_export_command(args, cli.config.as_deref()).await,
        #[cfg(feature = "remote-sync")]
        Command::PipeImport(args) => pipe_import_command(args, cli.config.as_deref()).await,
        #[cfg(feature = "pq-backup")]
        Command::Backup(args) => Box::pin(backup_command(args, cli.config.as_deref())).await,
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
    #[cfg(feature = "pq-backup")]
    let backup_domains = args.domains.clone();
    #[cfg(feature = "pq-backup")]
    let backup_from = args.from.clone();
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

    let status = print_results(results, args.json);
    #[cfg(feature = "pq-backup")]
    if status.is_ok()
        && !args.dry_run
        && let Err(err) = maybe_auto_backup(
            config_path,
            &settings,
            &backup_domains,
            backup_from.as_deref(),
        )
        .await
    {
        tracing::warn!("auto_on_sync backup failed: {err:#}");
    }
    status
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
    let mut server =
        mcp::CookieBridgeServer::new(settings).with_remote_sync(args.allow_remote_sync);
    if !args.domain.is_empty() {
        server = server.with_allowlists(args.domain, args.from, args.to)?;
    }
    let use_http = args.http || args.transport == McpTransport::Http;
    if use_http {
        server
            .serve_http_with_options(mcp::HttpServeOptions {
                host: args.host,
                port: args.port,
                api_key: args.api_key,
                allow_unauthenticated: args.allow_unauthenticated,
                allowed_origins: args.allowed_origins,
                dry_run: args.dry_run,
                profile: args.runtime.profile,
                chromium: args.runtime.chromium,
            })
            .await
    } else {
        server
            .serve_stdio(args.dry_run, args.runtime.profile, args.runtime.chromium)
            .await
    }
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

#[cfg(feature = "remote-sync")]
fn peers_command(args: &PeersArgs) -> Result<()> {
    use cookie_bridge::peers::{PeerStore, default_peers_path, key_fingerprint, parse_public_key};
    let path = default_peers_path();
    let store = PeerStore::load(&path)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&store)?);
        return Ok(());
    }
    println!("peers file: {}", path.display());
    if let Some(ref local) = store.local {
        let fp = parse_public_key(&local.public_key)
            .map(|k| key_fingerprint(&k))
            .unwrap_or_default();
        println!("local: {} ({fp})", local.name);
        println!("  public key: {}", local.public_key);
    } else {
        println!("local: (not initialized; run `cookie-bridge vault init --dir <PATH>`)");
    }
    if store.peers.is_empty() {
        println!("trusted peers: none");
    } else {
        println!("trusted peers ({}):", store.peers.len());
        for peer in &store.peers {
            let fp = parse_public_key(&peer.public_key)
                .map(|k| key_fingerprint(&k))
                .unwrap_or_default();
            let allow = if peer.allow_domains.is_empty() {
                "none".to_string()
            } else {
                peer.allow_domains.join(", ")
            };
            println!("  {} ({fp}) allow=[{allow}]", peer.name);
        }
    }
    Ok(())
}

#[cfg(feature = "remote-sync")]
async fn pipe_export_command(args: PipeExportArgs, config_path: Option<&Path>) -> Result<()> {
    use cookie_bridge::remote_proto::{Frame, write_frame};
    let (_, settings) = load_settings(config_path, &args.runtime)?;
    let bundle = sync::export_cookies_bundle(
        &settings,
        args.from.as_deref(),
        Some(settings.profile.as_path()),
        Some(settings.chromium.as_path()),
        &args.domains,
    )
    .await?;
    let mut stdout = tokio::io::stdout();
    write_frame(&mut stdout, &Frame::Bundle(bundle)).await
}

#[cfg(feature = "remote-sync")]
async fn pipe_import_command(args: PipeImportArgs, config_path: Option<&Path>) -> Result<()> {
    use cookie_bridge::remote_proto::{Frame, SyncAck, read_frame, write_frame};
    let (_, settings) = load_settings(config_path, &args.runtime)?;
    let stdin = tokio::io::stdin();
    let mut reader = tokio::io::BufReader::new(stdin);
    let Frame::Bundle(bundle) = read_frame(&mut reader).await? else {
        anyhow::bail!("expected cookie bundle frame on stdin");
    };
    let received_count = bundle.cookies.len();
    let (results, rejected_count) = sync::import_cookies_bundle(
        &settings,
        args.to.as_deref(),
        args.target_profile.as_deref(),
        args.target_binary.as_deref(),
        args.write_profile,
        args.dry_run,
        &args.domains,
        "ssh-pipe",
        bundle.cookies.clone(),
    )
    .await?;
    let ok = results.iter().all(|r| r.error.is_none());
    let imported_count = results.iter().map(|r| r.cookie_count).sum();
    let message = results.iter().find_map(|r| r.error.clone());
    let mut stdout = tokio::io::stdout();
    write_frame(
        &mut stdout,
        &Frame::Ack(SyncAck {
            ok,
            received_count,
            imported_count,
            rejected_count,
            message,
        }),
    )
    .await
}

#[cfg(feature = "remote-sync")]
#[allow(clippy::too_many_lines)]
async fn vault_command(args: VaultArgs, config_path: Option<&Path>) -> Result<()> {
    use cookie_bridge::peers::{PeerStore, default_peers_path, key_fingerprint, parse_public_key};
    use cookie_bridge::remote_proto::{filter_incoming, merge_cookies, now_unix_secs};
    use cookie_bridge::vault::{
        VaultConfig, default_vault_config_path, list_snapshots, load_default_context,
        load_incoming_for_local, parse_ttl, seal_bundle, write_envelope_atomic,
    };

    match args.command {
        VaultCommand::Init { dir, name, ttl } => {
            let ttl_secs = parse_ttl(&ttl)?;
            std::fs::create_dir_all(&dir)?;
            let vault_cfg = VaultConfig {
                vault_dir: dir.clone(),
                default_ttl_secs: ttl_secs,
            };
            let vault_cfg_path = default_vault_config_path();
            vault_cfg.save(&vault_cfg_path)?;

            let peers_path = default_peers_path();
            let mut store = PeerStore::load(&peers_path)?;
            let machine_name = name.unwrap_or_else(|| {
                std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("COMPUTERNAME"))
                    .unwrap_or_else(|_| "local".to_string())
            });
            let local = store.ensure_local(&machine_name)?.clone();
            store.save(&peers_path)?;
            let fp = key_fingerprint(&parse_public_key(&local.public_key)?);
            println!("vault initialized: {}", dir.display());
            println!("config: {}", vault_cfg_path.display());
            println!("local identity: {} ({fp})", local.name);
            println!("share this key with your other machine:");
            println!("  {}", local.public_key);
            Ok(())
        }
        VaultCommand::Pair {
            key,
            name,
            allow_domains,
        } => {
            let peers_path = default_peers_path();
            let mut store = PeerStore::load(&peers_path)?;
            let entry = store.add_peer(&name, &key, &allow_domains)?;
            store.save(&peers_path)?;
            let fp = key_fingerprint(&parse_public_key(&entry.public_key)?);
            println!("paired peer '{}' ({fp})", entry.name);
            if entry.allow_domains.is_empty() {
                println!(
                    "  note: no --allow-domains set; incoming cookies from this peer will be rejected until you set them"
                );
            } else {
                println!("  allow-domains: {}", entry.allow_domains.join(", "));
            }
            Ok(())
        }
        VaultCommand::Unpair { name } => {
            let peers_path = default_peers_path();
            let mut store = PeerStore::load(&peers_path)?;
            if store.remove_peer(&name) {
                store.save(&peers_path)?;
                println!("unpaired peer '{name}'");
                Ok(())
            } else {
                anyhow::bail!("no paired peer named '{name}'")
            }
        }
        VaultCommand::Status { json } => {
            let (vault_cfg, store, _) = load_default_context()?;
            let snapshots = list_snapshots(&vault_cfg.vault_dir)?;
            let now = now_unix_secs();
            let active = snapshots
                .iter()
                .filter(|(_, e)| e.expires_at == 0 || now <= e.expires_at)
                .count();
            let expired = snapshots.len() - active;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "vault_dir": vault_cfg.vault_dir,
                        "default_ttl_secs": vault_cfg.default_ttl_secs,
                        "local": store.local.as_ref().map(|l| serde_json::json!({
                            "name": l.name,
                            "public_key": l.public_key,
                        })),
                        "peers": store.peers,
                        "snapshots_active": active,
                        "snapshots_expired": expired,
                    }))?
                );
                return Ok(());
            }
            println!("vault dir: {}", vault_cfg.vault_dir.display());
            println!("default ttl: {}s", vault_cfg.default_ttl_secs);
            if let Some(ref local) = store.local {
                let fp = parse_public_key(&local.public_key)
                    .map(|k| key_fingerprint(&k))
                    .unwrap_or_default();
                println!("local: {} ({fp})", local.name);
            }
            println!("paired peers: {}", store.peers.len());
            println!("snapshots: {active} active, {expired} expired");
            Ok(())
        }
        VaultCommand::Push {
            domains,
            from,
            ttl,
            to_peer,
            runtime,
        } => {
            let (vault_cfg, store, _) = load_default_context()?;
            let local = store
                .local
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("local identity missing; run `vault init` first"))?;
            let ttl_secs = match ttl {
                Some(ref s) => parse_ttl(s)?,
                None => vault_cfg.default_ttl_secs,
            };
            let (_, settings) = load_settings(config_path, &runtime)?;
            let bundle = sync::export_cookies_bundle(
                &settings,
                from.as_deref(),
                Some(settings.profile.as_path()),
                Some(settings.chromium.as_path()),
                &domains,
            )
            .await?;
            let targets: Vec<_> = if let Some(ref name) = to_peer {
                let peer = store
                    .find_by_name(name)
                    .ok_or_else(|| anyhow::anyhow!("unknown peer '{name}'"))?;
                vec![peer]
            } else {
                store.peers.iter().collect()
            };
            if targets.is_empty() {
                anyhow::bail!("no paired peers; run `cookie-bridge vault pair` first");
            }
            for peer in targets {
                let recipient_pk = parse_public_key(&peer.public_key)?;
                let envelope = seal_bundle(
                    &bundle,
                    &local.name,
                    &local.public_key,
                    &peer.name,
                    &recipient_pk,
                    ttl_secs,
                )?;
                let path = write_envelope_atomic(&vault_cfg.vault_dir, &envelope)?;
                println!(
                    "pushed {} cookie{} for {} -> {} ({})",
                    bundle.cookies.len(),
                    plural(bundle.cookies.len()),
                    bundle.domains.join(", "),
                    peer.name,
                    path.display()
                );
            }
            Ok(())
        }
        VaultCommand::Pull {
            domains,
            to,
            write_profile,
            dry_run,
            keep,
            runtime,
        } => {
            let (vault_cfg, store, _) = load_default_context()?;
            let (_, settings) = load_settings(config_path, &runtime)?;
            let (incoming, skipped_expired) =
                load_incoming_for_local(&vault_cfg.vault_dir, &store)?;
            if skipped_expired > 0 {
                println!(
                    "cleaned up {skipped_expired} expired snapshot{}",
                    plural(skipped_expired)
                );
            }
            if incoming.is_empty() {
                println!("no new snapshots addressed to this machine");
                return Ok(());
            }
            let mut merged_cookies = Vec::new();
            let mut effective_domains = Vec::new();
            let mut consumed_paths = Vec::new();
            let mut total_rejected = 0usize;

            for snap in incoming {
                let path = snap.path;
                let sender_name = snap.sender_name;
                let bundle = snap.bundle;
                let allow_domains = snap.allow_domains;
                let allowed: Vec<String> = if domains.is_empty() {
                    allow_domains
                } else {
                    domains
                        .iter()
                        .filter(|d| allow_domains.iter().any(|a| a.eq_ignore_ascii_case(d)))
                        .cloned()
                        .collect()
                };
                let (accepted, rejected) =
                    filter_incoming(bundle.cookies.clone(), &allowed, &settings.blocked_domains);
                total_rejected += rejected;
                println!(
                    "decrypted snapshot from '{sender_name}': {} accepted, {rejected} rejected",
                    accepted.len()
                );
                for d in allowed {
                    if !effective_domains.contains(&d) {
                        effective_domains.push(d);
                    }
                }
                merged_cookies = merge_cookies(merged_cookies, accepted);
                consumed_paths.push(path);
            }
            if effective_domains.is_empty() || merged_cookies.is_empty() {
                println!("no accepted cookies to import ({total_rejected} rejected by policy)");
                return Ok(());
            }
            let (results, _) = sync::import_cookies_bundle(
                &settings,
                to.as_deref(),
                runtime.profile.as_deref(),
                runtime.chromium.as_deref(),
                write_profile,
                dry_run,
                &effective_domains,
                "vault",
                merged_cookies,
            )
            .await?;
            let all_ok = results.iter().all(|r| r.error.is_none());
            print_results(results, false)?;
            if all_ok && !keep && !dry_run {
                for path in consumed_paths {
                    let _ = std::fs::remove_file(&path);
                }
            }
            if all_ok {
                Ok(())
            } else {
                anyhow::bail!("one or more domains failed to import")
            }
        }
    }
}

#[cfg(feature = "pq-backup")]
async fn maybe_auto_backup(
    _config_path: Option<&std::path::Path>,
    settings: &cookie_bridge::config::Settings,
    domains: &[String],
    from: Option<&str>,
) -> Result<()> {
    use cookie_bridge::pq_backup::{
        BackupConfig, BackupKeypair, default_backup_config_path, load_keyfile, random_blob_id,
        resolve_passphrase, seal_backup,
    };
    use cookie_bridge::pq_backup_store::push_envelope;

    let cfg_path = default_backup_config_path();
    if !cfg_path.exists() {
        return Ok(());
    }
    let cfg = BackupConfig::load(&cfg_path)?;
    if !cfg.auto_on_sync {
        return Ok(());
    }
    let effective_domains: Vec<String> = if domains.is_empty() {
        cfg.allowed_domains.clone()
    } else {
        domains.to_vec()
    };
    if effective_domains.is_empty() {
        return Ok(());
    }

    let key_path = cfg.resolved_key_file(None);
    let keyfile = load_keyfile(&key_path)?;
    let pass = if keyfile.encrypted {
        resolve_passphrase(None, Some(&keyfile.key_id), cfg.use_keyring, false, false)?
    } else {
        None
    };
    let kp = BackupKeypair::from_keyfile(&keyfile, pass.as_deref().map(String::as_str))?;
    let bundle = sync::export_cookies_bundle(
        settings,
        from,
        Some(settings.profile.as_path()),
        Some(settings.chromium.as_path()),
        &effective_domains,
    )
    .await?;
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "local".to_string());
    let envelope = seal_backup(&kp.public_key(), &bundle, &host, &random_blob_id())?;
    let dest = push_envelope(&cfg, &envelope).await?;
    eprintln!("auto-backup pushed encrypted snapshot to {dest}");
    Ok(())
}

#[cfg(feature = "pq-backup")]
#[allow(clippy::too_many_lines)]
async fn backup_command(args: BackupArgs, config_path: Option<&std::path::Path>) -> Result<()> {
    use cookie_bridge::pq_backup::{
        BackupConfig, BackupKeypair, default_backup_config_path, default_key_file_path,
        keyring_set, load_keyfile, open_backup, random_blob_id, resolve_passphrase, seal_backup,
    };
    use cookie_bridge::pq_backup_store::{list_envelopes, push_envelope};
    use cookie_bridge::remote_proto::filter_incoming;

    match args.command {
        BackupCommand::Keygen {
            out,
            passphrase,
            keyring,
            force,
        } => {
            let path = out.unwrap_or_else(default_key_file_path);
            if path.exists() && !force {
                anyhow::bail!(
                    "keyfile already exists at {} (pass --force to overwrite)",
                    path.display()
                );
            }
            let kp = BackupKeypair::generate();
            let pass = if passphrase {
                resolve_passphrase(None, Some(&kp.key_id), false, true, true)?
            } else {
                None
            };
            kp.save_to_path(&path, pass.as_deref().map(String::as_str))?;
            if keyring && let Some(p) = pass.as_deref() {
                keyring_set(&kp.key_id, p)?;
                println!("stored passphrase in OS keyring for key {}", kp.key_id);
            }
            println!(
                "generated hybrid ML-KEM-768 + X25519 backup key {}",
                kp.key_id
            );
            println!(
                "keyfile: {} (mode 0600, NEVER upload this file)",
                path.display()
            );
            println!(
                "protected at rest: {}",
                if pass.is_some() {
                    "Argon2id passphrase"
                } else {
                    "file permissions only"
                }
            );
            Ok(())
        }
        BackupCommand::Init {
            backend,
            target,
            key_file,
            use_keyring,
            auto_on_sync,
            keep_snapshots,
            s3_endpoint,
            s3_region,
            gist_id,
            allow_domains,
        } => {
            let backend = backend.to_ascii_lowercase();
            if !matches!(backend.as_str(), "folder" | "git" | "gist" | "s3") {
                anyhow::bail!(
                    "unsupported backend `{backend}` (expected folder, git, gist, or s3)"
                );
            }
            let cfg = BackupConfig {
                backend,
                target,
                key_file,
                use_keyring,
                auto_on_sync,
                keep_snapshots,
                s3_endpoint,
                s3_region,
                s3_bucket: None,
                s3_prefix: None,
                gist_id,
                allowed_domains: allow_domains,
            };
            let cfg_path = default_backup_config_path();
            cfg.save(&cfg_path)?;
            println!("backup config saved: {}", cfg_path.display());
            println!("backend: {} -> {}", cfg.backend, cfg.target);
            println!("auto_on_sync: {}", cfg.auto_on_sync);
            Ok(())
        }
        BackupCommand::Push {
            domains,
            from,
            key_file,
            runtime,
        } => {
            let cfg = BackupConfig::load(&default_backup_config_path())?;
            let (_, settings) = load_settings(config_path, &runtime)?;
            let effective_domains = if domains.is_empty() {
                cfg.allowed_domains.clone()
            } else {
                domains
            };
            if effective_domains.is_empty() {
                anyhow::bail!("specify --domains or configure allowed_domains in backup.toml");
            }
            let key_path = cfg.resolved_key_file(key_file.as_deref());
            let kf = load_keyfile(&key_path)?;
            let pass = if kf.encrypted {
                resolve_passphrase(None, Some(&kf.key_id), cfg.use_keyring, true, false)?
            } else {
                None
            };
            let kp = BackupKeypair::from_keyfile(&kf, pass.as_deref().map(String::as_str))?;
            let bundle = sync::export_cookies_bundle(
                &settings,
                from.as_deref(),
                runtime.profile.as_deref(),
                runtime.chromium.as_deref(),
                &effective_domains,
            )
            .await?;
            let host = std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "local".to_string());
            let blob_id = random_blob_id();
            let envelope = seal_backup(&kp.public_key(), &bundle, &host, &blob_id)?;
            let dest = push_envelope(&cfg, &envelope).await?;
            println!(
                "pushed encrypted backup {blob_id} (key {}, {} {}) -> {dest}",
                kp.key_id,
                bundle.cookies.len(),
                plural(bundle.cookies.len())
            );
            Ok(())
        }
        BackupCommand::Pull {
            domains,
            to,
            write_profile,
            dry_run,
            key_file,
            runtime,
        } => {
            let cfg = BackupConfig::load(&default_backup_config_path())?;
            let (_, settings) = load_settings(config_path, &runtime)?;
            let key_path = cfg.resolved_key_file(key_file.as_deref());
            let kf = load_keyfile(&key_path)?;
            let pass = if kf.encrypted {
                resolve_passphrase(None, Some(&kf.key_id), cfg.use_keyring, true, false)?
            } else {
                None
            };
            let kp = BackupKeypair::from_keyfile(&kf, pass.as_deref().map(String::as_str))?;
            let blobs = list_envelopes(&cfg).await?;
            if blobs.is_empty() {
                println!(
                    "no encrypted backup blobs found at {} ({})",
                    cfg.backend, cfg.target
                );
                return Ok(());
            }
            let matching = blobs
                .into_iter()
                .find(|(meta, _)| meta.key_id == kp.key_id)
                .ok_or_else(|| anyhow::anyhow!("no backup blob matches local key {}", kp.key_id))?;
            let opened = open_backup(&matching.1, &kp)?;
            let allowed = if domains.is_empty() {
                opened.bundle.domains.clone()
            } else {
                domains
            };
            let (accepted, rejected) = filter_incoming(
                opened.bundle.cookies.clone(),
                &allowed,
                &settings.blocked_domains,
            );
            println!(
                "decrypted backup {} from '{}': {} accepted, {rejected} rejected",
                matching.0.name,
                opened.source_host,
                accepted.len()
            );
            if accepted.is_empty() {
                return Ok(());
            }
            let (results, _) = sync::import_cookies_bundle(
                &settings,
                to.as_deref(),
                runtime.profile.as_deref(),
                runtime.chromium.as_deref(),
                write_profile,
                dry_run,
                &allowed,
                "pq-backup",
                accepted,
            )
            .await?;
            print_results(results, false)
        }
        BackupCommand::Status { json, key_file } => {
            let cfg_path = default_backup_config_path();
            let cfg = BackupConfig::load(&cfg_path)?;
            let key_path = cfg.resolved_key_file(key_file.as_deref());
            let kf = load_keyfile(&key_path).ok();
            let blobs = list_envelopes(&cfg).await.unwrap_or_default();
            if json {
                let items: Vec<_> = blobs
                    .iter()
                    .map(|(m, _)| {
                        serde_json::json!({
                            "name": m.name,
                            "key_id": m.key_id,
                            "size_bytes": m.size_bytes,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "config": cfg_path.display().to_string(),
                        "backend": cfg.backend,
                        "target": cfg.target,
                        "auto_on_sync": cfg.auto_on_sync,
                        "key_file": key_path.display().to_string(),
                        "key_id": kf.as_ref().map(|k| &k.key_id),
                        "key_encrypted": kf.as_ref().map(|k| k.encrypted),
                        "blobs": items,
                    }))?
                );
                return Ok(());
            }
            println!("config: {}", cfg_path.display());
            println!("backend: {} -> {}", cfg.backend, cfg.target);
            println!("auto_on_sync: {}", cfg.auto_on_sync);
            if let Some(k) = kf {
                println!(
                    "local key: {} (encrypted: {})",
                    k.key_id,
                    if k.encrypted { "yes (Argon2id)" } else { "no" }
                );
            } else {
                println!("local key: not found at {}", key_path.display());
            }
            println!("stored blobs: {}", blobs.len());
            for (meta, _) in blobs {
                println!(
                    "  {} (key {}, {} bytes)",
                    meta.name, meta.key_id, meta.size_bytes
                );
            }
            Ok(())
        }
        BackupCommand::Verify { key_file } => {
            let cfg = BackupConfig::load(&default_backup_config_path())?;
            let key_path = cfg.resolved_key_file(key_file.as_deref());
            let kf = load_keyfile(&key_path)?;
            let pass = if kf.encrypted {
                resolve_passphrase(None, Some(&kf.key_id), cfg.use_keyring, true, false)?
            } else {
                None
            };
            let kp = BackupKeypair::from_keyfile(&kf, pass.as_deref().map(String::as_str))?;
            let blobs = list_envelopes(&cfg).await?;
            let mut ok_count = 0usize;
            for (meta, env) in blobs {
                if meta.key_id != kp.key_id {
                    println!("SKIP {} (encrypted for key {})", meta.name, meta.key_id);
                    continue;
                }
                let opened = open_backup(&env, &kp)?;
                ok_count += 1;
                println!(
                    "OK   {} ({} {}, host '{}')",
                    meta.name,
                    opened.bundle.cookies.len(),
                    plural(opened.bundle.cookies.len()),
                    opened.source_host
                );
            }
            println!("verified {ok_count} backup snapshot(s)");
            Ok(())
        }
        BackupCommand::RotateKey {
            key_file,
            passphrase,
            keyring,
        } => {
            let path = key_file.unwrap_or_else(default_key_file_path);
            let backup_path = if path.exists() {
                let old_id = load_keyfile(&path).map_or_else(|_| "old".to_string(), |k| k.key_id);
                let rotated = path.with_extension(format!("key.{old_id}.bak"));
                std::fs::copy(&path, &rotated)?;
                Some(rotated)
            } else {
                None
            };
            let kp = BackupKeypair::generate();
            let pass = if passphrase {
                resolve_passphrase(None, Some(&kp.key_id), false, true, true)?
            } else {
                None
            };
            kp.save_to_path(&path, pass.as_deref().map(String::as_str))?;
            if keyring && let Some(p) = pass.as_deref() {
                keyring_set(&kp.key_id, p)?;
            }
            if let Some(old) = backup_path {
                println!("archived previous key to {}", old.display());
            }
            println!("rotated backup key to {}", kp.key_id);
            println!("run `cookie-bridge backup push` to write a new snapshot with this key");
            Ok(())
        }
    }
}
