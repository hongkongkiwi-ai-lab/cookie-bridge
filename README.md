<div align="center">

# cookie-bridge

**Move browser logins between Chromium, Firefox, and AI browsers — one Rust binary.**

[![CI](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hongkongkiwi-ai-lab/cookie-bridge?style=flat-square&color=0e9488)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-0e9488?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-0e9488?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![MCP](https://img.shields.io/badge/MCP-stdio-0e9488?style=flat-square)](https://modelcontextprotocol.io)

</div>

Cookie Bridge copies cookies for explicitly named sites between your own local
browsers, or into a new [Diting](https://github.com/yinnho/diting) session.
It runs as a CLI, an [on-demand skill](#install-the-skill-for-t3-code-with-codex)
or an optional [MCP server](#mcp). A copy is a snapshot. It does not keep
profiles synchronized or guarantee that the site will accept the login.

**Treat cookies as credentials.** Use a disposable test account and a site
you control. Avoid email, banking, admin and password-manager accounts.
Keep output private, especially session IDs, site names and tab URLs.

## Quick start

After [installing the binary](#install), check the available profiles.
Replace `example.com` with your authorized test site and `firefox` with
the desired source ID.

```sh
cookie-bridge --version
cookie-bridge browsers
cookie-bridge sync --from firefox --to diting --dry-run example.com
```

The preview prints names and counts without creating a Diting session.
It still reads credentials. Chromium sources can launch a temporary browser
and navigate to the site. For an inventory without cookie access, use
`cookie-bridge targets --app t3 --json` to check app paths.

## Browser support

| Family | Browsers | Source | Target |
|---|---|---|---|
| Chromium | Chromium, ungoogled-chromium, Chrome, Edge, Brave, Vivaldi, Opera, Arc, ChatGPT Atlas, Perplexity Comet, Dia | Yes | Yes, when closed |
| Firefox | Firefox, Zen, LibreWolf, Waterfox, Mullvad Browser | Yes | Yes, when closed |
| WebKit | Safari | Read-only source (Full Disk Access required) | No |
| WebKit | Orion | No | No |
| Agent engine | Diting | No | New session |
| Embedded / Electron | T3 Code, ChatGPT/Codex, Claude, Antigravity, Cursor, Windsurf, VS Code | Compatible local CDP pages | Compatible local CDP pages |
| Embedded / JCEF | JetBrains IDEs | No (needs JetBrains JVM options) | No |
| Embedded / WebKit | PandaCode | No Chromium cookie store detected | No |
| Custom | Any standard Chromium profile | Yes | Yes, with `--target-profile` |

Discovery varies by platform. The [coding agent browser guide](AGENT-BROWSERS.md)
covers 25 products and distinguishes app inventory from live page access.
Browser IDs refer to local profiles. Embedded apps use the separate
[DevTools workflow](#built-in-app-browsers).

## Security first

- Cookie Bridge blocks `1password.com`, `1passwordusercontent.com`,
  `agilebits.com` and their subdomains. Configured blocks are additive.
- A named host includes its own cookies and applicable parent-domain
  cookies. Host-only cookies stay on their exact host. A parent-domain
  cookie can still grant access across sibling sites in the destination.
- Quit the destination browser before profile writes. Lock detection is
  best effort. Protect backups like the original database. Firefox stores
  plaintext values. Live DevTools writes have no backup.
- Use trusted local binaries. Keep Diting and DevTools on loopback.
  Anyone with access to the debugging endpoint may control its browser.

See [SECURITY.md](SECURITY.md) for the threat model.

## Install

### Homebrew (macOS and Linux)

```sh
brew tap hongkongkiwi-ai-lab/cookie-bridge
brew install cookie-bridge
```

### Cargo / crates.io

```sh
cargo install cookie-bridge --locked
# Or from a tagged Git release
cargo install --git https://github.com/hongkongkiwi-ai-lab/cookie-bridge --tag v0.7.0 --locked
# From a local checkout
cargo install --path . --locked
```

### Binary release archive

Download the [latest release](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest)
archive for your OS and CPU plus `SHA256SUMS`. Compare the archive digest
with the matching entry before extracting it. Use `shasum -a 256` on macOS,
`sha256sum` on Linux or `Get-FileHash` in PowerShell. Put the executable on
your PATH. The separate skill archive contains instructions only.

### Docker and Apple Containers

Multi-arch OCI images (`linux/amd64` and `linux/arm64`) are published to
`ghcr.io/hongkongkiwi-ai-lab/cookie-bridge`:

```sh
# Docker
docker run --rm ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest --version
docker run --rm -i \
  -v "${XDG_CONFIG_HOME:-$HOME/.config}/cookie-bridge:/data/.config/cookie-bridge" \
  -v "$HOME/.mozilla/firefox:/profiles/firefox" \
  ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest list --from /profiles/firefox/<profile>

# Apple Containers (macOS 26+ on Apple Silicon)
container run --rm ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest --version
docker/apple-container.sh run --help
docker/apple-container.sh mcp
```

To build locally from source with either runtime:

```sh
docker build -f Containerfile -t cookie-bridge:latest .
container build -f Containerfile -t cookie-bridge:latest .
```

> Container images do not bundle a Chromium binary, so Chromium decryption and
> profile writes require a host install. Firefox SQLite profiles can be mounted
> directly; pass `--user "$(id -u):$(id -g)"` if bind-mount permissions require
> it. Diting and DevTools endpoints are restricted to loopback (use
> `--network host` on Linux when connecting to a local service).

Only Diting transfers require a running Diting service. The default address
is `http://127.0.0.1:8089`.

## Install the skill for T3 Code with Codex

Install the binary above first. The [skill](skills/cookie-bridge/SKILL.md)
runs the CLI on demand. It requires no persistent MCP server. The alternative
[stdio MCP configuration](#mcp) uses the same binary.

```sh
npx skills add hongkongkiwi-ai-lab/cookie-bridge --skill cookie-bridge -g -a codex
```

From a checkout, use `skills add . --skill cookie-bridge -g -a codex`.
For a manual install, the [release](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest)
includes a standalone `*-skill.tar.gz` and `SHA256SUMS`. Extract the verified
archive into your skills directory. Keep the binary on your PATH.

Start a new turn and ask for a check, for example “Use cookie-bridge to check
whether T3 Code is installed. Leave my cookies untouched.”

`cookie-bridge targets --app t3 --json` limits the inventory to T3 Code.
With MCP, call `list_targets` with `{"app":"t3"}`. A missing `app_path` means
no bundle was found. On macOS the Beta bundle takes precedence when both are
present. The app inventory is separate from live page discovery. An actual
transfer requires an explicitly enabled local DevTools endpoint and the
intended Preview tab. See [built-in app browsers](#built-in-app-browsers).

## Use

Specify the source and destination for each transfer. If omitted, the CLI
uses a configured source or the first available profile and targets Diting.
Use a full profile path when more than one profile could match.

```sh
# Inspect domain metadata. This reveals browsing destinations.
cookie-bridge list --from firefox --json
cookie-bridge doctor

# Create a Diting session after reviewing the dry run.
cookie-bridge sync --from firefox --to diting example.com

# Close the destination first. Save the backup path printed after the write.
cookie-bridge sync --from chrome --to firefox --write-profile example.com
cookie-bridge sync --from firefox --to edge --write-profile example.com
```

### Custom profiles

```sh
cookie-bridge sync --from chrome --profile "/path/to/source/Default" \
  --to edge --target-profile "/path/to/target/Default" \
  --write-profile --dry-run example.com
```

For a profile preview, `--write-profile` acknowledges the target type.
`--dry-run` still prevents the write. Use `--chromium` and `--target-binary`
for custom Chromium executables. Pass either a profile path as the selector
or a browser ID with a profile override.

The CLI accepts several named domains for Diting and closed profiles.
A live destination accepts one. A custom `--url` must use HTTP or HTTPS
on the exact requested host and requires one domain. Use `--json` for
per-domain results. Check `error`, `verified` and `missing`. A failed
Diting creation returns a nonzero status even if another domain succeeded.
A name check does not establish that the site accepted a login.

### Built-in app browsers

See the [25-product compatibility guide](AGENT-BROWSERS.md) for app IDs, browser workflows and limitations.

Embedded browsers in Electron/VS Code-style apps (T3 Code, Codex, Antigravity,
Cursor, Windsurf) use Chromium partitions rather than normal profiles. The
reliable path is a live DevTools endpoint:

```sh
# 1. Review detected built-in apps and their browser partitions
cookie-bridge targets

# 2. Quit the app, then relaunch it with a local debugging port
cookie-bridge launch t3code --port 9222
# or: open -a "T3 Code (Beta)" --args --remote-debugging-port=9222

# 3. See the page targets; open the built-in browser to the site first
cookie-bridge targets --cdp-url http://127.0.0.1:9222

# 4. Inject cookies from Chrome into the built-in browser page
cookie-bridge sync --from chrome --to cdp \
  --target-cdp http://127.0.0.1:9222 --cdp-target "${TARGET_ID:?verify the target ID first}" example.com
```

Use a verified target ID. IDs take precedence over title and URL matches.
A webview requires its exact ID. For ordinary pages a unique title or URL
substring can also select a page. Ambiguous page matches fail.
Choose an unused local port. Read from a built-in browser with
`--from cdp --source-cdp <url>`.

The launch helper is macOS-only. Skip relaunch if the intended app already
has a user-enabled loopback endpoint. Never quit someone else's active
session. An app shell alone is insufficient. Close the debugging session
when finished.

## MCP

For occasional use, keep the on-demand skill. To restrict a stdio server,
supply all three allowlists together. Repeat each flag for additional choices.

```sh
cookie-bridge mcp --domain example.com --domain docs.example.org \
  --from chrome --from firefox --to diting --to edge --dry-run
```

Each call must name one exact allowed host. Parent-domain cookies still
follow normal browser rules. Each list is independent, so this example
permits eight combinations. For different rules per site use separate
launches. A single allowed source or destination is used by default.
With multiple choices the caller must specify the corresponding field.
For example, pass `{"domain":"example.com","from":"firefox","to":"diting"}`.
Use full profile paths for distinct profiles. Multiple sources cannot
share a global `--profile` or `--chromium` override.

Conflicting selectors, custom landing URLs, live CDP options, live tab listings
and cookie domain listings are rejected. Browser and installed app inventories
remain available. Use a full profile path for an unambiguous profile.
For live tabs use the on-demand CLI with a verified target.

`--dry-run` works independently and prevents destination writes and Diting
session creation even when the client sends `dry_run: false`. It still reads
the source and may launch Chromium. Remove it only for authorized transfers.

Example stdio client configuration for a single host and a forced preview.

```json
{
  "mcpServers": {
    "cookie-bridge": {
      "command": "cookie-bridge",
      "args": ["mcp", "--domain", "example.com", "--from", "firefox", "--to", "diting", "--dry-run"]
    }
  }
}
```

Launching bare `cookie-bridge mcp` keeps the legacy unscoped behavior.
It allows client-selected profiles, live endpoints and inventory calls.
Use only with a trusted client. Allowlisting controls sync requests and
does not hide installed browser names, paths or app inventory.

Tools:

| Tool | Purpose |
|---|---|
| `check_status` | Diting health, detected browsers, blocklist |
| `list_browsers` | Installed source/target candidates |
| `list_targets` | Built-in app browsers and partitions; with `cdp_url`, live page targets |
| `sync_cookies` | `domain`, optional `url`, `from`, `to`, `write_profile`, `source_cdp`, `target_cdp`, `cdp_target`, `dry_run` |
| `list_cookie_domains` | Domain/count metadata, no values |

The MCP server never writes a profile unless `write_profile: true` is passed, and
checks for browser locks before writes.

## How it works

### Chromium source

1. Copies the profile's `Cookies` database with SQLite's online backup API.
2. Copies `Local State` into a temporary profile.
3. Launches the source browser headless on the copy; that browser decrypts its
   own cookies using the platform key.
4. Reads cookies for the named domain over CDP.

### Firefox source and target

Reads and writes `moz_cookies` in the profile's `cookies.sqlite`. Firefox stores
values in plaintext. Only the default cookie container is transferred.
Writes use a transaction and a separate SQLite backup.

### Chromium target

1. Checks for a browser lock.
2. Backs up the target `Cookies` database.
3. Launches the target browser headless on a temporary profile copy and writes
   cookies via CDP.
4. Checks the import and browser exit before copying the SQLite database back.

### Safari source

Reads Safari's `Cookies.binarycookies` file. The file is unencrypted, but macOS
usually requires Full Disk Access for the terminal or app reading it. Safari is
read-only; profile writes are not supported.

### Diting target

Creates a session with the cookies injected before navigation, then verifies the
cookie names through Diting's metadata route.

### Built-in app target (live CDP)

Connects to the app's DevTools endpoint, selects the embedded browser page
target by id/title/URL substring (or matching site host), and writes cookies
with `Network.setCookies`. Reads use `Network.getCookies`. There is no profile
backup because the live app session is modified directly; cookies disappear if
the app clears its session.

## Configuration

Default path:

- macOS: `~/Library/Application Support/cookie-bridge/config.toml`
- Linux: `${XDG_CONFIG_HOME:-~/.config}/cookie-bridge/config.toml`
- Windows: `%APPDATA%\cookie-bridge\config.toml`

```toml
diting_url = "http://127.0.0.1:8089"
# chromium_binary = "/Applications/Chromium.app/Contents/MacOS/Chromium"
# chromium_profile = "/Users/you/Library/Application Support/Chromium/Default"
blocked_domains = ["intranet.example", "bank.example"]
navigation_wait_ms = 900
chromium_timeout_secs = 15
```

Environment overrides: `DITING_URL`, `CHROMIUM_BIN`, `CHROMIUM_PROFILE`,
`COOKIE_BRIDGE_CONFIG`. The legacy `DITING_COOKIE_SYNC_CONFIG` is still read.

The CLI uses Chromium defaults for `sync` and `list` when `--from` is omitted.
An explicit source takes precedence. MCP uses its explicit launch options
for source overrides. A malformed blocklist entry stops configuration loading.

## Troubleshooting

| Symptom | What to check |
|---|---|
| No cookies found | Check the exact profile, host, expiry and Firefox container. Some sites use storage outside cookies. |
| Browser appears to be running | Quit it normally and retry. Do not delete profile locks. |
| No unique live target | Open the embedded page and verify its exact ID in the local target list. |
| Profile write failed | Keep the browser closed. Preserve the database and backup before attempting recovery. |
| Safari access denied | Check macOS Full Disk Access for the terminal. |
| Site still asks for sign-in | Use normal sign-in. Session cookies may not survive a browser restart and sites can bind sessions to a device. |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all --locked
cargo build --release --locked
```

Or `just check`.

Releases are built for macOS (arm64/x86_64), Linux (x86_64/arm64), and Windows
(x86_64).

## License

MIT. Not affiliated with any browser vendor, Diting, Chromium, Google, Mozilla,
Microsoft, OpenAI, or Perplexity.
