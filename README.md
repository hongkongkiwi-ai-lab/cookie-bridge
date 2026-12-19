<div align="center">

# cookie-bridge

**Move browser logins between Chromium, Firefox, and AI browsers — one Rust binary.**

[![CI](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hongkongkiwi-ai-lab/cookie-bridge?style=flat-square&color=0e9488)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-0e9488?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-0e9488?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![MCP](https://img.shields.io/badge/MCP-stdio-0e9488?style=flat-square)](https://modelcontextprotocol.io)

</div>

`cookie-bridge` copies cookies for a site you name from one browser into a
Diting session or another Chromium-family profile. You log in normally in the
source browser; the target gets a scoped, temporary or backed-up copy.

## Browser support

| Family | Browsers | Source | Target |
|---|---|---|---|
| Chromium | Chromium, ungoogled-chromium, Chrome, Edge, Brave, Vivaldi, Opera, Arc, ChatGPT Atlas, Perplexity Comet, Dia | Yes | Yes, when closed |
| Firefox | Firefox, Zen, LibreWolf, Waterfox, Mullvad Browser | Yes | Yes, when closed |
| WebKit | Safari | Read-only source (Full Disk Access required) | No |
| WebKit | Orion | No | No |
| Agent engine | Diting | Yes | Yes |
| Embedded / Electron | T3 Code, ChatGPT/Codex, Claude, Antigravity, Cursor, Windsurf, VS Code | Yes, via live CDP | Yes, via live CDP |
| Embedded / JCEF | JetBrains IDEs | No (needs JetBrains JVM options) | No |
| Embedded / WebKit | PandaCode | No Chromium cookie store detected | No |
| Custom | Any standard Chromium profile | Yes | Yes, with `--target-profile` |

Most AI browsers are Chromium-based. Arc, Atlas, Comet and Dia are auto-detected
when their profiles exist; otherwise pass `--from`/`--source-profile` or
`--to`/`--target-profile` with the profile directory. Chromium targets use the
browser's own binary, so its Keychain/DPAPI/libsecret key is respected.

## Security first

Cookies are bearer credentials. A session cookie can let its holder act as you
without your password or 2FA.

- **1Password, `1passwordusercontent.com`, and `agilebits.com` are hard-blocked.**
  They cannot be exported even if requested.
- Only domains you explicitly name are exported. There is no "sync all" mode.
- Cookie values are never printed or logged by the sync path.
- Writing to a browser profile requires `--write-profile`, a **closed** browser,
  and creates a timestamped `Cookies.bak-*` backup first.
- Diting should stay bound to `127.0.0.1`. Do not expose its port.
- Do not sync email, banking, admin, or password-manager sessions.

See [SECURITY.md](SECURITY.md) for the full model.

## Install

Requirements:

- A Chromium-family or Firefox-family browser profile
- [Diting](https://github.com/yinnho/diting) reachable at
  `http://127.0.0.1:8089` for the Diting target
- Rust 1.89+ to build from source

```sh
cargo install --git https://github.com/hongkongkiwi-ai-lab/cookie-bridge --locked
```

Or from a clone:

```sh
cargo build --release --locked
./target/release/cookie-bridge --help
```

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

```sh
# See what is installed and which profiles are usable
cookie-bridge browsers

# Chrome → a fresh Diting session
cookie-bridge sync --from chrome --to diting github.com

# Chrome → Edge, with Edge closed
cookie-bridge sync --from chrome --to edge --write-profile github.com

# Firefox → Chromium profile
cookie-bridge sync --from firefox --to chromium --write-profile example.com

# Chrome → Firefox profile, with Firefox closed
cookie-bridge sync --from chrome --to firefox --write-profile github.com

# Safari → Diting (Full Disk Access required)
cookie-bridge sync --from safari --to diting github.com

# Inspect cookie names/counts without writing anything
cookie-bridge sync --from arc --dry-run github.com

# Cookie-domain metadata only, no values
cookie-bridge list --from firefox

# Health and detected paths
cookie-bridge doctor

# Create a config file
cookie-bridge config --init
```

`--from` accepts a browser id (`chrome`, `edge`, `firefox`, `arc`, `atlas`,
`comet`, `dia`, `brave`, `vivaldi`, `opera`, `chromium`, `zen`, ...) or a profile
path. `--to` defaults to `diting`; any other value is a Chromium-family browser
id or profile path.

For custom profiles:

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
  --target-cdp http://127.0.0.1:9222 --cdp-target "${TARGET_ID:?verify the target ID first}" github.com
```

Use a verified target ID. IDs take precedence over title and URL matches.
A webview requires its exact ID. For ordinary pages a unique title or URL
substring can also select a page. Ambiguous page matches fail.
Use any free local port. Read from a built-in browser with
`--from cdp --source-cdp <url>`.

Detected built-in apps include T3 Code, ChatGPT/Codex, Claude, Antigravity,
Cursor, Windsurf and VS Code. JetBrains IDEs use JCEF and need JetBrains-specific
debug options. PandaCode has no Chromium cookie store detected (WebKit/Tauri).
Keep debugging ports bound to `127.0.0.1` and close the app when finished.

```sh
cookie-bridge sync \
  --from /path/to/source/Default \
  --source-binary /Applications/Chromium.app/Contents/MacOS/Chromium \
  --to /path/to/target/Default \
  --target-binary /Applications/Chromium.app/Contents/MacOS/Chromium \
  --write-profile github.com
```

A browser target refuses to run while that browser is open. Quit it first. The
original cookie database is backed up next to the profile before the write.

Start Diting with private-network access if you need localhost/LAN sessions:

```sh
DITING_BIND=127.0.0.1:8089 DITING_ALLOW_PRIVATE_NETWORK=1 diting
```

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

The following generic configurations are unscoped. Add the same arguments
after `mcp` to restrict them.

```json
{
  "mcpServers": {
    "cookie-bridge": {
      "command": "cookie-bridge",
      "args": ["mcp"]
    }
  }
}
```

OpenCode-style local entry:

```json
{
  "mcp": {
    "cookie-bridge": {
      "type": "local",
      "command": ["cookie-bridge", "mcp"],
      "enabled": true
    }
  }
}
```

Tools:

| Tool | Purpose |
|---|---|
| `check_status` | Diting health, detected browsers, blocklist |
| `list_browsers` | Installed source/target candidates |
| `list_targets` | Built-in app browsers and partitions; with `cdp_url`, live page targets |
| `sync_cookies` | `domain`, optional `from`, `to`, `write_profile`, `source_cdp`, `target_cdp`, `cdp_target`, `dry_run` |
| `list_cookie_domains` | Domain/count metadata, no values |

The MCP server never writes a profile unless `write_profile: true` is passed, and
it still refuses a running browser.

## How it works

### Chromium source

1. Copies the profile's `Cookies` database with SQLite's online backup API.
2. Copies `Local State` into a temporary profile.
3. Launches the source browser headless on the copy; that browser decrypts its
   own cookies using the platform key.
4. Reads cookies for the named domain over CDP.

### Firefox source and target

Reads and writes `moz_cookies` in the profile's `cookies.sqlite`. Firefox stores
values in plaintext. The browser must be closed for writes; the original
database is backed up first.

### Chromium target

1. Refuses if the target browser is running.
2. Backs up the target `Cookies` database.
3. Launches the target browser headless on a temporary profile copy and writes
   cookies via CDP.
4. Closes the browser gracefully, then copies the updated database back.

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

The hard blocklist cannot be disabled. Extra blocked domains are additive.

## Limitations

- Safari is a read-only source and usually needs Full Disk Access.
- Firefox targets work only while Firefox is closed; the cookie DB is backed up.
- Profile writes are Chromium/Firefox only. Safari and Orion targets are not supported.
- Built-in app browsers require relaunching the app with
  `--remote-debugging-port`; the app must expose a CDP page target for the
  embedded browser.
- A running app may be single-instance. Quit it before relaunching with
  debugging enabled.
- Headless support varies by AI browser. If a target cannot launch headlessly,
  use a Chromium profile, a live CDP target, or the Diting target.
- Cookie values are snapshots; logging out of the source does not revoke the
  target copy.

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
