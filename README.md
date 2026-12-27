<div align="center">

<p>
  <img src="assets/banner.svg" alt="cookie-bridge — Sync browser cookies and login sessions across Chrome, Firefox, Safari, Diting, and AI coding IDEs over loopback CDP" width="100%">
</p>

# Cookie Bridge

**Move a test login between browser profiles you control. Preview the selected domain before copying a session into another browser or an IDE preview.**

[![CI](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hongkongkiwi-ai-lab/cookie-bridge?style=flat-square&color=0e9488)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest)
[![Homebrew](https://img.shields.io/badge/homebrew-tap-fbb040?style=flat-square&logo=homebrew&logoColor=white)](https://github.com/hongkongkiwi-ai-lab/homebrew-tap)
[![GHCR](https://img.shields.io/badge/ghcr.io-container-2496ed?style=flat-square&logo=docker&logoColor=white)](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/pkgs/container/cookie-bridge)
[![MCP](https://img.shields.io/badge/MCP-stdio%20server-0e9488?style=flat-square)](https://modelcontextprotocol.io)
[![Agent Skill](https://img.shields.io/badge/agent%20skill-npx%20skills-6366f1?style=flat-square)](#install-the-skill-for-t3-code-with-codex)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-0e9488?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-0e9488?style=flat-square)](LICENSE)

[Install](#installation) · [Preview a transfer](#2-preview-a-transfer-safely---dry-run) · [Supported browsers](#supported-browsers--ai-coding-ides) · [MCP](#mcp) · [Agent skill](#install-the-skill) · [Security](#security--privacy-model)

</div>

> [!IMPORTANT]
> **Treat cookies as bearer credentials.** Each transfer is a one-time point-in-time snapshot — Cookie Bridge does not continuously sync profiles in the background or bypass server-side session binding, IP checks, or token expiration. Use disposable test accounts and domains you control, skip email, banking, admin, and password-manager accounts, and keep Diting session IDs and local profile metadata private.

| Before you start | What to check |
| --- | --- |
| Choose profiles | Confirm the source and destination belong to your test environment. |
| Limit the transfer | Select the exact site you need and inspect the dry run. |
| Verify the result | Open the destination site and check which test account is active. |

## Why Cookie Bridge?

Testing authenticated web apps across secondary desktop browsers, AI IDE preview panes (**Cursor**, **T3 Code**, **VS Code**, **Windsurf**, **OpenAI Codex**, **Claude Desktop**, **Google Antigravity**), or isolated automation sessions (**[Diting](https://github.com/yinnho/diting)**) usually forces you to sign in repeatedly, complete MFA loops, or run brittle cookie-dumping scripts.

Conventional cookie extractors read OS secret stores directly — triggering **macOS Keychain password prompts**, breaking on **Chromium App-Bound Encryption**, or leaking raw session tokens into terminal scrollback and AI agent context windows.

**Cookie Bridge** takes a cleaner approach:

- **Zero OS Keychain Prompts** — Stages a temporary copy of your Chromium `Cookies` database and `Local State`, launches your own installed browser binary headlessly over loopback Chrome DevTools Protocol (`127.0.0.1`), and lets the browser decrypt its own cookies natively. Never reads macOS Keychain, Linux Secret Service/KWallet, or Windows DPAPI directly.
- **20+ Desktop Browsers & Channels** — Move domain-scoped logins between **Chrome**, **Chromium**, **Arc**, **Brave**, **Edge**, **Vivaldi**, **Opera**, **Opera GX**, **ChatGPT Atlas**, **Perplexity Comet**, **Dia**, **Firefox**, **Zen**, **LibreWolf**, **Waterfox**, **Mullvad Browser**, and **Safari** (read-only source on macOS).
- **AI Coding IDE Embedded Browsers (Live CDP)** — Inject authenticated sessions directly into live built-in preview tabs over local DevTools endpoints without touching your main browser profile.
- **Pre-Authenticated Diting Sessions** — Seed isolated [Diting](https://github.com/yinnho/diting) headless browser sessions for AI web research and automated QA with automatic round-trip cookie verification.
- **CLI + Scoped MCP Server + Agent Skill** — Ships as a single `#![forbid(unsafe_code)]` Rust binary that runs interactively in your terminal, as a least-privilege **Model Context Protocol (MCP)** stdio server with explicit domain/browser allowlists, or as an on-demand **Agent Skill** (`npx skills`).
- **Opaque Credential Handling** — Never prints cookie values to stdout, JSON output, logs, or MCP tool responses — only cookie counts and cookie names. Hard-blocks `1password.com`, `1passwordusercontent.com`, and `agilebits.com` unconditionally.
- **Lock-Safe Writes & Timestamped Backups** — Refuses to corrupt open browser profiles (`SingletonLock`, `.parentlock`, SQLite locks), creates timestamped `.bak-<timestamp>` backups before profile writes, and verifies persisted cookies.

---

<a id="install"></a>

## Installation

### Homebrew (macOS & Linux)

```sh
brew install hongkongkiwi-ai-lab/tap/cookie-bridge
```

### Agent Skill (Codex, T3 Code, Claude Code & Compatible Agents)

Install the on-demand skill globally (requires the `cookie-bridge` binary on your `PATH`):

```sh
npx skills add hongkongkiwi-ai-lab/cookie-bridge --skill cookie-bridge -g -a codex
```

### Cargo / `cargo-binstall` (Rust 1.89+)

Install a prebuilt binary in seconds with [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall), or build from source:

```sh
# Prebuilt binary via cargo-binstall
cargo binstall cookie-bridge

# From crates.io (once published)
cargo install cookie-bridge --locked

# From a signed release tag
cargo install --git https://github.com/hongkongkiwi-ai-lab/cookie-bridge --tag v0.7.0 --locked

# From a local checkout
cargo install --path . --locked

# Strictly local-only build (no remote sync, vault, peers, or backup crypto)
cargo install --path . --no-default-features --locked

# Full build including optional post-quantum encrypted backups
cargo install --path . --features full --locked
```

#### Build Profiles & Optional Features

| Profile / Variant | Cargo flags | Included capabilities |
| --- | --- | --- |
| `default` | *(none)* | Local sync + `remote-sync` (SSH pipe transport, X25519 peer trust store, E2EE sync vault) |
| `full` / `cookie-sync` | `--features full` | Everything in `default` plus `pq-backup` (hybrid **ML-KEM-768 + X25519 + HKDF-SHA256 + XChaCha20-Poly1305** backups with Argon2id keyfiles and `folder`/`git`/`gist`/`s3` backends) |
| local / `cookie-sync-local` | `--no-default-features` | Strictly local-only (nothing leaves the machine; remote/crypto deps not compiled) |

```sh
# SSH pipe sync (default / remote-sync)
cookie-bridge sync --from macbook --to ssh://devbox.local --domain example.com

# Zero-knowledge post-quantum backup (--features full / pq-backup)
cookie-bridge backup keygen --passphrase
cookie-bridge backup init --backend folder --target ~/Dropbox/cookie-backup
cookie-bridge backup push --domain example.com
```

### Linux Packages (`.deb`, `.rpm` & Arch AUR)

Starting with the next tagged release, native Debian/Ubuntu (`.deb`) and Fedora/RHEL/openSUSE (`.rpm`) packages for `amd64` and `arm64` are attached to [**GitHub Releases**](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest):

```sh
# Debian / Ubuntu
sudo apt install ./cookie-bridge_*_amd64.deb

# Fedora / RHEL / openSUSE
sudo dnf install ./cookie-bridge-*-1.x86_64.rpm
```

For Arch Linux, a `cookie-bridge-bin` `PKGBUILD` is maintained in [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD).

### Nix Flake

Run directly or install into your Nix profile:

```sh
nix run github:hongkongkiwi-ai-lab/cookie-bridge -- --version
nix profile install github:hongkongkiwi-ai-lab/cookie-bridge
```

### Windows (Scoop, Winget & Prebuilt Archives)

A Scoop manifest is maintained in [`packaging/scoop/cookie-bridge.json`](packaging/scoop/cookie-bridge.json), and Winget (`HongKongKiwiAILab.CookieBridge`) releases are wired into the release workflow.

### Prebuilt Binary Archives (macOS, Linux & Windows)

Download the latest archive for your platform (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`) plus `SHA256SUMS` from [**GitHub Releases**](https://github.com/hongkongkiwi-ai-lab/cookie-bridge/releases/latest), verify the checksum, and place `cookie-bridge` on your `PATH`:

```sh
# macOS
shasum -a 256 -c SHA256SUMS --ignore-missing

# Linux
sha256sum -c SHA256SUMS --ignore-missing
```

```powershell
# Windows PowerShell
Get-FileHash .\cookie-bridge-v0.7.0-x86_64-pc-windows-msvc.tar.gz -Algorithm SHA256
```

### Docker & Apple Containers (GHCR)

Multi-architecture OCI images (`linux/amd64` and `linux/arm64`) are published to `ghcr.io/hongkongkiwi-ai-lab/cookie-bridge`:

```sh
# Docker
docker run --rm ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest --version

# Inspect domains in a mounted Firefox profile (read-only)
docker run --rm \
  -v "$HOME/.mozilla/firefox:/profiles/firefox:ro" \
  ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest \
  list --from firefox --source-profile /profiles/firefox/<profile>

# Apple Containers (macOS 26+ on Apple Silicon)
container run --rm ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest --version

# Or use the included helper wrapper
docker/apple-container.sh run -- --help
docker/apple-container.sh mcp
```

To build locally from source with either runtime:

```sh
docker build -f Containerfile -t cookie-bridge:latest .
container build -f Containerfile -t cookie-bridge:latest .
```

> [!NOTE]
> Container images intentionally omit a bundled Chromium binary (~400 MB+), so Chromium profile decryption and writes require a host install. Firefox SQLite profiles can be mounted directly (pass `--user "$(id -u):$(id -g)"` when write access is needed). Diting and CDP endpoints are restricted to loopback (`--network host` on Linux when connecting to a host service).

---

## Quick Start

Replace `example.com` below with a test domain you control and `firefox` / `chrome` with your installed browsers.

### 1. Discover Local Browsers, Health & AI IDE Targets

```sh
cookie-bridge --version
cookie-bridge browsers
cookie-bridge doctor
cookie-bridge targets --app t3 --json
```

### 2. Preview a Transfer Safely (`--dry-run`)

`--dry-run` decrypts and filters matching cookies locally, prints only cookie **counts and names**, and performs **zero writes** and **zero Diting session creation**:

```sh
cookie-bridge sync --from firefox --dry-run example.com
cookie-bridge sync --from chrome --dry-run --json example.com
```

### 3. Copy a Login Between Desktop Browsers

Close the destination browser completely before writing to its profile. Cookie Bridge verifies no lockfile is held, creates a `.bak-<timestamp>` backup of the target cookie database, writes the cookies, and verifies persistence:

```sh
# Chrome -> Firefox
cookie-bridge sync --from chrome --to firefox --write-profile example.com

# Firefox -> Edge
cookie-bridge sync --from firefox --to edge --write-profile example.com

# Chrome -> Brave across multiple related domains
cookie-bridge sync --from chrome --to brave --write-profile example.com auth.example.com
```

### 4. Seed a Diting Headless Browser Session

Only `--to diting` (the default target) requires a running Diting server (`http://127.0.0.1:8089` by default):

```sh
# Start Diting on loopback if needed: DITING_BIND=127.0.0.1:8089 diting
cookie-bridge sync --from firefox --to diting example.com
```

---

## Supported Browsers & AI Coding IDEs

### Desktop Browser Engines & CLI Selectors

Pass any selector ID below to `--from` or `--to` (or omit `--from` to use the first detected browser with a readable cookie store):

| Engine / Mode | Supported Browsers | `--from` / `--to` Selector IDs | Source | Target | Notes |
| --- | --- | --- | :---: | :---: | --- |
| **Chromium** | Chromium, Ungoogled Chromium, Google Chrome (Stable/Beta/Dev/Canary), Microsoft Edge (Stable/Beta/Dev/Canary), Brave (Stable/Beta/Nightly), Vivaldi (Stable/Snapshot), Opera (Stable/Beta/Developer/GX), Arc, ChatGPT Atlas, Perplexity Comet, Dia | `chromium`, `chrome`, `chrome-beta`, `chrome-dev`, `chrome-canary`, `edge`, `edge-beta`, `edge-dev`, `edge-canary`, `brave`, `brave-beta`, `brave-nightly`, `vivaldi`, `vivaldi-snapshot`, `opera`, `opera-beta`, `opera-developer`, `opera-gx`, `arc`, `atlas`, `comet`, `dia` | Yes | Yes (closed + `--write-profile`) | Decrypts & encrypts via temporary headless run of the installed browser binary; backs up `Cookies` |
| **Firefox** | Mozilla Firefox, Zen Browser, LibreWolf, Waterfox, Mullvad Browser | `firefox`, `zen`, `librewolf`, `waterfox`, `mullvad` | Yes | Yes (closed + `--write-profile`) | Direct SQLite `moz_cookies` read/write on default container; backs up `cookies.sqlite` |
| **WebKit** | Apple Safari, Safari Technology Preview (macOS) | `safari` | Read-only | No | Parses `Cookies.binarycookies`; grant **Full Disk Access** to your terminal app. Orion is unsupported |
| **Agent Engine** | [Diting](https://github.com/yinnho/diting) headless browser session API | `diting` *(default `--to`)* | No | Live session | Creates a new pre-authenticated session via loopback HTTP (`127.0.0.1:8089`) |
| **Live DevTools** | Built-in AI IDE preview browsers & Chromium/Electron apps running with `--remote-debugging-port` | `cdp` | Yes (`--source-cdp`) | Yes (`--target-cdp`) | Live cookie transfer over loopback CDP (`Network.getCookies` / `Network.setCookies`); no profile backup |

### AI Coding IDEs & Embedded Preview Browsers

See [**`AGENT-BROWSERS.md`**](AGENT-BROWSERS.md) for the complete 25-product compatibility audit across desktop editors, agent managers, CLI tools, and cloud builders.

| Category | Products | `--app` IDs | Support Level |
| --- | --- | --- | --- |
| **Verified Desktop Launch + Live CDP** | **T3 Code** (Stable & Beta), **Cursor**, **Visual Studio Code**, **Windsurf**, **OpenAI Codex** / **ChatGPT Desktop**, **Claude Desktop**, **Google Antigravity** | `t3code` (alias `t3`), `cursor`, `vscode`, `windsurf`, `codex`, `claude`, `antigravity` | Inventory detection, `cookie-bridge launch` helper (macOS), and live `--from cdp` / `--to cdp` transfers |
| **Compatible Electron Candidates** | Conductor, Superset, Emdash, Devin Desktop, Craft Agents, ZCode, VSCodium, VS Code Insiders, Kiro, Trae, Qoder, Windsurf Next, Positron | `conductor`, `superset`, `emdash`, `devin`, `devin-desktop`, `craft-agents`, `zcode`, `vscodium`, `vscode-insiders`, `kiro`, `trae`, `qoder`, `windsurf-next`, `positron` | Bundle & partition detection + live CDP when an embedded preview tab exposes a page/webview target |
| **Embedded JCEF (Manual JVM Flag)** | JetBrains IDEs (IntelliJ IDEA, WebStorm, PyCharm, GoLand, RustRover) | `jetbrains` | Inventory detection only; requires JetBrains-specific JCEF remote-debugging JVM options |
| **No Chromium Cookie Store / Cloud** | PandaCode (WebKit/Tauri), Zed, Cline, OpenCode, Gemini CLI, Replit, Bolt, Lovable, v0, OpenHands | `pandacode`, `opencode`, `opcode`, `previewcode` | Unsupported as local Chromium profile targets; use desktop browser sync or local CDP where applicable |

---

<a id="built-in-app-browsers"></a>

## AI Coding IDE & Built-in Browser Workflow (CDP)

Electron and VS Code-based AI editors (**T3 Code**, **Cursor**, **VS Code**, **Windsurf**, **Codex**, **Claude**, **Antigravity**) isolate their in-app preview browsers inside custom Chromium `Partitions/` rather than standard desktop profiles. The reliable way to transfer a login into or out of an IDE preview tab is a user-enabled loopback **Chrome DevTools Protocol (CDP)** endpoint:

```sh
# 1. Inspect detected AI IDEs and their Chromium partitions
cookie-bridge targets
cookie-bridge targets --app t3

# 2. Quit the target IDE cleanly, then relaunch it with a loopback DevTools port
#    (cookie-bridge launch automates this on macOS; on Linux/Windows start the app
#    manually with --remote-debugging-port=9222)
cookie-bridge launch t3 --port 9222

# 3. Open the target site in the IDE's built-in preview pane, then list live targets
cookie-bridge targets --cdp-url http://127.0.0.1:9222

# 4. Sync cookies for one domain into the verified page or webview target ID
cookie-bridge sync \
  --from chrome \
  --to cdp \
  --target-cdp http://127.0.0.1:9222 \
  --cdp-target "${TARGET_ID:?copy the exact id from cookie-bridge targets}" \
  example.com
```

### Live CDP Rules & Tips

- **Exact target selection**: Pass the target `id` from `cookie-bridge targets --cdp-url ...` to `--cdp-target`. Exact target IDs take precedence over title/URL substrings; Electron `webview` targets **require** an exact ID, and ambiguous substring matches fail closed rather than guessing.
- **Reverse extraction (IDE -> Browser or Diting)**: Read cookies out of a live IDE preview tab with `--from cdp --source-cdp http://127.0.0.1:9222 --cdp-target "<TARGET_ID>"`.
- **Single-domain safety**: Live `--to cdp` transfers accept **one domain per run** and modify the running session in memory (there is no file-level `.bak` rollback — clearing site data inside the app removes injected cookies).
- **Close the debug port when done**: Keep `--remote-debugging-port` bound strictly to `127.0.0.1` on an unused port, never terminate another user's active editor session without saving work, and relaunch the IDE normally once testing is complete.

---

## Custom Profiles & Domain Scoping

### Non-Default & Portable Profiles

Desktop browsers with multiple profiles (`Default`, `Profile 1`, `Profile 2`, or custom `--user-data-dir` directories) can be targeted explicitly by path:

```sh
cookie-bridge sync \
  --from chrome \
  --source-profile "/path/to/Chrome/Profile 2" \
  --to edge \
  --target-profile "/path/to/Edge/Default" \
  --write-profile \
  example.com
```

Use `--source-binary` or `--target-binary` if a Chromium-family executable lives in a non-standard install path. Do not combine `--from cdp` / `--to cdp` with file-based profile paths on the same side of a transfer.

### Inspecting Cookie Domains Without Decrypting Values

List stored cookie domains and per-domain cookie counts (note: this reveals browsing history metadata, never cookie values):

```sh
cookie-bridge list --from firefox
cookie-bridge list --from chrome --include-blocked --json
```

### Multi-Domain & Landing URL Rules

- **Closed browser profiles & Diting** accept one or more domains in a single run (`cookie-bridge sync --from chrome --to firefox --write-profile example.com app.example.com`).
- **Live `--to cdp` targets** and custom **`--url`** overrides require **exactly one domain**.
- **`--url`** must use `http://` or `https://` and match the exact requested hostname (no credentials, ports, or subdomain mismatches).

---

<a id="mcp"></a>

## Model Context Protocol (MCP) Server

For occasional interactive transfers, prefer the lightweight [**Agent Skill**](#install-the-skill-for-t3-code-with-codex). When you want structured MCP tool calls inside **Claude Code**, **Claude Desktop**, **Cursor**, **Windsurf**, **OpenAI Codex**, or **VS Code**, run `cookie-bridge mcp` over `stdio`.

### Scoped Mode (Recommended — Least Privilege)

Lock the MCP server at startup to explicit `--domain`, `--from`, and `--to` allowlists. In scoped mode:

- **All three allowlists (`--domain`, `--from`, `--to`) are required** and may be repeated to allow specific combinations.
- When an allowlist contains **one** item, the server selects it automatically; when multiple items are allowed, the MCP caller must choose explicitly on each `sync_cookies` call.
- `list_cookie_domains` (browsing history discovery), live CDP target discovery (`list_targets`), custom `--url` overrides, and raw profile/binary path overrides are **disabled** to prevent prompt-injection reconnaissance.
- Adding `--dry-run` forces every MCP call into read-only preview mode even if the client requests `dry_run: false`.

#### Claude Code CLI

```sh
claude mcp add cookie-bridge -- \
  cookie-bridge mcp \
  --domain example.com \
  --from firefox \
  --to diting
```

#### Claude Desktop / Cursor / Windsurf (`mcpServers` JSON)

```json
{
  "mcpServers": {
    "cookie-bridge": {
      "command": "cookie-bridge",
      "args": [
        "mcp",
        "--domain",
        "example.com",
        "--from",
        "firefox",
        "--to",
        "diting"
      ]
    }
  }
}
```

#### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.cookie-bridge]
command = "cookie-bridge"
args = ["mcp", "--domain", "example.com", "--from", "firefox", "--to", "diting"]
```

#### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "cookie-bridge": {
      "type": "stdio",
      "command": "cookie-bridge",
      "args": [
        "mcp",
        "--domain",
        "example.com",
        "--from",
        "chrome",
        "--to",
        "firefox"
      ]
    }
  }
}
```

#### Streamable HTTP MCP Mode (`/mcp` + `/health`)

Run the MCP server over Streamable HTTP instead of stdio when connecting remote or HTTP-capable MCP clients:

```sh
# Localhost-only Streamable HTTP server (default: 127.0.0.1:8080)
cookie-bridge mcp --http --domain example.com --from firefox --to diting

# Custom bind address and Bearer / X-API-Key authentication
MCP_API_KEY=replace-with-strong-token \
  cookie-bridge mcp --transport http --host 127.0.0.1 --port 8080 \
  --domain example.com --from firefox --to diting
```

- **Endpoints**: `POST/GET/DELETE /mcp` (MCP Streamable HTTP) and `GET /health` (unauthenticated JSON health check).
- **Authentication**: pass `--api-key <TOKEN>` or set `MCP_API_KEY`. When set, `/mcp` requires `Authorization: Bearer <TOKEN>` or `X-API-Key: <TOKEN>` (checked in constant time); `/health` remains public for liveness probes.
- **Hosting notes**: `cookie-bridge` connects to local browser profiles and loopback CDP endpoints (`127.0.0.1`), so run CLI, stdio MCP, or Streamable HTTP MCP directly on the host that owns the browser profiles. Docker and Apple Container images (`Containerfile`, `docker/apple-container.sh`) are intended for mounted Firefox SQLite profiles or isolated headless/remote workflows rather than host Chromium keychain decryption.

> [!CAUTION]
> **Unscoped Mode (`cookie-bridge mcp` with no allowlist flags)** enables client-selected domains, profile paths, `list_cookie_domains`, and live CDP endpoints (`list_targets` + `cdp` transfers). Use unscoped mode only with a trusted local MCP client when you explicitly need dynamic domain or live-tab selection.

### Outbound Proxy Support

All CLI, stdio MCP, and Streamable HTTP MCP commands support outbound HTTP, HTTPS, and SOCKS (`socks5://`, `socks5h://`, `socks4://`, `socks4a://`) proxies for remote HTTP calls (such as encrypted GitHub Gist / S3 backup backends). Local loopback browser CDP and Diting endpoints (`127.0.0.1` / `localhost`) always connect directly so local browser debugging is never broken by an outbound proxy.

| Source | Precedence | Variables / Flags |
| --- | --- | --- |
| CLI flags | 1 (highest) | `--proxy <URL>`, `--no-proxy <LIST>` |
| Unified MCP env var | 2 | `MCP_PROXY` |
| Standard proxy env vars | 3 | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, `NO_PROXY` (uppercase or lowercase) |
| MITM / self-signed TLS | Optional | `MCP_PROXY_INSECURE=1` (or `true`/`yes`) |

```sh
# Explicit CLI proxy (overrides proxy env vars)
cookie-bridge --proxy socks5h://127.0.0.1:1080 --no-proxy localhost,127.0.0.1 backup push

# Environment-configured proxy
HTTPS_PROXY=http://proxy.internal:8080 cookie-bridge backup push
```

- **Override warning**: if both `--proxy` and any proxy environment variable are set (or both `--no-proxy` and `NO_PROXY`/`no_proxy`), `cookie-bridge` prints a warning to `stderr` (never `stdout`, keeping MCP stdio JSON-RPC framing clean) with any `user:pass@` credentials redacted as `***@`.

### MCP Tools Reference

| Tool | Purpose | Key Parameters | Scoped Mode Behavior |
| --- | --- | --- | --- |
| `check_status` | Check Diting reachability, detected browsers, and active blocklist | *(none)* | Allowed |
| `list_browsers` | List detected local browser profiles and source/target capability | *(none)* | Allowed |
| `list_targets` | List AI IDE browser partitions and live CDP page/webview targets | `app`, `cdp_url` | Disabled by launch scope |
| `list_cookie_domains` | List stored cookie domains and counts without decrypting values | `from`, `profile`, `chromium`, `include_blocked` | Disabled by launch scope |
| `sync_cookies` | Preview (`dry_run: true`) or transfer cookies for **one** named domain | `domain` *(req)*, `from`, `to`, `url`, `dry_run`, `write_profile`, `source_profile`, `target_profile`, `source_cdp`, `target_cdp`, `cdp_target` | Enforces `--domain`, `--from`, `--to`, and `--dry-run`; blocks raw paths & live CDP |

---

<a id="install-the-skill-for-t3-code-with-codex"></a>

## Agent Skill (Codex, T3 Code & Claude Code)

[`skills/cookie-bridge/SKILL.md`](skills/cookie-bridge/SKILL.md) packages Cookie Bridge as an on-demand **Agent Skill** that runs the CLI only when requested — requiring **no persistent background MCP process** and enforcing strict confirmation rules before touching profiles or live tabs.

### Install the Skill

1. Install the `cookie-bridge` binary ([see Installation](#install)) and verify it is on your `PATH`.
2. Add the skill from GitHub, a local checkout, or a verified release tarball:

```sh
# From GitHub (Codex / T3 Code)
npx skills add hongkongkiwi-ai-lab/cookie-bridge --skill cookie-bridge -g -a codex

# From a local checkout
npx skills add . --skill cookie-bridge -g -a codex

# Manual install from a GitHub Release skill archive
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf cookie-bridge-v0.7.0-skill.tar.gz -C ~/.codex/skills
```

### Verify with a Safe Read-Only Prompt

Start a new agent session and try:

> *"Use cookie-bridge to check whether T3 Code is installed and which browsers are detected. Leave my cookies untouched."*

The skill runs `cookie-bridge targets --app t3 --json` / `cookie-bridge browsers --json` and reports bundle availability without reading or writing any cookies. Actual transfers always require an explicit source, destination, and domain from you.

---

## CLI Reference

Run `cookie-bridge --help` or `cookie-bridge <subcommand> --help` for full flag details.

Interactive human terminal commands display a compact ASCII bridge header on TTY `stdout`; it is automatically suppressed when `stdout` is piped or redirected, `--json` or `--no-banner` is passed, `mcp` runs over stdio, `NO_BANNER` / `COOKIE_BRIDGE_NO_BANNER` is set, or an AI coding agent / CI environment (`CODEX_*`, `CLAUDECODE`, `CURSOR_AGENT`, `GEMINI_CLI`, `ANTIGRAVITY_*`, `OPENCODE`, `CI`, etc.) invokes the binary.

| Subcommand | Description | Common Flags |
| --- | --- | --- |
| `sync <DOMAIN>...` | Copy or preview cookies for one or more domains between browsers, Diting, or live CDP | `--from`, `--to`, `--dry-run`, `--write-profile`, `--url`, `--source-profile`, `--source-binary`, `--target-profile`, `--target-binary`, `--source-cdp`, `--target-cdp`, `--cdp-target`, `--json`, `--no-banner` |
| `browsers` | List detected local browsers, profile paths, binaries, and source/target capability | `--json`, `--no-banner` |
| `targets` | Inspect AI IDE browser bundles/partitions or live page/webview targets at a CDP URL | `--app <ID>`, `--cdp-url <URL>`, `--json`, `--no-banner` |
| `launch <APP>` | Relaunch a supported macOS built-in app browser with `--remote-debugging-port` on `127.0.0.1` | `--port <PORT>` *(default `9222`)*, `--no-banner` |
| `list` | List cookie domain names and counts from a browser profile without decrypting values | `--from`, `--profile`, `--chromium`, `--include-blocked`, `--json`, `--no-banner` |
| `doctor` | Check Diting connectivity, detected browsers, and effective domain blocklist | `--profile`, `--chromium`, `--diting-url`, `--no-banner` |
| `mcp` | Start the Model Context Protocol (`stdio`) server | `--domain`, `--from`, `--to`, `--dry-run` |
| `config` | Print the resolved TOML configuration or write a starter config file | `--init`, `--config <PATH>`, `--no-banner` |

---

## How It Works

<p align="center">
  <img src="assets/architecture.svg" alt="Cookie Bridge Data-Flow & Security Boundary Architecture" width="100%">
</p>

- **Chromium Source** — Backs up the profile's `Cookies` SQLite database using SQLite's online backup API alongside `Local State` into a temporary directory, launches the source browser binary with `--headless=new` on an ephemeral `127.0.0.1` port, navigates to the domain, and reads decrypted cookies via `Network.getCookies`.
- **Chromium Target** — Verifies the target browser is closed (no `SingletonLock` or active lock), creates `Cookies.bak-<timestamp>`, imports cookies into a temporary profile copy via headless CDP `Network.setCookies`, verifies round-trip readback, cleanly shuts down Chromium, and copies the updated database back into place.
- **Firefox Source & Target** — Reads and writes `moz_cookies` directly in `cookies.sqlite` (Firefox stores cookie values unencrypted). Only default-container cookies (`originAttributes = ""`) are read or written so Multi-Account Containers remain isolated. Writes verify no `.parentlock` / `lock` is active, create `cookies.sqlite.bak-<timestamp>`, and run inside an atomic SQLite transaction.
- **Safari Source (macOS)** — Parses `Cookies.binarycookies` directly in Rust (`~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies` or `~/Library/Cookies/Cookies.binarycookies`) without external tools. Read-only by design.
- **AI IDE & Built-in App Live CDP** — Connects directly to a user-opened loopback DevTools target (`http://127.0.0.1:<port>/json/list`), matches the verified page/webview target, and runs `Network.getCookies` or `Network.setCookies` with immediate readback verification.

---

## Security & Privacy Model

See [**`SECURITY.md`**](SECURITY.md) for the full threat model and vulnerability reporting policy.

- **Hardcoded 1Password Blocklist** — `1password.com`, `1passwordusercontent.com`, `agilebits.com`, and all of their subdomains are permanently blocked in source code and cannot be overridden via CLI flags, `config.toml`, or MCP arguments. Additional entries in `blocked_domains` are strictly additive.
- **Strict Parent/Host Cookie Scoping** — Requesting `github.com` exports host-only `github.com` and parent `.github.com` cookies, **never** sibling subdomain cookies such as `api.github.com`. Requesting `api.github.com` includes parent `.github.com` cookies because browsers transmit them to that host.
- **Loopback-Only Network Boundaries** — Every CDP (`--source-cdp`, `--target-cdp`) and Diting (`diting_url`) endpoint is validated as `127.0.0.1`, `[::1]`, or `localhost` with credentials stripped, proxies bypassed, and HTTP redirects disabled. Never expose Diting (`8089`) or Chromium `--remote-debugging-port` to untrusted networks.
- **Zero Plaintext Cookie Output** — CLI output, `--json` responses, tracing logs, and MCP responses never serialize cookie `value` fields.
- **Backup Storage Hygiene** — Profile writes create `Cookies.bak-<timestamp>` (encrypted Chromium blobs) or `cookies.sqlite.bak-<timestamp>` (plaintext Firefox SQLite). Protect backup files with the same filesystem permissions as your live browser profile.

---

## Configuration

Initialize or inspect your configuration file with:

```sh
cookie-bridge config --init
cookie-bridge config
```

### Default Config Paths

| OS | Default Path |
| --- | --- |
| **macOS** | `~/Library/Application Support/cookie-bridge/config.toml` |
| **Linux** | `${XDG_CONFIG_HOME:-~/.config}/cookie-bridge/config.toml` |
| **Windows** | `%APPDATA%\cookie-bridge\config.toml` |

### Sample `config.toml`

```toml
diting_url = "http://127.0.0.1:8089"
# chromium_binary = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
# chromium_profile = "/Users/you/Library/Application Support/Google/Chrome/Default"
blocked_domains = ["intranet.example", "bank.example"]
navigation_wait_ms = 900
chromium_timeout_secs = 15
```

### Environment Variables & Precedence

Settings resolve in order: **CLI flags > Environment variables > `config.toml` > Platform auto-detection**. A malformed `blocked_domains` entry aborts startup rather than failing open.

| Variable | Purpose |
| --- | --- |
| `COOKIE_BRIDGE_CONFIG` | Override path to `config.toml` (legacy alias `DITING_COOKIE_SYNC_CONFIG` also accepted) |
| `DITING_URL` | Override `diting_url` (must be a loopback HTTP/HTTPS URL) |
| `CHROMIUM_BIN` | Override default Chromium-family executable path |
| `CHROMIUM_PROFILE` | Override default Chromium profile directory |

---

## Troubleshooting

| Symptom | Resolution |
| --- | --- |
| **No cookies found for domain** | Confirm you are signed in to that exact hostname in the source profile, cookies have not expired, and the session is not stored in a non-default Firefox Multi-Account Container or `localStorage`/`IndexedDB`. |
| **Target browser appears to be running** | Quit the destination browser completely (`Cmd+Q` on macOS / close background tray processes on Windows/Linux) before running with `--write-profile`. Never delete lockfiles manually while a browser is open. |
| **No unique live target matches** | Open the site in the IDE's embedded preview tab, run `cookie-bridge targets --cdp-url http://127.0.0.1:<port>`, and pass the exact target `id` to `--cdp-target`. |
| **Safari permission / access denied** | Open **System Settings -> Privacy & Security -> Full Disk Access** on macOS and enable your terminal app (Terminal, iTerm2, Ghostty, Warp, or your IDE). |
| **Site still asks to sign in after sync** | Some sites bind sessions to TLS/device fingerprints, IP addresses, `localStorage` tokens, or short-lived rotation cookies that invalidate on copy. Sign in normally in the target browser for those sites. |
| **Diting is not running or not reachable** | Start Diting on loopback (`DITING_BIND=127.0.0.1:8089 diting`) or sync directly to a browser/CDP target with `--to firefox`, `--to chrome`, or `--to cdp`. |

---

<a id="faq"></a>

## FAQ

<details>
<summary><strong>Why doesn't Cookie Bridge trigger macOS Keychain prompts when reading Chrome, Arc, or Brave cookies?</strong></summary>

Tools that parse Chromium's encrypted `Cookies` SQLite values directly must ask macOS Keychain (or Linux Secret Service / Windows DPAPI) for the browser's safe-storage encryption key. Cookie Bridge instead copies `Cookies` and `Local State` into an ephemeral temp folder and launches your already-trusted browser binary headlessly (`--headless=new`), reading decrypted cookies through loopback CDP (`Network.getCookies`). Because the browser binary accesses its own key entry, the OS does not prompt third-party binaries for Keychain access.
</details>

<details>
<summary><strong>Can I export cookies from Chrome or Firefox while my source browser is still open?</strong></summary>

**Yes for reading (`--from`)**: Cookie Bridge uses SQLite's online backup API for Chromium sources and read-only SQLite access for Firefox sources, so you usually do not need to close your source browser. **Destination profile writes (`--to <browser> --write-profile`)** require the target browser to be completely closed so its live SQLite database is never corrupted. Live CDP targets (`--to cdp`) and Diting (`--to diting`) work while running.
</details>

<details>
<summary><strong>Does Cookie Bridge keep two browsers synchronized continuously?</strong></summary>

No. Every `cookie-bridge sync` run performs an explicit, one-way point-in-time copy for the domains you name. Logging out in one browser later does not automatically revoke cookies already copied into another browser or Diting session.
</details>

<details>
<summary><strong>Can an AI agent read my actual cookie values through the MCP server or Agent Skill?</strong></summary>

No. Cookie Bridge never prints or returns raw cookie values in CLI output, `--json`, logs, or MCP tool payloads — only cookie counts, cookie names, verification status, and backup paths. For maximum safety with MCP clients, launch `cookie-bridge mcp` in **Scoped Mode** with explicit `--domain`, `--from`, and `--to` allowlists.
</details>

---

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
bash scripts/check-skill.sh
```

Or run the full validation suite via [`just`](justfile):

```sh
just check
```

Contributions are welcome — please read [**`CONTRIBUTING.md`**](CONTRIBUTING.md) before opening a pull request and check [**`CHANGELOG.md`**](CHANGELOG.md) for release history.

---

## License

Released under the [**MIT License**](LICENSE).

Chrome, Chromium, Firefox, Safari, Microsoft Edge, Brave, Vivaldi, Opera, Arc, Zen, LibreWolf, Waterfox, Mullvad, Cursor, Visual Studio Code, Windsurf, Claude, Codex, ChatGPT, Perplexity, and 1Password are trademarks of their respective owners. Cookie Bridge is an independent open-source project and is not affiliated with or endorsed by any browser or editor vendor.
