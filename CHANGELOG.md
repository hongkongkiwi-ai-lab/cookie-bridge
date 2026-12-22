# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog, and the project uses semantic versioning.

## [Unreleased]

## [0.8.0] - 2026-12-22

### Added

- Human-only ASCII CLI banner on interactive TTYs for `doctor`, `browsers`, and `targets` (automatically suppressed for MCP, `--json`, `--no-banner`, non-TTY pipes, `NO_COLOR`, CI, and AI coding agents).
- `cargo-binstall` metadata in `Cargo.toml` for instant prebuilt binary installation across macOS, Linux, and Windows.
- Native Linux `.deb` and `.rpm` (`amd64` / `arm64`) packaging via `packaging/nfpm.yaml` in the release workflow.
- Windows `.zip` repackaging, Winget release automation (`vedantmgoyal9/winget-releaser`), and Scoop manifest (`packaging/scoop/cookie-bridge.json`).
- Arch Linux AUR `cookie-bridge-bin` `PKGBUILD` (`packaging/aur/PKGBUILD`) and Nix flake (`flake.nix`).
- Feature-gated `remote-sync` (SSH pipe transport, X25519 peer trust store, E2EE sync vault) and opt-in `pq-backup` (hybrid `ML-KEM-768` + `X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305` zero-knowledge backups with Argon2id-wrapped keyfiles, OS keyring support, `rotate-key`, and `folder`/`git`/`gist`/`s3` backends).
- Pre-configured variant release builds in `.github/workflows/release.yml`: `cookie-sync` (`--features full`) and `cookie-sync-local` (`--no-default-features`).

### Security

- Upgraded `x25519-dalek` to `3.0` (`curve25519-dalek` `5.1.0`) to resolve `RUSTSEC-2026-0620` (scalar multiplication arithmetic bug in the AVX-512 backend).

## [0.7.0] - 2026-12-20

### Added

- Offer a prefilled GitHub issue when a Rust panic escapes the CLI. Review the draft before submitting. Panic messages and backtraces stay out of the link.
- Save a local crash report and suppress interactive prompts in MCP server mode.

## [0.6.0] - 2026-12-20

### Changes for existing users

- Diting and DevTools require loopback endpoints. HTTP redirects are disabled.
- Landing URLs must match the exact host. Live destinations accept one domain per call.
- Exclude host-only parent cookies and Firefox container cookies from unrelated sessions.
- Reject malformed blocklist entries and report Diting creation failures through the CLI exit status.

### Added and fixed

- Restore the standalone skill archive and include it in release checksums.
- Preserve Chromium database layout, check shutdown and create unique SQLite backups.
- Fix lock detection, Firefox target reporting, transactional writes, optional columns,
  SameSite values and expiry units for newer Firefox databases.
- Use configured Chromium defaults for CLI sync and list when no source is selected.

- Allow multiple exact hosts, sources and destinations with repeatable MCP flags `--domain`, `--from` and
  `--to`. Force previews with `--dry-run`.
- Expand macOS agent inventory and launch checks. Require an exact ID for CDP webviews and reject ambiguous page selection.
- Honor explicit MCP `--profile` and `--chromium` overrides during sync.

## [0.5.0] - 2026-12-18

### Added

- T3 Code and T3 Code (Beta) bundle detection on macOS, T3 aliases, and an
  optional app filter for CLI `targets` and MCP `list_targets`.
- A standalone `skills/cookie-bridge` package for the skills CLI, with
  on-demand T3 Code Preview instructions and a checksummed release archive.
- CI installation tests with the skills CLI.

### Fixed

- MCP now reports the same version as the CLI on every release.
- Disabled the unused optional `chrono` integration in the MCP dependency.
- Manual releases build the selected tag and verify the same commit before
  publishing.

## [0.4.0] - 2026-12-16

### Added

- Multi-profile and channel detection: Chrome Beta/Dev/Canary, Edge
  Beta/Dev/Canary, Brave Beta/Nightly, Vivaldi Snapshot, Opera GX/Beta/Developer,
  plus non-default profiles such as `Profile 2`.
- Firefox-family profile writes with a timestamped `cookies.sqlite` backup.
- Read-only Safari `Cookies.binarycookies` source, with a Full Disk Access hint.
- `cookie-bridge launch <app>` helper for built-in app browsers.
- Built-in app detection for Claude, ChatGPT/Codex, VS Code, and JetBrains JCEF
  review notes.
- Better profile paths for Arc, ChatGPT Atlas, Comet and Dia.

### Notes

- Safari and Orion remain read-only or unsupported for writes.
- JetBrains and PandaCode are not CDP cookie targets.

## [0.3.0] - 2026-12-16

### Added

- Live CDP source and target (`--to cdp`, `--from cdp`, `--target-cdp`,
  `--source-cdp`, `--cdp-target`) for built-in app browsers.
- `cookie-bridge targets` and `targets --cdp-url` to review embedded browsers
  and live page targets.
- Detection of T3 Code, Codex, Antigravity, Cursor, Windsurf, and PandaCode
  built-in browser partitions.
- MCP `list_targets` tool and CDP arguments on `sync_cookies`.

### Notes

- PandaCode has no Chromium cookie store (WebKit/Tauri) and is not a CDP target.
- Live CDP targets modify the running app session directly; there is no profile
  backup.

## [0.2.1] - 2026-12-16

### Changed

- CLI help now describes the multi-browser model instead of Diting-only sync.

## [0.2.0] - 2026-12-16

### Added

- Multi-browser source support: Chromium-family profiles and Firefox-family
  `cookies.sqlite` profiles.
- Browser discovery via `cookie-bridge browsers` and auto-detection for
  Chromium, Chrome, Edge, Brave, Vivaldi, Opera, Arc, Atlas, Comet, Dia, Firefox,
  Zen, LibreWolf, Waterfox, and Mullvad Browser.
- Chromium profile targets, with a closed-browser check, timestamped cookie
  database backup, headless CDP import, and a verified write-back.
- Diting remains the default target.
- MCP `list_browsers` tool and `from`/`to`/`write_profile` arguments.

### Changed

- Renamed the project and binary from `diting-cookie-sync` to `cookie-bridge`.
- Config directory is now `cookie-bridge`; the legacy config environment
  variable is still accepted.
- Chromium cookie import closes the browser gracefully before copying the
  database back.

## [0.1.1] - 2026-12-16

### Fixed

- Kept the config blocklist test independent of the local browser profile so
  CI runs on machines without Chromium.
- Checked out the release tag before `gh release create`, fixing the publish job.

## [0.1.0] - 2026-12-16

### Added

- Rust CLI and MCP stdio server for copying selected Chromium cookies into
  fresh Diting sessions.
- Headless Chromium cookie export over CDP, with SQLite online backup of the
  profile database.
- Hard blocklist for 1Password and related domains.
- Per-domain filtering, host-only/domain-cookie preservation, and Diting
  cookie-name verification.
- `sync`, `mcp`, `doctor`, `list`, and `config` subcommands.
- Cross-platform profile and binary detection.
- CI, release workflow, agent skill, and security documentation.
