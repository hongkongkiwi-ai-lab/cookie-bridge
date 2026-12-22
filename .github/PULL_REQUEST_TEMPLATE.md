## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Link any related issues, e.g. Closes #123 -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Browser / AI IDE adapter
- [ ] Security / blocklist update
- [ ] Agent Skill / packaging / CI
- [ ] Documentation
- [ ] Refactor / tests

## Security & Privacy Check

- [ ] No real cookies, browser profiles, session IDs, tokens, or personal paths are included in code, fixtures, tests, or PR descriptions.
- [ ] The hard blocklist (`1password.com`, `1passwordusercontent.com`, `agilebits.com`) is unchanged (or this is a privately reviewed security fix).
- [ ] Tests do not launch a real browser or require a running Diting instance.

## Verification

Run `just check` (or the individual commands below) and check what you ran:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --all --locked`
- [ ] `just check-skill` (if modifying `skills/` or release packaging)
- [ ] `just check-workflows` (if modifying `.github/workflows/` or `scripts/check-skill.sh`)

## Checklist

- [ ] Added or updated unit tests (especially for domain matching, blocklist, or cookie-shaping changes).
- [ ] Updated `CHANGELOG.md` for user-visible changes.
- [ ] Updated `README.md` / `AGENT-BROWSERS.md` if CLI flags, MCP tools, or supported browsers changed.
- [ ] All commits are signed (required by branch protection on `main`).
