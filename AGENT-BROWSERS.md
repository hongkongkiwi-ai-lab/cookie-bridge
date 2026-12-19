# Coding agent browser compatibility

Reviewed 2026-12-20. This sample covers 25 coding tools and workspaces across
desktop editors, agent managers, command lines and hosted builders. It is
not a measured usage ranking. Product links document the browser feature or
the nearest workflow found. They do not certify DevTools access.

A **candidate** has a macOS inventory ID. Check `targets --app <id> --json`
for a bundle path and launch availability. New editor entries require a
detected Electron framework for the launch helper. App names and packaging
can change between releases. No live session transfers were performed for
this review.

Use only a user-enabled loopback endpoint. A compatible app must expose the
intended site as a distinct page or webview in its DevTools target list and
support the CDP Network domain. Verify the host and exact target ID. An editor
shell, an iframe in a shared renderer or an unrelated Chrome session is
insufficient. Scoped MCP deliberately disables live endpoints.

| Product and evidence | Browser workflow | Cookie Bridge handling |
|---|---|---|
| [T3 Code](https://github.com/pingdotgg/t3code/blob/main/docs/user/browser.md) | Preview browser | Candidate `t3code` |
| [Cursor](https://cursor.com/for/web-development) | Cursor Browser | Candidate `cursor` |
| [GitHub Copilot in VS Code](https://code.visualstudio.com/docs/agents/run/browser-tools) | Integrated browser or external browser | Candidates `vscode`, `vscode-insiders` for integrated pages |
| [Google Antigravity](https://antigravity.google/docs/browser/) | Browser tools vary by surface, including external Chrome | Candidates `antigravity`, `antigravity-ide` for local embedded pages only |
| [Devin Desktop / Windsurf](https://docs.devin.ai/desktop/changelog) | Preview tab | Candidates `windsurf`, `windsurf-next`, `devin`, `devin-desktop` |
| [OpenAI Codex](https://developers.openai.com/blog/how-i-stay-in-the-flow-with-ultrafast) | In-app browser | Candidate `codex` checks Codex and ChatGPT bundle names |
| [Claude Code Desktop](https://code.claude.com/docs/en/changelog) | Claude Browser and Preview | Candidate `claude`, subject to app policies |
| [Qoder](https://docs.qoder.com/qoder/browser) | Built-in browser | Candidate `qoder` |
| [TRAE](https://www.trae.ai/ide) | Preview tab | Candidate `trae` |
| [Craft Agents](https://github.com/craft-ai-agents/craft-agents-oss/issues/928) | Browser windows | Candidate `craft-agents` |
| [Conductor](https://www.conductor.build/changelog/0.62.0-repo-settings-browser-preview) | In-app browser preview | Candidate `conductor` |
| [Superset](https://superset.sh/nl/compare/superset-vs-claude-code) | Browser preview | Candidate `superset` |
| [Emdash Classic](https://github.com/generalaction/emdash/discussions/2465) | In-app browser tabs | Candidate `emdash` |
| [Kiro](https://kiro.dev/docs/chat/webtools/) | Search and fetch documented, embedded page unconfirmed | `kiro` bundle check only until a page is verified |
| [JetBrains IDEs with Junie](https://www.jetbrains.com/help/idea/editing-html-files.html) | IDE HTML preview | Inventory only, no JCEF launcher |
| [Kilo Code](https://kilo.ai/docs/code-with-ai/features/browser-use) | Agent Manager preview and separate Playwright automation | Check the host editor for a distinct preview page |
| [Cline](https://github.com/cline/cline/discussions/14613) | Desktop browser proposal | No confirmed standalone integration |
| [Zed](https://zed.dev/acp) | Agent integration through ACP | No local browser endpoint verified |
| [OpenCode Desktop](https://opencode.ai/changelog?area=desktop) | Browser pane with its own engine | Inventory only, no verified launcher |
| [Gemini CLI](https://geminicli.com/docs/core/subagents/) | Browser agent uses Chrome | Separate browser, no embedded target |
| [Replit Agent](https://docs.replit.com/references/editor/preview) | Workspace preview | No dedicated local target |
| [Bolt](https://support.bolt.new/release-notes) | Web or hosted preview | No dedicated local target |
| [Lovable](https://docs.lovable.dev/features/preview-toolbar) | Web app preview | No dedicated local target |
| [v0](https://v0.app/docs/faqs) | Sandbox preview | No dedicated local target |
| [OpenHands](https://docs.openhands.dev/openhands/usage/agent-canvas/overview) | Web UI and sandbox | No dedicated local target |

Other candidates include VSCodium, ZCode and Positron. The generic live
target workflow also works without an inventory entry when a compatible
page is available. See the [CLI workflow](README.md#built-in-app-browsers).
