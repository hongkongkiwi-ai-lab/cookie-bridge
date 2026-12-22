//! TTY-only ASCII banner for interactive human CLI sessions.
//!
//! Suppressed automatically when stdout is not a terminal, when `--json` or
//! `--no-banner` is passed, during `mcp` stdio execution, or when invoked from
//! CI or AI coding agents.

use std::io::IsTerminal;

/// Environment variables set by CI runners or AI coding agents.
const AUTOMATION_ENV_VARS: &[&str] = &[
    "COOKIE_BRIDGE_NO_BANNER",
    "NO_BANNER",
    "CI",
    "CLAUDECODE",
    "CLAUDE_CODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_THREAD_ID",
    "OPENAI_CODEX",
    "CURSOR_AGENT",
    "GEMINI_CLI",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "OPENCODE",
    "OPENCODE_AGENT",
    "AIDER",
    "GOOSE_TERMINAL",
    "CLINE_ACTIVE",
    "WINDSURF_AGENT",
    "COPILOT_AGENT",
    "AI_AGENT",
];

fn env_flag_enabled(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
}

/// Returns `true` if environment variables indicate CI, dumb terminal, or an AI agent.
pub fn is_automation_env_with<F>(mut get_env: F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(term) = get_env("TERM")
        && term.eq_ignore_ascii_case("dumb")
    {
        return true;
    }
    AUTOMATION_ENV_VARS
        .iter()
        .any(|key| get_env(key).is_some_and(|v| env_flag_enabled(&v)))
}

/// Returns `true` when interactive human CLI output should display the ASCII banner.
pub fn should_display_interactive() -> bool {
    std::io::stdout().is_terminal() && !is_automation_env_with(|k| std::env::var(k).ok())
}

/// Checks raw CLI argv before Clap parses `--help` so top-level help only gets
/// the banner for interactive human terminals.
pub fn should_attach_help_banner<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    if !should_display_interactive() {
        return false;
    }
    should_attach_help_for_args(args)
}

fn should_attach_help_for_args<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for (idx, raw) in args.into_iter().enumerate() {
        if idx == 0 {
            continue;
        }
        let arg = raw.as_ref();
        if matches!(arg, "--no-banner" | "--json" | "mcp") {
            return false;
        }
    }
    true
}

/// Returns `true` when ANSI color sequences should be emitted on a terminal.
pub fn color_enabled_with<F>(mut get_env: F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if get_env("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if get_env("CLICOLOR").is_some_and(|v| v.trim() == "0") {
        return false;
    }
    if get_env("TERM").is_some_and(|t| t.eq_ignore_ascii_case("dumb")) {
        return false;
    }
    true
}

/// Returns `true` if the current terminal supports ANSI colors.
pub fn color_enabled() -> bool {
    color_enabled_with(|k| std::env::var(k).ok())
}

/// Renders the 6-line `cookie-bridge` ASCII emblem and wordmark (max 70 columns).
pub fn render(color: bool) -> String {
    let version = env!("CARGO_PKG_VERSION");
    if !color {
        return format!(
            concat!(
                "       .-\"\"\"-.  .                        _     _\n",
                "     .' o   o `._ *    ___   ___   ___  | | __(_)  ___\n",
                "   /|  o   o    |\\    / __| / _ \\ / _ \\ | |/ /| | / _ \\\n",
                "  / | \\   o   / | \\  | (__ | (_) | (_) ||   < | ||  __/\n",
                " ===|==`-...-'==|===  \\___| \\___/ \\___/ |_|\\_\\|_| \\___| :: BRIDGE\n",
                "   =|=   ~~~   =|=    Loopback browser session sync  .  v{version}"
            ),
            version = version
        );
    }

    let amb = "\x1b[33m";
    let cyn = "\x1b[1;36m";
    let bld = "\x1b[1m";
    let dim = "\x1b[2m";
    let rst = "\x1b[0m";

    format!(
        concat!(
            "       {amb}.-\"\"\"-.  .{rst}                        {bld}_     _{rst}\n",
            "     {amb}.' o   o `._ *{rst}    {bld}___   ___   ___  | | __(_)  ___{rst}\n",
            "   {cyn}/|{rst}{amb}  o   o    {rst}{cyn}|\\{rst}    {bld}/ __| / _ \\ / _ \\ | |/ /| | / _ \\{rst}\n",
            "  {cyn}/ | \\{rst}{amb}   o   {rst}{cyn}/ | \\{rst}  {bld}| (__ | (_) | (_) ||   < | ||  __/{rst}\n",
            " {cyn}===|=={rst}{amb}`-...-'{rst}{cyn}==|==={rst}  {bld}\\___| \\___/ \\___/ |_|\\_\\|_| \\___|{rst} {cyn}:: BRIDGE{rst}\n",
            "   {cyn}=|={rst}   {dim}~~~{rst}   {cyn}=|={rst}    {dim}Loopback browser session sync  .  v{version}{rst}"
        ),
        amb = amb,
        cyn = cyn,
        bld = bld,
        dim = dim,
        rst = rst,
        version = version,
    )
}

/// Prints the ASCII banner followed by a blank separator line to stdout.
pub fn print_if_enabled(enabled: bool) {
    if enabled {
        println!("{}\n", render(color_enabled()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn plain_banner_fits_standard_80_col_terminal_and_aligns_towers() {
        let plain = render(false);
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines.len(), 6);
        for line in &lines {
            assert!(
                line.len() <= 72,
                "banner line exceeded 72 cols ({}): {line}",
                line.len()
            );
            assert!(line.is_ascii(), "banner must use pure 7-bit ASCII: {line}");
        }
        // Left pylon '|' at column 4 and right pylon '|' at column 16 across bridge rows.
        for row in &lines[2..=5] {
            assert_eq!(row.as_bytes()[4], b'|', "left tower misaligned in: {row}");
            assert_eq!(row.as_bytes()[16], b'|', "right tower misaligned in: {row}");
        }
    }

    #[test]
    fn detects_ai_agent_and_ci_environments() {
        for key in [
            "CLAUDECODE",
            "CODEX_SANDBOX",
            "CURSOR_AGENT",
            "GEMINI_CLI",
            "ANTIGRAVITY_AGENT",
            "OPENCODE",
            "CI",
            "COOKIE_BRIDGE_NO_BANNER",
        ] {
            let mut env = HashMap::new();
            env.insert(key, "1".to_string());
            assert!(
                is_automation_env_with(|k| env.get(k).cloned()),
                "expected {key}=1 to suppress banner"
            );
        }

        let mut disabled = HashMap::new();
        disabled.insert("COOKIE_BRIDGE_NO_BANNER", "0".to_string());
        assert!(!is_automation_env_with(|k| disabled.get(k).cloned()));
    }

    #[test]
    fn respects_no_color_and_dumb_term() {
        let mut env = HashMap::new();
        assert!(color_enabled_with(|k| env.get(k).cloned()));

        env.insert("NO_COLOR", "1".to_string());
        assert!(!color_enabled_with(|k| env.get(k).cloned()));

        env.clear();
        env.insert("TERM", "dumb".to_string());
        assert!(!color_enabled_with(|k| env.get(k).cloned()));
        assert!(is_automation_env_with(|k| env.get(k).cloned()));
    }

    #[test]
    fn help_banner_suppressed_for_mcp_json_and_no_banner_flags() {
        assert!(should_attach_help_for_args(["cookie-bridge", "--help"]));
        assert!(!should_attach_help_for_args([
            "cookie-bridge",
            "--no-banner",
            "--help"
        ]));
        assert!(!should_attach_help_for_args(["cookie-bridge", "mcp"]));
        assert!(!should_attach_help_for_args([
            "cookie-bridge",
            "list",
            "--json"
        ]));
    }
}
