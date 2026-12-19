//! Configuration loading and resolved runtime settings.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::domain::{HARD_BLOCKED, normalize_domain};
use crate::paths;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Diting HTTP base URL.
    pub diting_url: String,
    /// Chromium-family binary used for the headless decrypt run.
    pub chromium_binary: Option<PathBuf>,
    /// Chromium profile directory, usually .../Default.
    pub chromium_profile: Option<PathBuf>,
    /// Extra domains that must never be exported.
    pub blocked_domains: Vec<String>,
    /// Time to wait after navigation before reading cookies.
    pub navigation_wait_ms: u64,
    /// Maximum wait for the Chromium `DevTools` endpoint.
    pub chromium_timeout_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            diting_url: crate::DEFAULT_DITING_URL.to_string(),
            chromium_binary: None,
            chromium_profile: None,
            blocked_domains: Vec::new(),
            navigation_wait_ms: 900,
            chromium_timeout_secs: 15,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub profile: Option<PathBuf>,
    pub chromium: Option<PathBuf>,
    pub diting_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub diting_url: String,
    pub profile: PathBuf,
    pub chromium: PathBuf,
    pub blocked_domains: Vec<String>,
    pub navigation_wait_ms: u64,
    pub chromium_timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct Loaded {
    pub config: Config,
    pub path: PathBuf,
    pub existed: bool,
}

impl Config {
    /// Load config from `--config`, `COOKIE_BRIDGE_CONFIG`, or the default path.
    pub fn load(explicit: Option<&Path>) -> Result<Loaded> {
        let path = explicit
            .map(paths::expand_tilde)
            .or_else(|| std::env::var_os("COOKIE_BRIDGE_CONFIG").map(PathBuf::from))
            .or_else(|| std::env::var_os("DITING_COOKIE_SYNC_CONFIG").map(PathBuf::from))
            .unwrap_or_else(paths::default_config_path);
        let existed = path.is_file();
        let mut config = if existed {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("reading config {}", path.display()))?;
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?
        } else {
            Self::default()
        };

        if let Ok(value) = std::env::var("DITING_URL") {
            config.diting_url = value;
        }
        if let Ok(value) = std::env::var("CHROMIUM_BIN") {
            config.chromium_binary = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("CHROMIUM_PROFILE") {
            config.chromium_profile = Some(PathBuf::from(value));
        }

        config.diting_url = config.diting_url.trim().trim_end_matches('/').to_string();
        config.diting_url = crate::diting::normalize_base(&config.diting_url)?;
        config.blocked_domains = config
            .blocked_domains
            .iter()
            .map(|domain| normalize_domain(domain).context("invalid blocked_domains entry"))
            .collect::<Result<_>>()?;

        Ok(Loaded {
            config,
            path,
            existed,
        })
    }

    /// Resolve CLI overrides, config values, and platform detection into one
    /// settings object.
    pub fn resolve(&self, overrides: &Overrides) -> Result<Settings> {
        let profile_override = overrides
            .profile
            .as_deref()
            .or(self.chromium_profile.as_deref());
        let profile = match profile_override {
            Some(path) => paths::find_profile(Some(path))?,
            None => paths::find_profile(None).unwrap_or_default(),
        };
        let binary_override = overrides
            .chromium
            .as_deref()
            .or(self.chromium_binary.as_deref());
        let chromium = match binary_override {
            Some(path) => paths::find_binary(Some(path))?,
            None => paths::find_binary(None).unwrap_or_default(),
        };
        let diting_url = overrides
            .diting_url
            .as_deref()
            .unwrap_or(&self.diting_url)
            .trim()
            .trim_end_matches('/')
            .to_string();
        let diting_url = crate::diting::normalize_base(&diting_url)?;

        let mut blocked: Vec<String> = HARD_BLOCKED.iter().map(ToString::to_string).collect();
        for domain in &self.blocked_domains {
            if !blocked.contains(domain) {
                blocked.push(domain.clone());
            }
        }

        Ok(Settings {
            diting_url,
            profile,
            chromium,
            blocked_domains: blocked,
            navigation_wait_ms: self.navigation_wait_ms.clamp(100, 5_000),
            chromium_timeout_secs: self.chromium_timeout_secs.clamp(3, 60),
        })
    }

    #[must_use]
    pub fn sample_toml() -> String {
        let config = Self::default();
        toml::to_string_pretty(&config).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_blocklist_includes_one_password() {
        assert!(HARD_BLOCKED.contains(&"1password.com"));
        assert!(HARD_BLOCKED.contains(&"1passwordusercontent.com"));
        assert!(HARD_BLOCKED.contains(&"agilebits.com"));
    }

    #[test]
    fn sample_toml_round_trips() {
        let text = Config::sample_toml();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.diting_url, Config::default().diting_url);
    }
}
