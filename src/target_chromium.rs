//! Writing a cookie set back into a closed Chromium-family profile.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tempfile::TempDir;

use crate::browser::{Browser, Family};
use crate::cdp;
use crate::cookie::CdpCookie;
use crate::paths;
use crate::profile;

#[derive(Debug, Clone)]
pub struct ProfileWrite {
    pub profile: PathBuf,
    pub backup: PathBuf,
    pub written: usize,
    pub missing: Vec<String>,
}

/// Import cookies into an existing Chromium profile.
///
/// The browser must be closed (no `SingletonLock`). The original cookie
/// database is backed up first, and the final database is copied back only
/// after the headless import succeeds.
pub async fn write_profile(
    browser: &Browser,
    cookies: &[CdpCookie],
    timeout: Duration,
) -> Result<ProfileWrite> {
    if browser.family != Family::Chromium {
        bail!("profile import is only implemented for Chromium-family browsers");
    }
    let profile_path = browser
        .profile
        .as_deref()
        .context("target browser has no profile")?;
    let binary = browser
        .binary
        .as_deref()
        .context("target browser has no binary")?;
    if browser.is_running() {
        bail!(
            "{} appears to be running; quit it before writing {}",
            browser.name,
            profile_path.display()
        );
    }
    let target_db = paths::cookie_db(profile_path)
        .with_context(|| format!("no Cookies database under {}", profile_path.display()))?;
    let backup = profile::backup_db(&target_db)?;
    let temp = TempDir::new().context("creating temporary target profile")?;
    profile::copy_profile(profile_path, temp.path())?;
    let report = cdp::import_cookies(binary, temp.path(), cookies, timeout).await?;

    if browser.is_running() {
        bail!(
            "{} started while cookies were being imported; the original profile was not changed (backup: {})",
            browser.name,
            backup.display()
        );
    }

    let staged = temp.path().join("Default");
    let expected_rel = target_db.strip_prefix(profile_path)?;
    if !report.missing.is_empty() {
        bail!("incomplete or ambiguous Chromium import, original profile unchanged");
    }
    let temp_db = resolve_staged_cookie_db(&staged, expected_rel)
        .context("incomplete or ambiguous Chromium import, original profile unchanged")?;
    profile::copy_db(&temp_db, &target_db)?;

    Ok(ProfileWrite {
        profile: profile_path.to_path_buf(),
        backup,
        written: report.written,
        missing: report.missing,
    })
}

fn resolve_staged_cookie_db(staged: &Path, expected_rel: &Path) -> Option<PathBuf> {
    if staged.join("Cookies").exists() && staged.join("Network").join("Cookies").exists() {
        return None;
    }
    let expected = staged.join(expected_rel);
    if expected.is_file() {
        return Some(expected);
    }
    paths::cookie_db(staged)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn staged_cookie_db_matches_expected_layout() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("Default");
        fs::create_dir_all(staged.join("Network")).unwrap();
        fs::write(staged.join("Network/Cookies"), b"db").unwrap();
        assert_eq!(
            resolve_staged_cookie_db(&staged, Path::new("Network/Cookies")),
            Some(staged.join("Network/Cookies"))
        );
    }

    #[test]
    fn staged_cookie_db_handles_legacy_to_network_migration() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("Default");
        fs::create_dir_all(staged.join("Network")).unwrap();
        fs::write(staged.join("Network/Cookies"), b"db").unwrap();
        assert_eq!(
            resolve_staged_cookie_db(&staged, Path::new("Cookies")),
            Some(staged.join("Network/Cookies"))
        );
    }

    #[test]
    fn staged_cookie_db_handles_network_to_legacy_fallback() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("Default");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("Cookies"), b"db").unwrap();
        assert_eq!(
            resolve_staged_cookie_db(&staged, Path::new("Network/Cookies")),
            Some(staged.join("Cookies"))
        );
    }

    #[test]
    fn staged_cookie_db_rejects_ambiguous_layout() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("Default");
        fs::create_dir_all(staged.join("Network")).unwrap();
        fs::write(staged.join("Cookies"), b"legacy").unwrap();
        fs::write(staged.join("Network/Cookies"), b"network").unwrap();
        assert_eq!(
            resolve_staged_cookie_db(&staged, Path::new("Cookies")),
            None
        );
    }

    #[test]
    fn staged_cookie_db_rejects_missing_db() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("Default");
        fs::create_dir_all(staged.join("Network")).unwrap();
        assert_eq!(
            resolve_staged_cookie_db(&staged, Path::new("Cookies")),
            None
        );
    }
}
