//! Writing a cookie set back into a closed Chromium-family profile.

use std::path::PathBuf;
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
    let temp_db = staged.join(target_db.strip_prefix(profile_path)?);
    if !temp_db.is_file()
        || (staged.join("Cookies").exists() && staged.join("Network/Cookies").exists())
        || !report.missing.is_empty()
    {
        bail!("incomplete or ambiguous Chromium import, original profile unchanged");
    }
    profile::copy_db(&temp_db, &target_db)?;

    Ok(ProfileWrite {
        profile: profile_path.to_path_buf(),
        backup,
        written: report.written,
        missing: report.missing,
    })
}
