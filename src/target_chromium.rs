//! Writing a cookie set back into a closed Chromium-family profile.

use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use tempfile::TempDir;

use crate::browser::{Browser, Family};
use crate::cdp;
use crate::cookie::CdpCookie;
use std::path::{Path, PathBuf};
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
    let target_db = resolve_cookie_db(profile_path);
    let backup = backup_path(&target_db);
    fs::copy(&target_db, &backup)
        .with_context(|| format!("backing up {} to {}", target_db.display(), backup.display()))?;
    let permissions = fs::metadata(&target_db)
        .context("reading target cookie permissions")?
        .permissions();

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
    
    let temp_profile = temp.path().join("Default");
    let temp_db = resolve_cookie_db(&temp_profile);
    fs::copy(&temp_db, &target_db)
        .with_context(|| format!("writing imported cookies back to {}", target_db.display()))?;
    fs::set_permissions(&target_db, permissions).context("restoring cookie file permissions")?;

    Ok(ProfileWrite {
        profile: profile_path.to_path_buf(),
        backup,
        written: report.written,
        missing: report.missing,
    })
}

fn backup_path(db: &std::path::Path) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    db.with_file_name(format!("Cookies.bak-{stamp}"))
}

fn resolve_cookie_db(profile_dir: &Path) -> PathBuf {
    let direct = profile_dir.join("Cookies");
    if direct.is_file() {
        return direct;
    }

    let network_dir = profile_dir.join("Network");
    let nested = network_dir.join("Cookies");
    if network_dir.is_dir() && nested.is_file() {
        return nested;
    }

    // Fallback padrão para quando o arquivo ainda não existe (criação/cópia)
    if network_dir.is_dir() {
        nested
    } else {
        direct
    }
}
