//! Reading the Chromium profile and making a consistent cookie-DB copy.

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, backup::Backup};
use serde::Serialize;

use crate::domain::is_blocked;
use crate::paths;

/// Copy `Cookies` and `Local State` into a fresh `Default` profile directory.
///
/// The source database is opened read-only and copied with `SQLite`'s online
/// backup API, so a running Chromium does not produce a torn file.
pub fn copy_profile(profile: &Path, user_data_dir: &Path) -> Result<()> {
    let source = paths::cookie_db(profile).with_context(|| {
        format!(
            "no Cookies database under {}; is this a Chromium profile?",
            profile.display()
        )
    })?;
    let local_state = paths::local_state(profile);
    if !local_state.is_file() {
        bail!(
            "no Local State next to {} (needed for Chromium cookie decryption)",
            profile.display()
        );
    }

    let default_dir = user_data_dir.join("Default");
    fs::create_dir_all(&default_dir)
        .with_context(|| format!("creating {}", default_dir.display()))?;
    let destination = default_dir.join(source.strip_prefix(profile)?);
    fs::create_dir_all(destination.parent().context("missing cookie directory")?)?;
    copy_db(&source, &destination)?;
    fs::copy(&local_state, user_data_dir.join("Local State"))
        .with_context(|| format!("copying {} to temporary profile", local_state.display()))?;
    Ok(())
}

pub(crate) fn backup_db(source: &Path) -> Result<std::path::PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let name = source
        .file_name()
        .context("missing database name")?
        .to_string_lossy();
    let tmp = tempfile::Builder::new()
        .prefix(&format!("{name}.bak-{stamp}-"))
        .tempfile_in(source.parent().context("missing profile directory")?)?
        .into_temp_path();
    copy_db(source, &tmp)?;
    Ok(tmp.keep()?)
}

pub(crate) fn copy_db(source: &Path, destination: &Path) -> Result<()> {
    let source_conn = Connection::open_with_flags(source, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", source.display()))?;
    let mut destination_conn = Connection::open(destination)
        .with_context(|| format!("creating {}", destination.display()))?;
    {
        let backup = Backup::new(&source_conn, &mut destination_conn)
            .context("starting SQLite cookie backup")?;
        backup
            .run_to_completion(64, Duration::from_millis(10), None)
            .context("copying the cookie database")?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: i64,
    pub blocked: bool,
}

/// List cookie domains and counts without decrypting any values.
pub fn list_domains(profile: &Path, blocked: &[String]) -> Result<Vec<DomainCount>> {
    let source = paths::cookie_db(profile).with_context(|| {
        format!(
            "no Cookies database under {}; is this a Chromium profile?",
            profile.display()
        )
    })?;
    let conn = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", source.display()))?;
    let mut stmt = conn
        .prepare(
            "SELECT host_key, count(*) FROM cookies GROUP BY host_key ORDER BY count(*) DESC, host_key",
        )
        .context("querying the cookies table")?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .context("reading cookie domains")?;
    let mut domains: Vec<DomainCount> = Vec::new();
    for row in rows {
        let (domain, count) = row?;
        let domain = domain.trim_start_matches('.').to_ascii_lowercase();
        if let Some(existing) = domains.iter_mut().find(|entry| entry.domain == domain) {
            existing.count += count;
            continue;
        }
        domains.push(DomainCount {
            blocked: is_blocked(&domain, blocked),
            domain,
            count,
        });
    }
    domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    Ok(domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_profile() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        let default = temp.path().join("Default");
        fs::create_dir_all(&default).unwrap();
        let conn = Connection::open(default.join("Cookies")).unwrap();
        conn.execute_batch(
            "CREATE TABLE cookies (host_key TEXT, name TEXT);\
             INSERT INTO cookies VALUES ('.example.com', 'a');\
             INSERT INTO cookies VALUES ('example.com', 'b');\
             INSERT INTO cookies VALUES ('.1password.com', 'c');",
        )
        .unwrap();
        fs::write(temp.path().join("Local State"), b"{}").unwrap();
        temp
    }

    #[test]
    fn lists_and_merges_domains() {
        let temp = make_profile();
        let profile = temp.path().join("Default");
        let domains = list_domains(&profile, &["1password.com".to_string()]).unwrap();
        assert_eq!(domains.len(), 2);
        let example = domains.iter().find(|d| d.domain == "example.com").unwrap();
        assert_eq!(example.count, 2);
        assert!(!example.blocked);
        let blocked = domains
            .iter()
            .find(|d| d.domain == "1password.com")
            .unwrap();
        assert!(blocked.blocked);
    }

    #[test]
    fn preserves_network_layout() {
        let temp = make_profile();
        let profile = temp.path().join("Default");
        fs::create_dir(profile.join("Network")).unwrap();
        fs::rename(profile.join("Cookies"), profile.join("Network/Cookies")).unwrap();
        let dest = temp.path().join("copy");
        copy_profile(&profile, &dest).unwrap();
        assert!(dest.join("Default/Network/Cookies").is_file());
    }

    #[test]
    fn copies_database_consistently() {
        let temp = make_profile();
        let profile = temp.path().join("Default");
        let destination = temp.path().join("copy");
        copy_profile(&profile, &destination).unwrap();
        let conn = Connection::open(destination.join("Default").join("Cookies")).unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM cookies", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 3);
        assert!(destination.join("Local State").is_file());
    }
}
