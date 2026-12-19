//! Writing a cookie set back into a closed Firefox-family profile.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, params_from_iter};
use serde::Serialize;

use crate::browser::{Browser, Family};
use crate::cookie::CdpCookie;

#[derive(Debug, Clone, Serialize)]
pub struct FirefoxWrite {
    pub profile: PathBuf,
    pub backup: PathBuf,
    pub written: usize,
    pub missing: Vec<String>,
}

/// Import cookies into a Firefox-family profile. The browser must be closed.
#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
pub fn write_profile(browser: &Browser, cookies: &[CdpCookie]) -> Result<FirefoxWrite> {
    if browser.family != Family::Firefox {
        bail!("this is not a Firefox-family profile");
    }
    let profile = browser
        .profile
        .as_deref()
        .context("Firefox target has no profile")?;
    if browser.is_running() {
        bail!(
            "{} appears to be running; quit it before writing {}",
            browser.name,
            profile.display()
        );
    }
    let db = profile.join("cookies.sqlite");
    if !db.is_file() {
        bail!("no cookies.sqlite under {}", profile.display());
    }

    let backup = crate::profile::backup_db(&db)?;
    let mut database = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    database.busy_timeout(Duration::from_secs(5))?;
    let conn = database.transaction()?;
    let scale = crate::firefox::expiry_scale(&conn)?;
    let columns = table_columns(&conn)?;
    let now_micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
        });
    let mut written = 0;
    let mut missing = Vec::new();

    for cookie in cookies {
        let path = if cookie.path.is_empty() {
            "/".to_string()
        } else {
            cookie.path.clone()
        };
        let mut names = vec![
            "originAttributes",
            "name",
            "value",
            "host",
            "path",
            "expiry",
        ];
        let mut values = vec![
            Value::Text(String::new()),
            Value::Text(cookie.name.clone()),
            Value::Text(cookie.value.clone()),
            Value::Text(cookie.domain.clone()),
            Value::Text(path.clone()),
            Value::Integer(if cookie.session {
                0
            } else {
                (cookie.expires.max(0.0) * scale) as i64
            }),
        ];
        let site = same_site(&cookie.same_site);
        for (name, value) in [
            ("lastAccessed", now_micros),
            ("creationTime", now_micros),
            ("isSecure", i64::from(cookie.secure)),
            ("isHttpOnly", i64::from(cookie.http_only)),
            ("sameSite", site),
            ("rawSameSite", site),
        ] {
            if columns.contains(name) {
                names.push(name);
                values.push(Value::Integer(value));
            }
        }
        let count = names.len();
        let placeholders = vec!["?"; count].join(",");
        conn.execute(
            "DELETE FROM moz_cookies WHERE originAttributes = '' AND name = ? AND host = ? AND path = ?",
            rusqlite::params![cookie.name, cookie.domain, path],
        )
        .context("deleting an existing Firefox cookie")?;
        conn.execute(
            &format!(
                "INSERT INTO moz_cookies ({}) VALUES ({placeholders})",
                names.join(",")
            ),
            params_from_iter(values.iter()),
        )
        .context("inserting Firefox cookie")?;
        written += 1;
    }

    // Check keys in the default container before committing the batch.
    for cookie in cookies {
        let check_path = if cookie.path.is_empty() {
            "/"
        } else {
            &cookie.path
        };
        let present: i64 = conn.query_row(
            "SELECT count(*) FROM moz_cookies WHERE originAttributes = '' AND name = ? AND host = ? AND path = ?",
            rusqlite::params![cookie.name, cookie.domain, check_path],
            |row| row.get(0),
        )?;
        if present == 0 {
            missing.push(cookie.name.clone());
        }
    }
    if browser.is_running() || !missing.is_empty() {
        bail!("Firefox opened or verification failed, rolling back profile changes");
    }
    conn.commit()?;

    Ok(FirefoxWrite {
        profile: profile.to_path_buf(),
        backup,
        written: written - missing.len(),
        missing,
    })
}

fn table_columns(conn: &Connection) -> Result<std::collections::HashSet<String>> {
    let mut stmt = conn.prepare("PRAGMA table_info(moz_cookies)")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut columns = std::collections::HashSet::new();
    for row in rows {
        columns.insert(row?);
    }
    Ok(columns)
}

fn same_site(value: &str) -> i64 {
    match value {
        "None" => 0,
        "Lax" => 1,
        "Strict" => 2,
        _ => 256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fake_profile() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("profile");
        fs::create_dir_all(&profile).unwrap();
        let conn = Connection::open(profile.join("cookies.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE moz_cookies (
                id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '',
                name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER,
                lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER,
                isHttpOnly INTEGER, sameSite INTEGER, rawSameSite INTEGER
            );
            CREATE UNIQUE INDEX moz_unique ON moz_cookies
                (originAttributes, name, host, path);",
        )
        .unwrap();
        (temp, profile)
    }

    #[test]
    fn writes_and_backs_up_firefox_cookies() {
        let (temp, profile) = fake_profile();
        let browser = Browser {
            id: "firefox".into(),
            name: "Firefox".into(),
            family: Family::Firefox,
            binary: None,
            profile: Some(profile.clone()),
        };
        let cookie = CdpCookie {
            name: "test".into(),
            value: "ok".into(),
            domain: ".example.com".into(),
            path: "/".into(),
            expires: 1_900_000_000.0,
            size: 0,
            http_only: true,
            secure: true,
            session: false,
            same_site: "Lax".into(),
            priority: String::new(),
            source_scheme: "Secure".into(),
            source_port: 443,
        };
        let db = Connection::open(profile.join("cookies.sqlite")).unwrap();
        db.execute_batch(
            "ALTER TABLE moz_cookies DROP COLUMN lastAccessed; PRAGMA user_version=16;",
        )
        .unwrap();
        let result = write_profile(&browser, std::slice::from_ref(&cookie)).unwrap();
        assert_eq!(result.written, 1);
        assert!(result.backup.is_file());
        let conn = Connection::open(profile.join("cookies.sqlite")).unwrap();
        let (value, secure): (String, i64) = conn
            .query_row(
                "SELECT value, isSecure FROM moz_cookies WHERE name='test'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(value, "ok");
        assert_eq!(secure, 1);
        let second = write_profile(&browser, std::slice::from_ref(&cookie)).unwrap();
        assert_ne!(result.backup, second.backup);
        let attributes: (i64, i64) = db
            .query_row("SELECT expiry,sameSite FROM moz_cookies", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(attributes, (1_900_000_000_000, 1));
        db.execute_batch("CREATE TRIGGER reject BEFORE INSERT ON moz_cookies BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        assert!(write_profile(&browser, &[cookie]).is_err());
        assert_eq!(
            db.query_row("SELECT count(*) FROM moz_cookies", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        drop(temp);
    }
}
