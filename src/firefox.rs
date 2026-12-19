//! Firefox-family cookie sources (`cookies.sqlite`, `moz_cookies`).

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use crate::cookie::{CdpCookie, select_cookies};
use crate::domain::is_blocked;
use crate::profile::DomainCount;

// Firefox schema 16 migrated expiry from Unix seconds to milliseconds.
pub(crate) fn expiry_scale(conn: &Connection) -> Result<f64> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(if version >= 16 { 1000.0 } else { 1.0 })
}

/// Read cookies for each requested domain from a Firefox profile.
///
/// Firefox stores cookie values in plaintext in the profile's `cookies.sqlite`,
/// unlike Chromium's encrypted `Cookies` database.
#[allow(clippy::cast_precision_loss)]
pub fn read_cookies(
    profile: &Path,
    domains: &[String],
    blocked: &[String],
) -> Result<HashMap<String, Vec<CdpCookie>>> {
    let db = profile.join("cookies.sqlite");
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", db.display()))?;
    let scale = expiry_scale(&conn)?;
    let has_attributes: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('moz_cookies') WHERE name='originAttributes' COLLATE NOCASE)",[],|row|row.get(0))?;
    let partition_filter = if has_attributes {
        " WHERE originAttributes = ''"
    } else {
        ""
    };
    let mut stmt = conn
        .prepare(&format!(
            "SELECT host, name, value, path, expiry, isSecure, isHttpOnly, sameSite \
             FROM moz_cookies{partition_filter}",
        ))
        .context("querying moz_cookies")?;
    let rows = stmt
        .query_map([], |row| {
            let host: String = row.get(0)?;
            let name: String = row.get(1)?;
            let value: String = row.get(2)?;
            let path: String = row.get(3)?;
            let expiry: Option<i64> = row.get(4)?;
            let secure: i64 = row.get(5)?;
            let http_only: i64 = row.get(6)?;
            let same_site: Option<i64> = row.get(7)?;
            Ok(CdpCookie {
                name,
                value,
                domain: host,
                path,
                expires: expiry.unwrap_or(0).max(0) as f64 / scale,
                size: 0,
                http_only: http_only != 0,
                secure: secure != 0,
                session: expiry.unwrap_or(0) <= 0,
                same_site: match same_site.unwrap_or(256) {
                    0 => "None",
                    1 => "Lax",
                    2 => "Strict",
                    _ => "Unspecified",
                }
                .to_string(),
                priority: String::new(),
                source_scheme: "Secure".to_string(),
                source_port: 0,
            })
        })
        .context("reading moz_cookies")?;

    let cookies: Vec<CdpCookie> = rows.collect::<std::result::Result<_, _>>()?;
    let mut by_domain = HashMap::new();
    for domain in domains {
        by_domain.insert(
            domain.clone(),
            select_cookies(cookies.clone(), domain, blocked),
        );
    }
    Ok(by_domain)
}

/// List cookie domains and counts without reading any cookie values.
pub fn list_domains(profile: &Path, blocked: &[String]) -> Result<Vec<DomainCount>> {
    let db = profile.join("cookies.sqlite");
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", db.display()))?;
    let mut stmt = conn
        .prepare(
            "SELECT host, count(*) FROM moz_cookies GROUP BY host ORDER BY count(*) DESC, host",
        )
        .context("querying moz_cookies domains")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut domains: Vec<DomainCount> = Vec::new();
    for row in rows {
        let (host, count) = row?;
        let host = host.trim_start_matches('.').to_ascii_lowercase();
        if let Some(existing) = domains.iter_mut().find(|entry| entry.domain == host) {
            existing.count += count;
            continue;
        }
        domains.push(DomainCount {
            blocked: is_blocked(&host, blocked),
            domain: host,
            count,
        });
    }
    domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    Ok(domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reads_firefox_cookies_and_filters_domains() {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("profile");
        fs::create_dir_all(&profile).unwrap();
        let conn = Connection::open(profile.join("cookies.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE moz_cookies (
                host TEXT, name TEXT, value TEXT, path TEXT, expiry INTEGER,
                isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER
            );
            INSERT INTO moz_cookies VALUES ('.example.com','a','one','/',1893456000000,1,0,1);
            INSERT INTO moz_cookies VALUES ('example.com','b','two','/',0,0,1,1);
            INSERT INTO moz_cookies VALUES ('.1password.com','secret','no','/',1893456000000,1,1,2);
            PRAGMA user_version=16;
            ALTER TABLE moz_cookies ADD COLUMN originAttributes TEXT DEFAULT '';
            INSERT INTO moz_cookies VALUES ('example.com','private','x','/',0,0,1,1,'^userContextId=2');",
        )
        .unwrap();
        let cookies = read_cookies(
            &profile,
            &["example.com".to_string()],
            &["1password.com".to_string()],
        )
        .unwrap();
        let selected = cookies.get("example.com").unwrap();
        assert_eq!(selected.len(), 2);
        assert!((selected[0].expires - 1_893_456_000.0).abs() < f64::EPSILON);
        assert_eq!(selected[0].same_site, "Lax");
        assert!(selected[1].http_only);
        assert!(selected[1].session);
    }
}
