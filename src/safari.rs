//! Read-only Safari cookie source (`Cookies.binarycookies`).
//!
//! Safari stores cookies in Apple's binarycookies format. Values are not
//! encrypted. Writing Safari cookies is not supported; this module only reads.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::cookie::{CdpCookie, select_cookies};
use crate::domain::is_blocked;
use crate::profile::DomainCount;

const MAC_EPOCH_OFFSET: f64 = 978_307_200.0;

#[derive(Debug, Clone, Serialize)]
pub struct SafariSource {
    pub cookie_file: std::path::PathBuf,
    pub cookie_count: usize,
}

/// Parse a Safari binarycookies file into normalized cookie records.
pub fn parse(data: &[u8]) -> Result<Vec<CdpCookie>> {
    if data.len() < 8 || &data[0..4] != b"cook" {
        bail!("not a Safari binarycookies file");
    }
    let pages = be_u32(data, 4)? as usize;
    if pages > (data.len() - 8) / 4 {
        bail!("truncated Safari page table");
    }
    let mut sizes = Vec::with_capacity(pages);
    let mut cursor = 8;
    for _ in 0..pages {
        sizes.push(be_u32(data, cursor)? as usize);
        cursor += 4;
    }
    let mut page_start = cursor;
    let mut cookies = Vec::new();
    for size in sizes {
        let page_end = page_start.checked_add(size).context("page overflow")?;
        if page_end > data.len() || page_start + 8 > page_end {
            bail!("truncated Safari cookie page");
        }
        let count = le_u32(data, page_start + 4)? as usize;
        if count > (size - 8) / 4 {
            bail!("truncated Safari offset table");
        }
        let mut offsets = Vec::with_capacity(count);
        for index in 0..count {
            offsets.push(le_u32(data, page_start + 8 + index * 4)? as usize);
        }
        for offset in offsets {
            let record = page_start
                .checked_add(offset)
                .context("cookie offset overflow")?;
            if record + 56 > page_end {
                bail!("truncated Safari cookie record");
            }
            let flags = le_u32(data, record + 8)?;
            let domain_offset = le_u32(data, record + 16)? as usize;
            let name_offset = le_u32(data, record + 20)? as usize;
            let path_offset = le_u32(data, record + 24)? as usize;
            let value_offset = le_u32(data, record + 28)? as usize;
            let expiry = f64::from_le_bytes(
                data[record + 40..record + 48]
                    .try_into()
                    .context("reading Safari expiry")?,
            );
            let domain = cstring(data, record + domain_offset, page_end)?;
            if domain.is_empty() {
                continue;
            }
            let name = cstring(data, record + name_offset, page_end)?;
            let path = cstring(data, record + path_offset, page_end)?;
            let value = cstring(data, record + value_offset, page_end)?;
            let session = !expiry.is_finite() || expiry <= 0.0;
            cookies.push(CdpCookie {
                name,
                value,
                domain,
                path: if path.is_empty() {
                    "/".to_string()
                } else {
                    path
                },
                expires: if session {
                    0.0
                } else {
                    expiry + MAC_EPOCH_OFFSET
                },
                size: 0,
                http_only: flags & 0x4 != 0,
                secure: flags & 0x1 != 0,
                session,
                same_site: "Unspecified".to_string(),
                priority: String::new(),
                source_scheme: "Secure".to_string(),
                source_port: 0,
            });
        }
        page_start = page_end;
    }
    Ok(cookies)
}

pub fn read_cookies(
    cookie_file: &Path,
    domains: &[String],
    blocked: &[String],
) -> Result<HashMap<String, Vec<CdpCookie>>> {
    let data =
        std::fs::read(cookie_file).with_context(|| format!("reading {}", cookie_file.display()))?;
    let cookies = parse(&data)?;
    let mut by_domain = HashMap::new();
    for domain in domains {
        by_domain.insert(
            domain.clone(),
            select_cookies(cookies.clone(), domain, blocked),
        );
    }
    Ok(by_domain)
}

pub fn list_domains(cookie_file: &Path, blocked: &[String]) -> Result<Vec<DomainCount>> {
    let data =
        std::fs::read(cookie_file).with_context(|| format!("reading {}", cookie_file.display()))?;
    let cookies = parse(&data)?;
    let mut domains: Vec<DomainCount> = Vec::new();
    for cookie in cookies {
        let domain = cookie.domain.trim_start_matches('.').to_ascii_lowercase();
        if let Some(existing) = domains.iter_mut().find(|entry| entry.domain == domain) {
            existing.count += 1;
            continue;
        }
        domains.push(DomainCount {
            blocked: is_blocked(&domain, blocked),
            domain,
            count: 1,
        });
    }
    domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    Ok(domains)
}

fn be_u32(data: &[u8], offset: usize) -> Result<u32> {
    let bytes = data
        .get(offset..offset + 4)
        .context("truncated Safari cookie header")?;
    Ok(u32::from_be_bytes(bytes.try_into()?))
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32> {
    let bytes = data
        .get(offset..offset + 4)
        .context("truncated Safari cookie field")?;
    Ok(u32::from_le_bytes(bytes.try_into()?))
}

fn cstring(data: &[u8], offset: usize, end: usize) -> Result<String> {
    if offset >= end || offset > data.len() {
        bail!("Safari cookie string offset out of range");
    }
    let limit = end.min(data.len());
    let slice = &data[offset..limit];
    let value = slice
        .iter()
        .position(|byte| *byte == 0)
        .map_or(slice, |position| &slice[..position]);
    Ok(String::from_utf8_lossy(value).into_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)]
    use super::*;

    fn build_cookie_file() -> Vec<u8> {
        let domain = ".example.com";
        let name = "safari_test";
        let path = "/";
        let value = "ok";
        let record_len = 56 + domain.len() + 1 + name.len() + 1 + path.len() + 1 + value.len() + 1;
        let mut page = Vec::new();
        page.extend_from_slice(&0x0000_0100u32.to_le_bytes());
        page.extend_from_slice(&1u32.to_le_bytes());
        page.extend_from_slice(&12u32.to_le_bytes());
        let mut cookie = vec![0u8; 56];
        cookie[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        cookie[8..12].copy_from_slice(&5u32.to_le_bytes());
        cookie[16..20].copy_from_slice(&56u32.to_le_bytes());
        let name_offset = 56 + domain.len() + 1;
        let path_offset = name_offset + name.len() + 1;
        let value_offset = path_offset + path.len() + 1;
        cookie[20..24].copy_from_slice(&(name_offset as u32).to_le_bytes());
        cookie[24..28].copy_from_slice(&(path_offset as u32).to_le_bytes());
        cookie[28..32].copy_from_slice(&(value_offset as u32).to_le_bytes());
        cookie[40..48].copy_from_slice(&800_000_000f64.to_le_bytes());
        page.extend_from_slice(&cookie);
        page.extend_from_slice(domain.as_bytes());
        page.push(0);
        page.extend_from_slice(name.as_bytes());
        page.push(0);
        page.extend_from_slice(path.as_bytes());
        page.push(0);
        page.extend_from_slice(value.as_bytes());
        page.push(0);
        let mut file = Vec::new();
        file.extend_from_slice(b"cook");
        file.extend_from_slice(&1u32.to_be_bytes());
        file.extend_from_slice(&(page.len() as u32).to_be_bytes());
        file.extend_from_slice(&page);
        file
    }

    #[test]
    fn parses_binarycookies() {
        let cookies = parse(&build_cookie_file()).unwrap();
        assert_eq!(cookies.len(), 1);
        let cookie = &cookies[0];
        assert_eq!(cookie.domain, ".example.com");
        assert_eq!(cookie.name, "safari_test");
        assert_eq!(cookie.value, "ok");
        assert!(cookie.secure);
        assert!(cookie.http_only);
        assert!(!cookie.session);
    }

    #[test]
    fn rejects_other_files() {
        assert!(parse(b"not-a-cookie-file").is_err());
    }
}
