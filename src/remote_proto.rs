//! Versioned streaming wire protocol, validation, and fresher-wins merge engine
//! shared by all `remote-sync` transports (SSH pipes and E2EE sync vault).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

use crate::cookie::CdpCookie;
use crate::domain::{cookie_domain_matches, is_blocked, normalize_domain};

/// Current wire protocol version.
pub const PROTO_VERSION: u32 = 1;

/// Hard upper bound on a single serialized frame (16 MiB) to prevent `DoS`.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// A single versioned message exchanged over an `AsyncRead + AsyncWrite` stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Frame {
    /// Cookie export payload from sender to receiver.
    Bundle(CookieBundle),
    /// Acknowledgement from receiver back to sender.
    Ack(SyncAck),
}

/// Serialized cookie payload with metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieBundle {
    pub version: u32,
    pub generated_at: u64,
    pub domains: Vec<String>,
    pub cookies: Vec<CdpCookie>,
}

impl Drop for CookieBundle {
    fn drop(&mut self) {
        zeroize_cookies(&mut self.cookies);
    }
}

/// Acknowledgement emitted by a receiver after validating and importing a bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncAck {
    pub ok: bool,
    pub received_count: usize,
    pub imported_count: usize,
    pub rejected_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Zeroize cookie secret values in memory before dropping or discarding.
pub fn zeroize_cookies(cookies: &mut [CdpCookie]) {
    for cookie in cookies {
        cookie.value.zeroize();
    }
}

/// Current UNIX timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Write a single JSON-lines framed message and flush the writer.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> Result<()> {
    let mut line = serde_json::to_vec(frame).context("serializing protocol frame")?;
    if line.len() > MAX_FRAME_BYTES {
        line.zeroize();
        bail!("protocol frame exceeds maximum allowed size ({MAX_FRAME_BYTES} bytes)");
    }
    line.push(b'\n');
    let res = async {
        writer.write_all(&line).await?;
        writer.flush().await
    }
    .await;
    line.zeroize();
    res.context("writing protocol frame")
}

/// Read a single JSON-lines framed message with a strict size limit.
pub async fn read_frame<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Frame> {
    let mut buf = Vec::new();
    let read = read_line_limited(reader, &mut buf, MAX_FRAME_BYTES).await?;
    if read == 0 {
        bail!("unexpected end of stream while reading protocol frame");
    }
    let parsed: Result<Frame> =
        serde_json::from_slice(&buf).context("parsing incoming protocol frame");
    buf.zeroize();
    let frame = parsed?;
    if let Frame::Bundle(ref bundle) = frame
        && bundle.version != PROTO_VERSION
    {
        bail!(
            "unsupported protocol version {} (expected {})",
            bundle.version,
            PROTO_VERSION
        );
    }
    Ok(frame)
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .await
            .context("reading from protocol stream")?;
        if available.is_empty() {
            return Ok(total);
        }
        let (done, used) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (true, pos + 1),
            None => (false, available.len()),
        };
        if total + used > max_bytes {
            buf.zeroize();
            bail!("incoming protocol frame exceeds maximum size ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&available[..used]);
        reader.consume(used);
        total += used;
        if done {
            return Ok(total);
        }
    }
}

/// Validate and normalize a list of requested domains against the effective blocklist.
pub fn validate_domains(inputs: &[String], blocked: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for input in inputs {
        let domain =
            normalize_domain(input).with_context(|| format!("invalid domain or URL: {input}"))?;
        if is_blocked(&domain, blocked) {
            bail!("refusing {domain}: blocked by policy");
        }
        if !out.contains(&domain) {
            out.push(domain);
        }
    }
    if out.is_empty() {
        bail!("no domains supplied");
    }
    Ok(out)
}

/// Filter incoming cookies on the receiver side:
/// - rejects any cookie on `blocked` domains (hard blocklist + user deny-list)
/// - enforces default-deny `allowed_domains` (every cookie must match an allowed domain)
///
/// Returns `(accepted, rejected_count)`.
pub fn filter_incoming(
    cookies: Vec<CdpCookie>,
    allowed_domains: &[String],
    blocked: &[String],
) -> (Vec<CdpCookie>, usize) {
    let mut accepted = Vec::new();
    let mut rejected = 0usize;
    for mut cookie in cookies {
        if is_blocked(&cookie.domain, blocked) {
            cookie.value.zeroize();
            rejected += 1;
            continue;
        }
        let allowed = !allowed_domains.is_empty()
            && allowed_domains
                .iter()
                .any(|d| cookie_domain_matches(&cookie.domain, d));
        if !allowed {
            cookie.value.zeroize();
            rejected += 1;
            continue;
        }
        accepted.push(cookie);
    }
    (accepted, rejected)
}

/// Group accepted cookies by matching domain for downstream import.
pub fn group_by_domain(
    cookies: &[CdpCookie],
    domains: &[String],
    blocked: &[String],
) -> HashMap<String, Vec<CdpCookie>> {
    let mut map: HashMap<String, Vec<CdpCookie>> = HashMap::new();
    for domain in domains {
        let selected = crate::cookie::select_cookies(cookies.to_vec(), domain, blocked);
        map.insert(domain.clone(), selected);
    }
    map
}

/// Merge two cookie sets using a **fresher-wins** strategy keyed by
/// `(domain.to_ascii_lowercase(), path, name)`.
///
/// When both sides contain the same cookie:
/// - a persistent cookie with a later `expires` wins
/// - if `expires` are equal (or both are session cookies), `incoming` wins
#[must_use]
pub fn merge_cookies(existing: Vec<CdpCookie>, incoming: Vec<CdpCookie>) -> Vec<CdpCookie> {
    let mut index: HashMap<(String, String, String), usize> = HashMap::new();
    let mut out: Vec<CdpCookie> = Vec::with_capacity(existing.len() + incoming.len());

    for cookie in existing {
        let key = cookie_key(&cookie);
        if let Some(&pos) = index.get(&key) {
            if is_fresher(&cookie, &out[pos]) {
                out[pos].value.zeroize();
                out[pos] = cookie;
            }
        } else {
            index.insert(key, out.len());
            out.push(cookie);
        }
    }

    for cookie in incoming {
        let key = cookie_key(&cookie);
        if let Some(&pos) = index.get(&key) {
            if is_fresher(&cookie, &out[pos]) {
                out[pos].value.zeroize();
                out[pos] = cookie;
            }
        } else {
            index.insert(key, out.len());
            out.push(cookie);
        }
    }

    out
}

fn cookie_key(cookie: &CdpCookie) -> (String, String, String) {
    (
        cookie.domain.to_ascii_lowercase(),
        cookie.path.clone(),
        cookie.name.clone(),
    )
}

fn is_fresher(candidate: &CdpCookie, current: &CdpCookie) -> bool {
    // Session cookies have expires <= 0. If one is persistent and the other is
    // strictly older, prefer the later expiry. On tie, prefer candidate (incoming).
    if candidate.expires > 0.0 && current.expires > 0.0 {
        candidate.expires >= current.expires
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    fn sample_cookie(domain: &str, name: &str, value: &str, expires: f64) -> CdpCookie {
        CdpCookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: domain.to_string(),
            path: "/".to_string(),
            expires,
            size: 0,
            http_only: true,
            secure: true,
            session: expires <= 0.0,
            same_site: "Lax".to_string(),
            priority: String::new(),
            source_scheme: "Secure".to_string(),
            source_port: 443,
        }
    }

    #[tokio::test]
    async fn frame_round_trips() {
        let (mut tx, rx) = tokio::io::duplex(4096);
        let bundle = CookieBundle {
            version: PROTO_VERSION,
            generated_at: 1_700_000_000,
            domains: vec!["github.com".to_string()],
            cookies: vec![sample_cookie(".github.com", "sess", "abc", 1_900_000_000.0)],
        };
        write_frame(&mut tx, &Frame::Bundle(bundle)).await.unwrap();
        let mut reader = BufReader::new(rx);
        match read_frame(&mut reader).await.unwrap() {
            Frame::Bundle(got) => {
                assert_eq!(got.version, PROTO_VERSION);
                assert_eq!(got.cookies.len(), 1);
                assert_eq!(got.cookies[0].name, "sess");
            }
            Frame::Ack(_) => panic!("expected bundle"),
        }
    }

    #[test]
    fn filter_incoming_enforces_blocklist_and_allowlist() {
        let blocked = vec!["1password.com".to_string()];
        let allowed = vec!["github.com".to_string()];
        let cookies = vec![
            sample_cookie(".github.com", "ok", "1", 10.0),
            sample_cookie(".1password.com", "blocked", "2", 10.0),
            sample_cookie(".evil.example", "unlisted", "3", 10.0),
        ];
        let (accepted, rejected) = filter_incoming(cookies, &allowed, &blocked);
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].name, "ok");
        assert_eq!(rejected, 2);
    }

    #[test]
    fn merge_prefers_later_expiry() {
        let existing = vec![
            sample_cookie(".github.com", "a", "old", 100.0),
            sample_cookie(".github.com", "b", "newer-local", 500.0),
        ];
        let incoming = vec![
            sample_cookie(".github.com", "a", "newer-remote", 200.0),
            sample_cookie(".github.com", "b", "older-remote", 300.0),
            sample_cookie(".github.com", "c", "added", 150.0),
        ];
        let merged = merge_cookies(existing, incoming);
        assert_eq!(merged.len(), 3);
        assert_eq!(
            merged.iter().find(|c| c.name == "a").unwrap().value,
            "newer-remote"
        );
        assert_eq!(
            merged.iter().find(|c| c.name == "b").unwrap().value,
            "newer-local"
        );
        assert_eq!(
            merged.iter().find(|c| c.name == "c").unwrap().value,
            "added"
        );
    }
}
