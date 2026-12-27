//! Pluggable storage backends for post-quantum zero-knowledge backups.
//!
//! Supported backends (all receive only opaque encrypted [`BackupEnvelope`] JSON):
//! - `folder`: Local or synced directory (`iCloud` Drive, Dropbox, `OneDrive`, Syncthing).
//! - `git`: Private Git repository (clones/pulls into a local cache dir, commits & pushes).
//! - `gist`: Private GitHub Gist via REST API (`$GITHUB_TOKEN` env var, never saved in config).
//! - `s3`: S3-compatible object storage (AWS S3, Cloudflare R2, `MinIO`) via pure-Rust `SigV4`
//!   using `$AWS_ACCESS_KEY_ID` / `$AWS_SECRET_ACCESS_KEY` (never saved in config).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::pq_backup::{BACKUP_EXT, BackupConfig, BackupEnvelope};
use crate::remote_proto::now_unix_secs;

type HmacSha256 = Hmac<Sha256>;

fn http_client() -> Result<reqwest::Client> {
    let builder = crate::proxy::apply_proxy(reqwest::Client::builder())
        .map_err(|e| anyhow::anyhow!("invalid proxy configuration: {e}"))?;
    builder
        .build()
        .context("building HTTP client for backup backend")
}

/// Opaque metadata returned when listing stored backup blobs.
#[derive(Debug, Clone)]
pub struct StoredBlob {
    pub name: String,
    pub key_id: String,
    pub size_bytes: usize,
}

/// Push an encrypted [`BackupEnvelope`] to the configured backend.
pub async fn push_envelope(config: &BackupConfig, envelope: &BackupEnvelope) -> Result<String> {
    let filename = format!("{}.{BACKUP_EXT}", envelope.blob_id);
    let body = serde_json::to_vec_pretty(envelope).context("serializing backup envelope")?;

    match config.backend.as_str() {
        "folder" => {
            let dir = PathBuf::from(&config.target);
            fs::create_dir_all(&dir)
                .with_context(|| format!("creating backup folder {}", dir.display()))?;
            let path = dir.join(&filename);
            write_atomic(&path, &body)?;
            prune_folder(&dir, config.keep_snapshots)?;
            Ok(path.display().to_string())
        }
        "git" => {
            let repo_dir = ensure_git_repo(&config.target)?;
            let path = repo_dir.join(&filename);
            write_atomic(&path, &body)?;
            prune_folder(&repo_dir, config.keep_snapshots)?;
            git_commit_and_push(&repo_dir, &format!("backup {}", envelope.blob_id))?;
            Ok(format!("{}#{}", config.target, filename))
        }
        "gist" => gist_push(config, &filename, &body).await,
        "s3" => s3_push(config, &filename, &body).await,
        other => bail!("unsupported backup backend `{other}` (expected folder, git, gist, or s3)"),
    }
}

/// Fetch all encrypted [`BackupEnvelope`] blobs currently stored at the backend.
pub async fn list_envelopes(config: &BackupConfig) -> Result<Vec<(StoredBlob, BackupEnvelope)>> {
    match config.backend.as_str() {
        "folder" => list_envelopes_in_dir(Path::new(&config.target)),
        "git" => {
            let repo_dir = ensure_git_repo(&config.target)?;
            list_envelopes_in_dir(&repo_dir)
        }
        "gist" => gist_list(config).await,
        "s3" => s3_list(config).await,
        other => bail!("unsupported backup backend `{other}` (expected folder, git, gist, or s3)"),
    }
}

fn list_envelopes_in_dir(dir: &Path) -> Result<Vec<(StoredBlob, BackupEnvelope)>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<(PathBuf, u64)> = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some(BACKUP_EXT) {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            entries.push((path, mtime));
        }
    }
    // Newest first by local mtime (no timestamp stored in the envelope itself).
    entries.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut out = Vec::with_capacity(entries.len());
    for (path, _) in entries {
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let envelope: BackupEnvelope = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing backup envelope {}", path.display()))?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        out.push((
            StoredBlob {
                name,
                key_id: envelope.key_id.clone(),
                size_bytes: bytes.len(),
            },
            envelope,
        ));
    }
    Ok(out)
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = target.with_extension(format!("{BACKUP_EXT}.tmp"));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, target)
        .with_context(|| format!("renaming {} to {}", tmp.display(), target.display()))
}

fn prune_folder(dir: &Path, keep: usize) -> Result<()> {
    if keep == 0 || !dir.is_dir() {
        return Ok(());
    }
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some(BACKUP_EXT) {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            files.push((path, mtime));
        }
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (old_path, _) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(old_path);
    }
    Ok(())
}

fn git_cache_dir(remote_url: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(remote_url.as_bytes());
    let digest = hasher.finalize();
    let mut slug = String::with_capacity(12);
    for byte in &digest[..6] {
        let _ = write!(&mut slug, "{byte:02x}");
    }
    dirs::cache_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cookie-bridge")
        .join("backup-git")
        .join(slug)
}

fn ensure_git_repo(remote_url: &str) -> Result<PathBuf> {
    let dir = git_cache_dir(remote_url);
    if dir.join(".git").is_dir() {
        let status = Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "pull", "--rebase", "--quiet"])
            .status();
        if let Ok(s) = status
            && !s.success()
        {
            // Non-fatal on empty remote repo.
            tracing::debug!("git pull exited with {s}");
        }
        return Ok(dir);
    }
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let status = Command::new("git")
        .args(["clone", "--quiet", remote_url, &dir.to_string_lossy()])
        .status()
        .context("invoking `git clone` for backup repo")?;
    if !status.success() {
        bail!("git clone failed for {remote_url}");
    }
    Ok(dir)
}

fn git_commit_and_push(repo_dir: &Path, message: &str) -> Result<()> {
    let dir_str = repo_dir.to_string_lossy();
    let add = Command::new("git")
        .args(["-C", &dir_str, "add", "-A"])
        .status()
        .context("invoking `git add`")?;
    if !add.success() {
        bail!("git add failed in {}", repo_dir.display());
    }
    let commit = Command::new("git")
        .args(["-C", &dir_str, "commit", "-m", message, "--quiet"])
        .status()
        .context("invoking `git commit`")?;
    if !commit.success() {
        bail!("git commit failed in {}", repo_dir.display());
    }
    let push = Command::new("git")
        .args(["-C", &dir_str, "push", "--quiet"])
        .status()
        .context("invoking `git push`")?;
    if !push.success() {
        bail!("git push failed in {}", repo_dir.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GitHub Gist backend (requires $GITHUB_TOKEN env var; never stored in config)
// ---------------------------------------------------------------------------

async fn gist_push(config: &BackupConfig, filename: &str, body: &[u8]) -> Result<String> {
    let token = std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("GITHUB_TOKEN env var is required for the `gist` backup backend")?;
    let content = std::str::from_utf8(body).context("envelope JSON is not valid UTF-8")?;
    let client = http_client()?;

    let mut files = serde_json::Map::new();
    files.insert(
        filename.to_string(),
        serde_json::json!({ "content": content }),
    );
    let payload = serde_json::json!({
        "description": "cookie-bridge encrypted backup",
        "public": false,
        "files": files,
    });

    let gist_id = config
        .gist_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if config.target.is_empty() || config.target == "new" {
                None
            } else {
                Some(config.target.as_str())
            }
        });

    let resp = if let Some(id) = gist_id {
        client
            .patch(format!("https://api.github.com/gists/{id}"))
            .bearer_auth(&token)
            .header("User-Agent", "cookie-bridge")
            .header("Accept", "application/vnd.github+json")
            .json(&payload)
            .send()
            .await
            .context("updating secret GitHub Gist")?
    } else {
        client
            .post("https://api.github.com/gists")
            .bearer_auth(&token)
            .header("User-Agent", "cookie-bridge")
            .header("Accept", "application/vnd.github+json")
            .json(&payload)
            .send()
            .await
            .context("creating secret GitHub Gist")?
    };

    if !resp.status().is_success() {
        bail!("GitHub Gist API returned HTTP {}", resp.status());
    }
    let json: serde_json::Value = resp.json().await.context("parsing Gist API response")?;
    let id = json["id"].as_str().unwrap_or("unknown");
    Ok(format!("gist:{id}#{filename}"))
}

async fn gist_list(config: &BackupConfig) -> Result<Vec<(StoredBlob, BackupEnvelope)>> {
    let token = std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("GITHUB_TOKEN env var is required for the `gist` backup backend")?;
    let gist_id = config
        .gist_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if config.target.is_empty() || config.target == "new" {
                None
            } else {
                Some(config.target.as_str())
            }
        })
        .context("gist_id is required in backup.toml to list/pull from GitHub Gist")?;

    let client = http_client()?;
    let resp = client
        .get(format!("https://api.github.com/gists/{gist_id}"))
        .bearer_auth(&token)
        .header("User-Agent", "cookie-bridge")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("fetching secret GitHub Gist")?;
    if !resp.status().is_success() {
        bail!("GitHub Gist API returned HTTP {}", resp.status());
    }
    let json: serde_json::Value = resp.json().await.context("parsing Gist API response")?;
    let Some(files) = json["files"].as_object() else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (name, meta) in files {
        if !std::path::Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(BACKUP_EXT))
        {
            continue;
        }
        let Some(content) = meta["content"].as_str() else {
            continue;
        };
        let envelope: BackupEnvelope =
            serde_json::from_str(content).with_context(|| format!("parsing gist file {name}"))?;
        out.push((
            StoredBlob {
                name: name.clone(),
                key_id: envelope.key_id.clone(),
                size_bytes: content.len(),
            },
            envelope,
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// S3 / Cloudflare R2 / MinIO backend (pure-Rust AWS SigV4, no heavy SDK)
// ---------------------------------------------------------------------------

struct S3Params {
    endpoint: String,
    region: String,
    bucket: String,
    prefix: String,
    access_key: String,
    secret_key: String,
}

fn resolve_s3_params(config: &BackupConfig) -> Result<S3Params> {
    let access_key = std::env::var("AWS_ACCESS_KEY_ID")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("AWS_ACCESS_KEY_ID env var is required for the `s3` backup backend")?;
    let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("AWS_SECRET_ACCESS_KEY env var is required for the `s3` backup backend")?;

    let (parsed_bucket, parsed_prefix) = if let Some(rest) = config.target.strip_prefix("s3://") {
        let mut parts = rest.splitn(2, '/');
        let b = parts.next().unwrap_or_default().to_string();
        let p = parts
            .next()
            .unwrap_or_default()
            .trim_matches('/')
            .to_string();
        (Some(b), Some(p))
    } else {
        (None, None)
    };

    let bucket = config
        .s3_bucket
        .clone()
        .or(parsed_bucket)
        .filter(|s| !s.is_empty())
        .context("s3 bucket is required (set target = \"s3://bucket/prefix\" or s3_bucket)")?;
    let prefix = config
        .s3_prefix
        .clone()
        .or(parsed_prefix)
        .unwrap_or_default()
        .trim_matches('/')
        .to_string();
    let region = config
        .s3_region
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "us-east-1".to_string());
    let endpoint = config
        .s3_endpoint
        .clone()
        .filter(|s| !s.is_empty())
        .map_or_else(
            || format!("https://s3.{region}.amazonaws.com"),
            |e| e.trim_end_matches('/').to_string(),
        );

    Ok(S3Params {
        endpoint,
        region,
        bucket,
        prefix,
        access_key,
        secret_key,
    })
}

fn s3_object_key(prefix: &str, filename: &str) -> String {
    if prefix.is_empty() {
        filename.to_string()
    } else {
        format!("{prefix}/{filename}")
    }
}

async fn s3_push(config: &BackupConfig, filename: &str, body: &[u8]) -> Result<String> {
    let p = resolve_s3_params(config)?;
    let key = s3_object_key(&p.prefix, filename);
    let url_str = format!("{}/{}/{}", p.endpoint, p.bucket, key);
    let (amz_date, auth_header, payload_hash) = sigv4_sign(
        "PUT",
        &url_str,
        "",
        body,
        &p.region,
        "s3",
        &p.access_key,
        &p.secret_key,
    )?;

    let client = http_client()?;
    let resp = client
        .put(&url_str)
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header("Authorization", auth_header)
        .header("Content-Type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .context("uploading encrypted backup to S3-compatible endpoint")?;

    if !resp.status().is_success() {
        bail!("S3 PUT returned HTTP {}", resp.status());
    }
    Ok(format!("s3://{}/{}", p.bucket, key))
}

async fn s3_list(config: &BackupConfig) -> Result<Vec<(StoredBlob, BackupEnvelope)>> {
    let p = resolve_s3_params(config)?;
    let query = if p.prefix.is_empty() {
        "list-type=2".to_string()
    } else {
        format!("list-type=2&prefix={}", encode_rfc3986(&p.prefix))
    };
    let base_url = format!("{}/{}", p.endpoint, p.bucket);
    let full_url = format!("{base_url}?{query}");
    let (amz_date, auth_header, payload_hash) = sigv4_sign(
        "GET",
        &base_url,
        &query,
        b"",
        &p.region,
        "s3",
        &p.access_key,
        &p.secret_key,
    )?;

    let client = http_client()?;
    let resp = client
        .get(&full_url)
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header("Authorization", auth_header)
        .send()
        .await
        .context("listing objects from S3-compatible endpoint")?;
    if !resp.status().is_success() {
        bail!("S3 LIST returned HTTP {}", resp.status());
    }
    let xml = resp.text().await.context("reading S3 LIST response")?;
    let keys = extract_xml_keys(&xml);

    let mut out = Vec::new();
    for key in keys {
        if !std::path::Path::new(&key)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(BACKUP_EXT))
        {
            continue;
        }
        let obj_url = format!("{}/{}/{}", p.endpoint, p.bucket, key);
        let (date, auth, hash) = sigv4_sign(
            "GET",
            &obj_url,
            "",
            b"",
            &p.region,
            "s3",
            &p.access_key,
            &p.secret_key,
        )?;
        let obj_resp = client
            .get(&obj_url)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", hash)
            .header("Authorization", auth)
            .send()
            .await
            .with_context(|| format!("downloading s3://{}/{}", p.bucket, key))?;
        if !obj_resp.status().is_success() {
            continue;
        }
        let bytes = obj_resp.bytes().await?;
        let envelope: BackupEnvelope = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing S3 backup object {key}"))?;
        let name = key.rsplit('/').next().unwrap_or(&key).to_string();
        out.push((
            StoredBlob {
                name,
                key_id: envelope.key_id.clone(),
                size_bytes: bytes.len(),
            },
            envelope,
        ));
    }
    Ok(out)
}

fn extract_xml_keys(xml: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Key>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</Key>") else {
            break;
        };
        keys.push(after[..end].to_string());
        rest = &after[end + 6..];
    }
    keys
}

fn encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                let _ = write!(&mut out, "%{byte:02X}");
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn sigv4_sign(
    method: &str,
    url_without_query: &str,
    canonical_query: &str,
    payload: &[u8],
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
) -> Result<(String, String, String)> {
    let parsed = url::Url::parse(url_without_query).context("parsing S3 URL")?;
    let host = parsed.host_str().context("S3 URL has no host")?;
    let host_header = parsed
        .port()
        .map_or_else(|| host.to_string(), |port| format!("{host}:{port}"));
    let canonical_uri = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };

    let (amz_date, date_stamp) = format_amz_datetime(now_unix_secs());
    let payload_hash = hex_sha256(payload);
    let canonical_headers =
        format!("host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_sha256(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );
    Ok((amz_date, auth, payload_hash))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn hex_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Convert Unix epoch seconds to `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` (Howard Hinnant algorithm).
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn format_amz_datetime(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date = format!("{year:04}{m:02}{d:02}");
    let full = format!("{date}T{hour:02}{min:02}{sec:02}Z");
    (full, date)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::CdpCookie;
    use crate::pq_backup::{BackupKeypair, open_backup, seal_backup};
    use crate::remote_proto::{CookieBundle, PROTO_VERSION};

    #[tokio::test]
    async fn folder_backend_push_list_and_prune() {
        let dir = tempfile::tempdir().unwrap();
        let kp = BackupKeypair::generate();
        let cfg = BackupConfig {
            backend: "folder".to_string(),
            target: dir.path().to_string_lossy().to_string(),
            key_file: None,
            use_keyring: false,
            auto_on_sync: false,
            keep_snapshots: 2,
            s3_endpoint: None,
            s3_region: None,
            s3_bucket: None,
            s3_prefix: None,
            gist_id: None,
            allowed_domains: vec![],
        };
        let bundle = CookieBundle {
            version: PROTO_VERSION,
            generated_at: 1_900_000_000,
            domains: vec!["example.com".to_string()],
            cookies: vec![CdpCookie {
                name: "sid".to_string(),
                value: "v1".to_string(),
                domain: "example.com".to_string(),
                path: "/".to_string(),
                expires: 0.0,
                size: 5,
                http_only: true,
                secure: true,
                session: true,
                same_site: "Lax".to_string(),
                priority: "Medium".to_string(),
                source_scheme: "Secure".to_string(),
                source_port: 443,
            }],
        };

        for id in ["b1", "b2", "b3"] {
            let env = seal_backup(&kp.public_key(), &bundle, "laptop", id).unwrap();
            push_envelope(&cfg, &env).await.unwrap();
        }
        let listed = list_envelopes(&cfg).await.unwrap();
        assert_eq!(listed.len(), 2);
        let opened = open_backup(&listed[0].1, &kp).unwrap();
        assert_eq!(opened.bundle.cookies[0].name, "sid");
    }

    #[test]
    fn xml_key_extraction_and_amz_datetime() {
        let xml = "<ListBucketResult><Contents><Key>b/a.cbqb</Key></Contents><Contents><Key>b/c.cbqb</Key></Contents></ListBucketResult>";
        assert_eq!(extract_xml_keys(xml), vec!["b/a.cbqb", "b/c.cbqb"]);
        let (full, date) = format_amz_datetime(0);
        assert_eq!(date, "19700101");
        assert_eq!(full, "19700101T000000Z");
    }
}
