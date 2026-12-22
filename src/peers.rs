//! Peer identity and trust store (`~/.config/cookie-bridge/peers.toml`).
//!
//! Private keys are stored with mode `0600` on Unix and zeroized in memory
//! when no longer needed.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::domain::normalize_domain;
use crate::remote_proto::now_unix_secs;

/// Human-readable prefix for shareable X25519 public keys.
pub const KEY_PREFIX: &str = "cb-key:";

/// Default path to the peer trust store.
pub fn default_peers_path() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cookie-bridge")
        .join("peers.toml")
}

/// Persisted peer trust store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerStore {
    /// Optional local machine identity (X25519 keypair).
    pub local: Option<LocalIdentity>,
    /// Explicitly trusted peers.
    pub peers: Vec<PeerEntry>,
}

/// Local machine's persistent X25519 identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub name: String,
    /// Base64-encoded 32-byte X25519 secret key.
    pub secret_key: String,
    /// Shareable `cb-key:<base64>` public key.
    pub public_key: String,
    pub created_at: u64,
}

impl Drop for LocalIdentity {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

/// A trusted remote peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEntry {
    pub name: String,
    /// Shareable `cb-key:<base64>` public key.
    pub public_key: String,
    /// Optional per-peer domain allowlist (empty = deny all unless overridden).
    #[serde(default)]
    pub allow_domains: Vec<String>,
    pub added_at: u64,
}

impl PeerStore {
    /// Load from disk, returning an empty store if the file does not yet exist.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// Save atomically with restrictive permissions (`0600` on Unix).
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut text = toml::to_string_pretty(self).context("serializing peer store")?;
        let tmp = path.with_extension("toml.tmp");
        write_secret_file(&tmp, text.as_bytes())?;
        text.zeroize();
        fs::rename(&tmp, path)
            .with_context(|| format!("replacing {} with {}", path.display(), tmp.display()))?;
        Ok(())
    }

    /// Ensure a local X25519 identity exists, generating one if absent.
    pub fn ensure_local(&mut self, name: &str) -> Result<&LocalIdentity> {
        if self.local.is_none() {
            let name = sanitize_peer_name(name)?;
            let mut rng = rand::rngs::OsRng;
            let mut secret_raw = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rng, &mut secret_raw);
            let secret = StaticSecret::from(secret_raw);
            secret_raw.zeroize();
            let public = PublicKey::from(&secret);
            let secret_bytes = secret.to_bytes();
            let secret_key = STANDARD_NO_PAD.encode(secret_bytes);
            let public_key = format_public_key(&public);
            self.local = Some(LocalIdentity {
                name,
                secret_key,
                public_key,
                created_at: now_unix_secs(),
            });
        }
        Ok(self.local.as_ref().expect("just set"))
    }

    /// Add or update a trusted peer.
    pub fn add_peer(
        &mut self,
        name: &str,
        public_key: &str,
        allow_domains: &[String],
    ) -> Result<PeerEntry> {
        let name = sanitize_peer_name(name)?;
        let parsed = parse_public_key(public_key)?;
        let canonical = format_public_key(&parsed);
        let mut normalized_domains = Vec::new();
        for domain in allow_domains {
            let d = normalize_domain(domain)
                .with_context(|| format!("invalid --allow-domains entry: {domain}"))?;
            if !normalized_domains.contains(&d) {
                normalized_domains.push(d);
            }
        }
        let entry = PeerEntry {
            name: name.clone(),
            public_key: canonical,
            allow_domains: normalized_domains,
            added_at: now_unix_secs(),
        };
        if let Some(existing) = self.peers.iter_mut().find(|p| p.name == name) {
            *existing = entry.clone();
        } else {
            self.peers.push(entry.clone());
        }
        Ok(entry)
    }

    /// Remove a trusted peer by name. Returns `true` if removed.
    pub fn remove_peer(&mut self, name: &str) -> bool {
        let before = self.peers.len();
        self.peers.retain(|p| p.name != name);
        self.peers.len() < before
    }

    /// Find a trusted peer by name.
    pub fn find_by_name(&self, name: &str) -> Option<&PeerEntry> {
        self.peers.iter().find(|p| p.name == name)
    }

    /// Find a trusted peer by public key.
    pub fn find_by_key(&self, public_key: &PublicKey) -> Option<&PeerEntry> {
        let canonical = format_public_key(public_key);
        self.peers.iter().find(|p| p.public_key == canonical)
    }
}

/// Decode a local identity's secret key.
pub fn decode_secret_key(identity: &LocalIdentity) -> Result<StaticSecret> {
    let mut raw = STANDARD_NO_PAD
        .decode(identity.secret_key.trim())
        .context("decoding local X25519 secret key")?;
    if raw.len() != 32 {
        raw.zeroize();
        bail!("invalid local secret key length: expected 32 bytes");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    raw.zeroize();
    let secret = StaticSecret::from(arr);
    arr.zeroize();
    Ok(secret)
}

/// Format an X25519 public key as `cb-key:<base64>`.
pub fn format_public_key(key: &PublicKey) -> String {
    format!("{KEY_PREFIX}{}", STANDARD_NO_PAD.encode(key.as_bytes()))
}

/// Parse a `cb-key:<base64>` (or bare base64) X25519 public key.
pub fn parse_public_key(input: &str) -> Result<PublicKey> {
    let trimmed = input.trim();
    let encoded = trimmed.strip_prefix(KEY_PREFIX).unwrap_or(trimmed);
    let raw = STANDARD_NO_PAD
        .decode(encoded)
        .context("invalid peer public key base64")?;
    if raw.len() != 32 {
        bail!(
            "invalid peer public key length ({} bytes; expected 32)",
            raw.len()
        );
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(PublicKey::from(arr))
}

/// Short hex SHA-256 fingerprint for visually confirming a public key.
pub fn key_fingerprint(key: &PublicKey) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Validate a peer name (lowercase ASCII letters, digits, `-`, `_`; 1..=64 chars).
pub fn sanitize_peer_name(input: &str) -> Result<String> {
    let name = input.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 64 {
        bail!("peer name must be 1..=64 characters");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        bail!("peer name may only contain ASCII letters, digits, '-' and '_'");
    }
    Ok(name)
}

/// Write bytes to a file with mode `0600` on Unix.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trips_and_validates() {
        let mut store = PeerStore::default();
        let local = store.ensure_local("MacBook").unwrap();
        let pk = parse_public_key(&local.public_key).unwrap();
        assert_eq!(format_public_key(&pk), local.public_key);
        assert_eq!(key_fingerprint(&pk).len(), 16);
        assert!(parse_public_key("cb-key:not-valid!!!").is_err());
        assert!(parse_public_key("cb-key:AAAA").is_err());
    }

    #[test]
    fn store_add_remove_and_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let mut store = PeerStore::default();
        store.ensure_local("home").unwrap();
        let mut other_raw = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut other_raw);
        let other = StaticSecret::from(other_raw);
        let other_pk = format_public_key(&PublicKey::from(&other));
        store
            .add_peer("office", &other_pk, &["GitHub.com".to_string()])
            .unwrap();
        store.save(&path).unwrap();

        let loaded = PeerStore::load(&path).unwrap();
        assert_eq!(loaded.peers.len(), 1);
        assert_eq!(loaded.peers[0].name, "office");
        assert_eq!(loaded.peers[0].allow_domains, vec!["github.com"]);

        let mut loaded = loaded;
        assert!(loaded.remove_peer("office"));
        assert!(!loaded.remove_peer("office"));
    }
}
