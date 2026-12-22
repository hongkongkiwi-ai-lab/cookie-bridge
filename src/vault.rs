//! End-to-end encrypted (E2EE) sync vault for two machines where one may be
//! offline (iCloud Drive, Dropbox, `OneDrive`, Syncthing, Google Drive, or a
//! private Git repo).
//!
//! Snapshots are encrypted per recipient using an ephemeral X25519 key agreement
//! paired with SHA-256 key derivation and XChaCha20-Poly1305 AEAD. Only the
//! intended recipient's private key can decrypt them; the cloud folder sees
//! only opaque authenticated ciphertext.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::peers::{
    PeerStore, decode_secret_key, default_peers_path, format_public_key, parse_public_key,
    write_secret_file,
};
use crate::remote_proto::{CookieBundle, now_unix_secs};

/// File extension for encrypted vault snapshots.
pub const SNAPSHOT_EXT: &str = "cbv";

/// Current vault envelope format version.
pub const VAULT_VERSION: u32 = 1;

/// Default snapshot TTL (24 hours).
pub const DEFAULT_TTL_SECS: u64 = 24 * 60 * 60;

/// Default path to `vault.toml`.
pub fn default_vault_config_path() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cookie-bridge")
        .join("vault.toml")
}

/// Vault configuration (`~/.config/cookie-bridge/vault.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub vault_dir: PathBuf,
    #[serde(default = "default_ttl")]
    pub default_ttl_secs: u64,
}

fn default_ttl() -> u64 {
    DEFAULT_TTL_SECS
}

impl VaultConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| {
            format!(
                "reading {} (run `cookie-bridge vault init --dir <PATH>` first)",
                path.display()
            )
        })?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let text = toml::to_string_pretty(self).context("serializing vault config")?;
        write_secret_file(path, text.as_bytes())
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.vault_dir.join("snapshots")
    }
}

/// Authenticated ciphertext envelope written atomically into the synced folder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub version: u32,
    pub sender_name: String,
    pub sender_public_key: String,
    pub recipient_name: String,
    pub ephemeral_public_key: String,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub ciphertext: String,
}

/// Parsed summary returned when reading a snapshot from disk without decrypting.
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotSummary {
    pub path: PathBuf,
    pub sender_name: String,
    pub recipient_name: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub expired: bool,
}

/// Derive a 32-byte XChaCha20-Poly1305 key from the ECDH shared secret and
/// context bytes (prevents cross-protocol reuse).
fn derive_key(shared: &[u8; 32], ephemeral_pk: &[u8; 32], sender_pk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"cookie-bridge-vault-v1");
    hasher.update(shared);
    hasher.update(ephemeral_pk);
    hasher.update(sender_pk);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

fn associated_data(
    version: u32,
    sender_pk: &str,
    recipient_name: &str,
    created_at: u64,
    expires_at: u64,
) -> Vec<u8> {
    format!("{version}|{sender_pk}|{recipient_name}|{created_at}|{expires_at}").into_bytes()
}

/// Encrypt a `CookieBundle` for a single recipient public key.
pub fn seal_bundle(
    bundle: &CookieBundle,
    sender_name: &str,
    sender_public_key: &str,
    recipient_name: &str,
    recipient_pk: &PublicKey,
    ttl_secs: u64,
) -> Result<VaultEnvelope> {
    let created_at = now_unix_secs();
    let expires_at = created_at.saturating_add(ttl_secs);
    let sender_pk = parse_public_key(sender_public_key)?;

    let mut rng = rand::rngs::OsRng;
    let mut eph_raw = zeroize::Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rng, &mut *eph_raw);
    let ephemeral_secret = StaticSecret::from(*eph_raw);
    let ephemeral_pk = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(recipient_pk);
    let mut key = derive_key(
        shared.as_bytes(),
        ephemeral_pk.as_bytes(),
        sender_pk.as_bytes(),
    );

    let mut nonce_bytes = [0u8; 24];
    rng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let mut plaintext = serde_json::to_vec(bundle).context("serializing cookie bundle")?;
    let aad = associated_data(
        VAULT_VERSION,
        sender_public_key,
        recipient_name,
        created_at,
        expires_at,
    );
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AEAD encryption failed"))?;
    plaintext.zeroize();

    Ok(VaultEnvelope {
        version: VAULT_VERSION,
        sender_name: sender_name.to_string(),
        sender_public_key: sender_public_key.to_string(),
        recipient_name: recipient_name.to_string(),
        ephemeral_public_key: format_public_key(&ephemeral_pk),
        nonce: STANDARD_NO_PAD.encode(nonce_bytes),
        created_at,
        expires_at,
        ciphertext: STANDARD_NO_PAD.encode(ct),
    })
}

/// Decrypt a `VaultEnvelope` strictly in memory using the recipient's secret key.
/// Checks envelope version, expiration, and AEAD integrity.
pub fn open_envelope(
    envelope: &VaultEnvelope,
    recipient_secret: &StaticSecret,
) -> Result<CookieBundle> {
    if envelope.version != VAULT_VERSION {
        bail!("unsupported vault envelope version {}", envelope.version);
    }
    let now = now_unix_secs();
    if envelope.expires_at > 0 && now > envelope.expires_at {
        bail!(
            "vault snapshot expired at {} (current time {})",
            envelope.expires_at,
            now
        );
    }
    let sender_pk = parse_public_key(&envelope.sender_public_key)?;
    let ephemeral_pk = parse_public_key(&envelope.ephemeral_public_key)?;
    let nonce_bytes = STANDARD_NO_PAD
        .decode(envelope.nonce.trim())
        .context("decoding snapshot nonce")?;
    if nonce_bytes.len() != 24 {
        bail!("invalid snapshot nonce length");
    }
    let ciphertext = STANDARD_NO_PAD
        .decode(envelope.ciphertext.trim())
        .context("decoding snapshot ciphertext")?;

    let shared = recipient_secret.diffie_hellman(&ephemeral_pk);
    let mut key = derive_key(
        shared.as_bytes(),
        ephemeral_pk.as_bytes(),
        sender_pk.as_bytes(),
    );
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let aad = associated_data(
        envelope.version,
        &envelope.sender_public_key,
        &envelope.recipient_name,
        envelope.created_at,
        envelope.expires_at,
    );
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("snapshot decryption failed (wrong key or tampered data)"))?;

    let parsed: Result<CookieBundle> =
        serde_json::from_slice(&plaintext).context("parsing decrypted cookie bundle");
    plaintext.zeroize();
    parsed
}

/// Write an envelope atomically into `<vault_dir>/snapshots/`.
pub fn write_envelope_atomic(vault_dir: &Path, envelope: &VaultEnvelope) -> Result<PathBuf> {
    let dir = vault_dir.join("snapshots");
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut rand_id = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut rand_id);
    let mut id_hex = String::with_capacity(rand_id.len() * 2);
    for b in rand_id {
        use std::fmt::Write as _;
        let _ = write!(id_hex, "{b:02x}");
    }
    let filename = format!(
        "{}-{}-{}.{SNAPSHOT_EXT}",
        envelope.recipient_name, envelope.created_at, id_hex
    );
    let target = dir.join(filename);
    let tmp = target.with_extension(format!("{SNAPSHOT_EXT}.tmp"));
    let bytes = serde_json::to_vec_pretty(envelope).context("serializing vault envelope")?;
    write_secret_file(&tmp, &bytes)?;
    fs::rename(&tmp, &target)
        .with_context(|| format!("renaming {} to {}", tmp.display(), target.display()))?;
    Ok(target)
}

/// List all snapshot files in `<vault_dir>/snapshots/` without decrypting values.
pub fn list_snapshots(vault_dir: &Path) -> Result<Vec<(PathBuf, VaultEnvelope)>> {
    let dir = vault_dir.join("snapshots");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some(SNAPSHOT_EXT) {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(env) = serde_json::from_slice::<VaultEnvelope>(&bytes) else {
            continue;
        };
        out.push((path, env));
    }
    out.sort_by_key(|(_, e)| e.created_at);
    Ok(out)
}

/// Helper: parse a human duration like `24h`, `30m`, `3600`, or `7d`.
pub fn parse_ttl(input: &str) -> Result<u64> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        bail!("TTL cannot be empty");
    }
    let (num, mult) = if let Some(v) = s.strip_suffix('d') {
        (v, 86_400u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else {
        (s.as_str(), 1u64)
    };
    let value: u64 = num
        .parse()
        .with_context(|| format!("invalid TTL {input:?}"))?;
    if value == 0 {
        bail!("TTL must be greater than zero");
    }
    value.checked_mul(mult).context("TTL duration overflowed")
}

/// A decrypted incoming snapshot ready to merge and import.
pub struct IncomingSnapshot {
    /// Path to the snapshot file on disk.
    pub path: PathBuf,
    /// Trusted sender peer name.
    pub sender_name: String,
    /// Decrypted cookie bundle.
    pub bundle: CookieBundle,
    /// Receiver-side allow-list configured for this sender peer.
    pub allow_domains: Vec<String>,
}

/// Decrypt all valid, non-expired snapshots addressed to this machine from
/// trusted peers. Returns `(incoming_snapshots, skipped_expired)`.
pub fn load_incoming_for_local(
    vault_dir: &Path,
    store: &PeerStore,
) -> Result<(Vec<IncomingSnapshot>, usize)> {
    let local = store
        .local
        .as_ref()
        .context("no local identity found; run `cookie-bridge vault init --dir <PATH>` first")?;
    let secret = decode_secret_key(local)?;
    let now = now_unix_secs();
    let mut bundles = Vec::new();
    let mut skipped_expired = 0usize;

    for (path, env) in list_snapshots(vault_dir)? {
        if env.recipient_name != local.name {
            continue;
        }
        if env.expires_at > 0 && now > env.expires_at {
            skipped_expired += 1;
            let _ = fs::remove_file(&path);
            continue;
        }
        let sender_pk = parse_public_key(&env.sender_public_key)?;
        let Some(peer) = store.find_by_key(&sender_pk) else {
            // Untrusted sender — ignore.
            continue;
        };
        let bundle = open_envelope(&env, &secret)?;
        bundles.push(IncomingSnapshot {
            path,
            sender_name: peer.name.clone(),
            bundle,
            allow_domains: peer.allow_domains.clone(),
        });
    }
    Ok((bundles, skipped_expired))
}

/// Convenience loader for the default vault config and peer store paths.
pub fn load_default_context() -> Result<(VaultConfig, PeerStore, PathBuf)> {
    let vault_cfg = VaultConfig::load(&default_vault_config_path())?;
    let peers_path = default_peers_path();
    let store = PeerStore::load(&peers_path)?;
    Ok((vault_cfg, store, peers_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::CdpCookie;
    use crate::remote_proto::PROTO_VERSION;

    fn sample_bundle() -> CookieBundle {
        CookieBundle {
            version: PROTO_VERSION,
            generated_at: now_unix_secs(),
            domains: vec!["github.com".to_string()],
            cookies: vec![CdpCookie {
                name: "_gh_sess".to_string(),
                value: "super-secret".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: 1_900_000_000.0,
                size: 12,
                http_only: true,
                secure: true,
                session: false,
                same_site: "Lax".to_string(),
                priority: String::new(),
                source_scheme: "Secure".to_string(),
                source_port: 443,
            }],
        }
    }

    #[test]
    fn seal_and_open_round_trips_and_rejects_wrong_key() {
        let mut sender = PeerStore::default();
        let sender_id = sender.ensure_local("home").unwrap().clone();
        let mut peer_store = PeerStore::default();
        let peer_id = peer_store.ensure_local("office").unwrap().clone();
        let peer_pub = parse_public_key(&peer_id.public_key).unwrap();
        let peer_sec = decode_secret_key(&peer_id).unwrap();

        let env = seal_bundle(
            &sample_bundle(),
            &sender_id.name,
            &sender_id.public_key,
            &peer_id.name,
            &peer_pub,
            3600,
        )
        .unwrap();

        let opened = open_envelope(&env, &peer_sec).unwrap();
        assert_eq!(opened.cookies.len(), 1);
        assert_eq!(opened.cookies[0].name, "_gh_sess");
        assert_eq!(opened.cookies[0].value, "super-secret");

        let wrong_sk = decode_secret_key(&sender_id).unwrap();
        assert!(open_envelope(&env, &wrong_sk).is_err());
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let mut sender = PeerStore::default();
        let sender_id = sender.ensure_local("home").unwrap().clone();
        let mut peer_store = PeerStore::default();
        let peer_id = peer_store.ensure_local("office").unwrap().clone();
        let peer_pub = parse_public_key(&peer_id.public_key).unwrap();
        let peer_sec = decode_secret_key(&peer_id).unwrap();

        let mut env = seal_bundle(
            &sample_bundle(),
            &sender_id.name,
            &sender_id.public_key,
            &peer_id.name,
            &peer_pub,
            3600,
        )
        .unwrap();
        env.recipient_name = "someone-else".to_string();
        assert!(open_envelope(&env, &peer_sec).is_err());
    }

    #[test]
    fn parse_ttl_variants() {
        assert_eq!(parse_ttl("24h").unwrap(), 86_400);
        assert_eq!(parse_ttl("30m").unwrap(), 1_800);
        assert_eq!(parse_ttl("7d").unwrap(), 604_800);
        assert_eq!(parse_ttl("120").unwrap(), 120);
        assert!(parse_ttl("0h").is_err());
    }
}
