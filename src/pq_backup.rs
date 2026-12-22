//! Post-quantum, zero-knowledge encrypted cookie backup cryptography & key management.
//!
//! Security model:
//! - Hybrid KEM: `ML-KEM-768` (FIPS 203) + `X25519` combined via `HKDF-SHA256`
//!   with domain separation (`"cookie-bridge-pq-backup-v1"`).
//! - AEAD: `XChaCha20Poly1305` (256-bit key, 192-bit random nonce) with AAD binding
//!   `version`, `purpose`, `blob_id`, `key_id`, `ephemeral_x25519_pk`, and `mlkem_ciphertext`.
//! - Zero-knowledge envelope: outer JSON contains zero domains, cookie names, counts,
//!   hostnames, or timestamps — all metadata is encrypted inside the ciphertext.
//! - Key-at-rest protection (Phase 2): optional `Argon2id` passphrase wrapping of the
//!   keyfile, plus optional OS keyring storage for the passphrase/key (via macOS
//!   `security` or Linux `secret-tool`, with zero extra native C dependencies).
//! - All secret material is zeroized on drop and never logged or written to backup config.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::peers::write_secret_file;
use crate::remote_proto::{CookieBundle, now_unix_secs};

/// Envelope schema version.
pub const BACKUP_VERSION: u32 = 1;
/// Domain-separation string for HKDF and AEAD AAD.
pub const BACKUP_PURPOSE: &str = "cookie-bridge-pq-backup-v1";
/// File extension for encrypted backup snapshots.
pub const BACKUP_EXT: &str = "cbqb";
/// Keyfile schema version.
pub const KEYFILE_VERSION: u32 = 1;
/// Environment variable overriding the backup keyfile path.
pub const ENV_KEY_FILE: &str = "COOKIE_BRIDGE_BACKUP_KEY_FILE";
/// Environment variable providing the keyfile passphrase non-interactively.
pub const ENV_PASSPHRASE: &str = "COOKIE_BRIDGE_BACKUP_PASSPHRASE";
/// Default OS keyring service name.
pub const KEYRING_SERVICE: &str = "cookie-bridge-pq-backup";

/// Default Argon2id memory cost (64 MiB).
pub const DEFAULT_ARGON2_M_KIB: u32 = 65_536;
/// Default Argon2id iteration count.
pub const DEFAULT_ARGON2_T: u32 = 3;
/// Default Argon2id parallelism.
pub const DEFAULT_ARGON2_P: u32 = 1;

/// Default path to `~/.config/cookie-bridge/backup.toml`.
pub fn default_backup_config_path() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cookie-bridge")
        .join("backup.toml")
}

/// Default path to the backup keyfile (`$COOKIE_BRIDGE_BACKUP_KEY_FILE` or `~/.config/cookie-bridge/backup.key`).
pub fn default_key_file_path() -> PathBuf {
    if let Ok(path) = std::env::var(ENV_KEY_FILE) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cookie-bridge")
        .join("backup.key")
}

/// Backup configuration persisted in `backup.toml` (never contains secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    /// Backend type: `"folder"`, `"git"`, `"gist"`, or `"s3"`.
    pub backend: String,
    /// Backend destination (directory path, git remote URL, gist ID/prefix, or `s3://bucket/prefix`).
    pub target: String,
    /// Path to the local backup keyfile (never uploaded).
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Optional: retrieve keyfile passphrase from the OS keyring.
    #[serde(default)]
    pub use_keyring: bool,
    /// Strictly opt-in: automatically create and push a backup after every `sync`.
    #[serde(default)]
    pub auto_on_sync: bool,
    /// Number of rolling snapshots to retain (`0` means keep all).
    #[serde(default = "default_keep_snapshots")]
    pub keep_snapshots: usize,
    /// Optional S3-compatible endpoint (e.g. Cloudflare R2 / `MinIO`).
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    /// Optional S3 region (defaults to `"auto"` or `"us-east-1"`).
    #[serde(default)]
    pub s3_region: Option<String>,
    /// Optional S3 bucket name (if not parsed from `target`).
    #[serde(default)]
    pub s3_bucket: Option<String>,
    /// Optional S3 object prefix (if not parsed from `target`).
    #[serde(default)]
    pub s3_prefix: Option<String>,
    /// Optional GitHub Gist ID for updating an existing secret gist in-place.
    #[serde(default)]
    pub gist_id: Option<String>,
    /// Optional default domain allowlist for backups (still subject to `HARD_BLOCKED`).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

fn default_keep_snapshots() -> usize {
    3
}

impl BackupConfig {
    /// Load backup config from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| {
            format!(
                "reading {} (run `cookie-bridge backup init` first)",
                path.display()
            )
        })?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// Persist backup config to disk.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let text = toml::to_string_pretty(self).context("serializing backup config")?;
        write_secret_file(path, text.as_bytes())
    }

    /// Effective keyfile path, respecting `$COOKIE_BRIDGE_BACKUP_KEY_FILE`.
    pub fn resolved_key_file(&self, override_path: Option<&Path>) -> PathBuf {
        if let Some(path) = override_path {
            return path.to_path_buf();
        }
        if let Ok(env_path) = std::env::var(ENV_KEY_FILE) {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        self.key_file.clone().unwrap_or_else(default_key_file_path)
    }
}

/// Public half of a hybrid backup keypair (`ML-KEM-768` + `X25519`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPublicKey {
    pub key_id: String,
    pub x25519_public: String,
    pub mlkem_public: String,
}

/// Private secret material serialized inside the keyfile (optionally Argon2id-wrapped).
#[derive(Serialize, Deserialize)]
struct SecretKeyMaterial {
    x25519_secret: String,
    mlkem_secret: String,
}

impl Drop for SecretKeyMaterial {
    fn drop(&mut self) {
        self.x25519_secret.zeroize();
        self.mlkem_secret.zeroize();
    }
}

/// TOML keyfile stored locally with mode `0600`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupKeyFile {
    pub version: u32,
    pub key_id: String,
    pub x25519_public: String,
    pub mlkem_public: String,
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_material: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_m_kib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_t: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_p: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_secret: Option<String>,
}

/// In-memory hybrid backup keypair.
pub struct BackupKeypair {
    pub key_id: String,
    x25519_secret: X25519StaticSecret,
    x25519_public: X25519PublicKey,
    mlkem_dk: DecapsulationKey<MlKem768Params>,
    mlkem_ek: EncapsulationKey<MlKem768Params>,
}

impl BackupKeypair {
    /// Generate a fresh hybrid `ML-KEM-768` + `X25519` keypair.
    pub fn generate() -> Self {
        let mut rng = rand::rngs::OsRng;
        let mut x25519_raw = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rng, &mut *x25519_raw);
        let x25519_secret = X25519StaticSecret::from(*x25519_raw);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        let (decaps_key, encaps_key) = MlKem768::generate(&mut rng);
        let key_id = compute_key_id(encaps_key.as_bytes().as_slice(), x25519_public.as_bytes());
        Self {
            key_id,
            x25519_secret,
            x25519_public,
            mlkem_dk: decaps_key,
            mlkem_ek: encaps_key,
        }
    }

    /// Extract the shareable public key (safe for encrypting snapshots).
    pub fn public_key(&self) -> BackupPublicKey {
        BackupPublicKey {
            key_id: self.key_id.clone(),
            x25519_public: STANDARD_NO_PAD.encode(self.x25519_public.as_bytes()),
            mlkem_public: STANDARD_NO_PAD.encode(self.mlkem_ek.as_bytes().as_slice()),
        }
    }

    /// Serialize to a `BackupKeyFile`, optionally wrapping secret material with `Argon2id`.
    pub fn to_keyfile(&self, passphrase: Option<&str>) -> Result<BackupKeyFile> {
        let x25519_pub_b64 = STANDARD_NO_PAD.encode(self.x25519_public.as_bytes());
        let mlkem_pub_b64 = STANDARD_NO_PAD.encode(self.mlkem_ek.as_bytes().as_slice());

        let material = SecretKeyMaterial {
            x25519_secret: STANDARD_NO_PAD.encode(self.x25519_secret.to_bytes()),
            mlkem_secret: STANDARD_NO_PAD.encode(self.mlkem_dk.as_bytes().as_slice()),
        };
        let material_json =
            Zeroizing::new(serde_json::to_vec(&material).context("serializing key material")?);

        if let Some(pass) = passphrase {
            let mut salt = [0u8; 16];
            let mut nonce_bytes = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

            let m_kib = DEFAULT_ARGON2_M_KIB;
            let t_cost = DEFAULT_ARGON2_T;
            let p_cost = DEFAULT_ARGON2_P;
            let wrap_key = derive_passphrase_key(pass, &salt, m_kib, t_cost, p_cost)?;
            let aad = keywrap_aad(KEYFILE_VERSION, &self.key_id, m_kib, t_cost, p_cost);
            let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
            let ct = cipher
                .encrypt(
                    XNonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &material_json,
                        aad: &aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("keyfile encryption failed"))?;

            Ok(BackupKeyFile {
                version: KEYFILE_VERSION,
                key_id: self.key_id.clone(),
                x25519_public: x25519_pub_b64,
                mlkem_public: mlkem_pub_b64,
                encrypted: true,
                secret_material: None,
                argon2_salt: Some(STANDARD_NO_PAD.encode(salt)),
                argon2_m_kib: Some(m_kib),
                argon2_t: Some(t_cost),
                argon2_p: Some(p_cost),
                wrap_nonce: Some(STANDARD_NO_PAD.encode(nonce_bytes)),
                wrapped_secret: Some(STANDARD_NO_PAD.encode(ct)),
            })
        } else {
            Ok(BackupKeyFile {
                version: KEYFILE_VERSION,
                key_id: self.key_id.clone(),
                x25519_public: x25519_pub_b64,
                mlkem_public: mlkem_pub_b64,
                encrypted: false,
                secret_material: Some(STANDARD_NO_PAD.encode(&*material_json)),
                argon2_salt: None,
                argon2_m_kib: None,
                argon2_t: None,
                argon2_p: None,
                wrap_nonce: None,
                wrapped_secret: None,
            })
        }
    }

    /// Reconstruct a `BackupKeypair` from a `BackupKeyFile` (decrypting if Argon2id-wrapped).
    pub fn from_keyfile(file: &BackupKeyFile, passphrase: Option<&str>) -> Result<Self> {
        if file.version != KEYFILE_VERSION {
            bail!("unsupported backup keyfile version {}", file.version);
        }

        let material_bytes: Zeroizing<Vec<u8>> = if file.encrypted {
            let pass = passphrase.context(
                "backup keyfile is passphrase-protected; provide --passphrase or set COOKIE_BRIDGE_BACKUP_PASSPHRASE",
            )?;
            let salt = STANDARD_NO_PAD
                .decode(file.argon2_salt.as_deref().context("missing argon2_salt")?)
                .context("decoding argon2_salt")?;
            let m_kib = file.argon2_m_kib.unwrap_or(DEFAULT_ARGON2_M_KIB);
            let t_cost = file.argon2_t.unwrap_or(DEFAULT_ARGON2_T);
            let p_cost = file.argon2_p.unwrap_or(DEFAULT_ARGON2_P);
            let nonce_raw = STANDARD_NO_PAD
                .decode(file.wrap_nonce.as_deref().context("missing wrap_nonce")?)
                .context("decoding wrap_nonce")?;
            if nonce_raw.len() != 24 {
                bail!("invalid wrap_nonce length {}", nonce_raw.len());
            }
            let ct = STANDARD_NO_PAD
                .decode(
                    file.wrapped_secret
                        .as_deref()
                        .context("missing wrapped_secret")?,
                )
                .context("decoding wrapped_secret")?;

            let wrap_key = derive_passphrase_key(pass, &salt, m_kib, t_cost, p_cost)?;
            let aad = keywrap_aad(file.version, &file.key_id, m_kib, t_cost, p_cost);
            let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
            let pt = cipher
                .decrypt(
                    XNonce::from_slice(&nonce_raw),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("wrong passphrase or corrupted backup keyfile"))?;
            Zeroizing::new(pt)
        } else {
            let b64 = file
                .secret_material
                .as_deref()
                .context("missing secret_material in unencrypted keyfile")?;
            Zeroizing::new(
                STANDARD_NO_PAD
                    .decode(b64)
                    .context("decoding secret_material")?,
            )
        };

        let material: SecretKeyMaterial =
            serde_json::from_slice(&material_bytes).context("parsing secret key material")?;

        let x_sk_raw = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(&material.x25519_secret)
                .context("decoding x25519_secret")?,
        );
        if x_sk_raw.len() != 32 {
            bail!("invalid x25519 secret key length {}", x_sk_raw.len());
        }
        let mut x_sk_arr = [0u8; 32];
        x_sk_arr.copy_from_slice(&x_sk_raw);
        let x25519_secret = X25519StaticSecret::from(x_sk_arr);
        x_sk_arr.zeroize();
        let x25519_public = X25519PublicKey::from(&x25519_secret);

        let decaps_raw = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(&material.mlkem_secret)
                .context("decoding mlkem_secret")?,
        );
        let dk_encoded =
            Encoded::<DecapsulationKey<MlKem768Params>>::try_from(decaps_raw.as_slice())
                .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 decapsulation key length"))?;
        let mlkem_decaps = DecapsulationKey::<MlKem768Params>::from_bytes(&dk_encoded);

        let encaps_raw = STANDARD_NO_PAD
            .decode(&file.mlkem_public)
            .context("decoding mlkem_public")?;
        let ek_encoded =
            Encoded::<EncapsulationKey<MlKem768Params>>::try_from(encaps_raw.as_slice())
                .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 encapsulation key length"))?;
        let mlkem_encaps = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_encoded);

        let computed_id =
            compute_key_id(mlkem_encaps.as_bytes().as_slice(), x25519_public.as_bytes());
        if computed_id != file.key_id {
            bail!(
                "key_id mismatch in keyfile (expected {}, got {computed_id})",
                file.key_id
            );
        }

        Ok(Self {
            key_id: computed_id,
            x25519_secret,
            x25519_public,
            mlkem_dk: mlkem_decaps,
            mlkem_ek: mlkem_encaps,
        })
    }

    /// Save this keypair to disk with mode `0600` (atomically via temp file + rename).
    pub fn save_to_path(&self, path: &Path, passphrase: Option<&str>) -> Result<()> {
        let keyfile = self.to_keyfile(passphrase)?;
        let text = toml::to_string_pretty(&keyfile).context("serializing backup keyfile")?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let tmp = path.with_extension("key.tmp");
        write_secret_file(&tmp, text.as_bytes())?;
        fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))
    }

    /// Load a keypair from disk.
    pub fn load_from_path(path: &Path, passphrase: Option<&str>) -> Result<Self> {
        let keyfile = load_keyfile(path)?;
        Self::from_keyfile(&keyfile, passphrase)
    }
}

/// Load a `BackupKeyFile` without decrypting it (useful for inspecting `key_id` or `encrypted` status).
pub fn load_keyfile(path: &Path) -> Result<BackupKeyFile> {
    let text = fs::read_to_string(path).with_context(|| {
        format!(
            "reading backup keyfile {} (run `cookie-bridge backup keygen` first)",
            path.display()
        )
    })?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// Zero-knowledge outer envelope stored at the backup backend.
/// Contains NO domains, cookie names, counts, hostnames, or timestamps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub version: u32,
    pub purpose: String,
    pub blob_id: String,
    pub key_id: String,
    pub ephemeral_x25519_pk: String,
    pub mlkem_ciphertext: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Decrypted backup payload containing the cookie bundle and all metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    pub created_at: u64,
    pub source_host: String,
    pub bundle: CookieBundle,
}

/// Encrypt a `CookieBundle` into a zero-knowledge `BackupEnvelope` using the recipient public key.
pub fn seal_backup(
    public_key: &BackupPublicKey,
    bundle: &CookieBundle,
    source_host: &str,
    blob_id: &str,
) -> Result<BackupEnvelope> {
    let x_pk_raw = STANDARD_NO_PAD
        .decode(&public_key.x25519_public)
        .context("decoding recipient x25519 public key")?;
    if x_pk_raw.len() != 32 {
        bail!("invalid recipient x25519 public key length");
    }
    let mut x_pk_arr = [0u8; 32];
    x_pk_arr.copy_from_slice(&x_pk_raw);
    let recipient_x_pk = X25519PublicKey::from(x_pk_arr);

    let mlkem_pk_raw = STANDARD_NO_PAD
        .decode(&public_key.mlkem_public)
        .context("decoding recipient ML-KEM-768 public key")?;
    let ek_encoded = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(mlkem_pk_raw.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid recipient ML-KEM-768 public key length"))?;
    let recipient_mlkem_ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_encoded);

    let key_id = compute_key_id(
        recipient_mlkem_ek.as_bytes().as_slice(),
        recipient_x_pk.as_bytes(),
    );

    let mut rng = rand::rngs::OsRng;
    let mut eph_raw = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rng, &mut *eph_raw);
    let eph_secret = X25519StaticSecret::from(*eph_raw);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let x25519_ss = eph_secret.diffie_hellman(&recipient_x_pk);

    let (mlkem_ct, mlkem_ss) = recipient_mlkem_ek
        .encapsulate(&mut rng)
        .map_err(|()| anyhow::anyhow!("ML-KEM-768 encapsulation failed"))?;

    let cek = derive_hybrid_cek(
        mlkem_ss.as_slice(),
        x25519_ss.as_bytes(),
        eph_public.as_bytes(),
        mlkem_ct.as_slice(),
        &key_id,
    )?;

    let eph_b64 = STANDARD_NO_PAD.encode(eph_public.as_bytes());
    let mlkem_ct_b64 = STANDARD_NO_PAD.encode(mlkem_ct.as_slice());

    let mut nonce_bytes = [0u8; 24];
    rng.fill_bytes(&mut nonce_bytes);

    let payload = BackupPayload {
        created_at: now_unix_secs(),
        source_host: source_host.to_string(),
        bundle: bundle.clone(),
    };
    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload).context("serializing backup payload")?);

    let aad = envelope_aad(
        BACKUP_VERSION,
        BACKUP_PURPOSE,
        blob_id,
        &key_id,
        &eph_b64,
        &mlkem_ct_b64,
    );
    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("backup AEAD encryption failed"))?;

    Ok(BackupEnvelope {
        version: BACKUP_VERSION,
        purpose: BACKUP_PURPOSE.to_string(),
        blob_id: blob_id.to_string(),
        key_id,
        ephemeral_x25519_pk: eph_b64,
        mlkem_ciphertext: mlkem_ct_b64,
        nonce: STANDARD_NO_PAD.encode(nonce_bytes),
        ciphertext: STANDARD_NO_PAD.encode(ct),
    })
}

/// Decrypt and verify a zero-knowledge `BackupEnvelope` using the local `BackupKeypair`.
pub fn open_backup(envelope: &BackupEnvelope, keypair: &BackupKeypair) -> Result<BackupPayload> {
    if envelope.version != BACKUP_VERSION {
        bail!("unsupported backup envelope version {}", envelope.version);
    }
    if envelope.purpose != BACKUP_PURPOSE {
        bail!("unexpected backup envelope purpose {}", envelope.purpose);
    }
    if envelope.key_id != keypair.key_id {
        bail!(
            "backup was encrypted for key {} but local key is {}",
            envelope.key_id,
            keypair.key_id
        );
    }

    let eph_raw = STANDARD_NO_PAD
        .decode(&envelope.ephemeral_x25519_pk)
        .context("decoding ephemeral_x25519_pk")?;
    if eph_raw.len() != 32 {
        bail!("invalid ephemeral X25519 public key length");
    }
    let mut eph_arr = [0u8; 32];
    eph_arr.copy_from_slice(&eph_raw);
    let eph_public = X25519PublicKey::from(eph_arr);

    let mlkem_ct_raw = STANDARD_NO_PAD
        .decode(&envelope.mlkem_ciphertext)
        .context("decoding mlkem_ciphertext")?;
    let mlkem_ct = ml_kem::Ciphertext::<MlKem768>::try_from(mlkem_ct_raw.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 ciphertext length"))?;

    let nonce_raw = STANDARD_NO_PAD
        .decode(&envelope.nonce)
        .context("decoding backup nonce")?;
    if nonce_raw.len() != 24 {
        bail!("invalid backup nonce length {}", nonce_raw.len());
    }
    let ct = STANDARD_NO_PAD
        .decode(&envelope.ciphertext)
        .context("decoding backup ciphertext")?;

    let x25519_ss = keypair.x25519_secret.diffie_hellman(&eph_public);
    let mlkem_ss = keypair
        .mlkem_dk
        .decapsulate(&mlkem_ct)
        .map_err(|()| anyhow::anyhow!("ML-KEM-768 decapsulation failed"))?;

    let cek = derive_hybrid_cek(
        mlkem_ss.as_slice(),
        x25519_ss.as_bytes(),
        eph_public.as_bytes(),
        mlkem_ct.as_slice(),
        &envelope.key_id,
    )?;

    let aad = envelope_aad(
        envelope.version,
        &envelope.purpose,
        &envelope.blob_id,
        &envelope.key_id,
        &envelope.ephemeral_x25519_pk,
        &envelope.mlkem_ciphertext,
    );
    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_raw),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("backup decryption failed (wrong key or tampered data)")
            })?,
    );

    serde_json::from_slice(&pt).context("parsing decrypted backup payload")
}

/// Generate a random opaque blob ID (no timestamps or metadata leaked).
pub fn random_blob_id() -> String {
    use std::fmt::Write as _;
    let mut raw = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(16);
    for byte in raw {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Resolve passphrase from explicit flag, env var, OS keyring, or interactive prompt.
pub fn resolve_passphrase(
    explicit: Option<&str>,
    key_id: Option<&str>,
    use_keyring: bool,
    prompt_if_missing: bool,
    confirm: bool,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(pass) = explicit {
        return Ok(Some(Zeroizing::new(pass.to_string())));
    }
    if let Ok(env_pass) = std::env::var(ENV_PASSPHRASE)
        && !env_pass.is_empty()
    {
        return Ok(Some(Zeroizing::new(env_pass)));
    }
    if use_keyring
        && let Some(id) = key_id
        && let Ok(pass) = keyring_get(id)
    {
        return Ok(Some(pass));
    }
    if prompt_if_missing {
        let first = Zeroizing::new(
            rpassword::prompt_password("Backup key passphrase: ")
                .context("reading passphrase from terminal")?,
        );
        if confirm {
            let second = Zeroizing::new(
                rpassword::prompt_password("Confirm passphrase: ")
                    .context("reading passphrase confirmation from terminal")?,
            );
            if *first != *second {
                bail!("passphrases do not match");
            }
        }
        if first.is_empty() {
            return Ok(None);
        }
        return Ok(Some(first));
    }
    Ok(None)
}

/// Store a passphrase in the OS keyring (`security` on macOS, `secret-tool` on Linux).
pub fn keyring_set(key_id: &str, passphrase: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                KEYRING_SERVICE,
                "-a",
                key_id,
                "-w",
                passphrase,
            ])
            .status()
            .context("invoking macOS `security` CLI")?;
        if !status.success() {
            bail!("failed to store passphrase in macOS Keychain");
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        let mut child = std::process::Command::new("secret-tool")
            .args([
                "store",
                "--label=cookie-bridge-pq-backup",
                "service",
                KEYRING_SERVICE,
                "account",
                key_id,
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .context("invoking `secret-tool`")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(passphrase.as_bytes())?;
        }
        let status = child.wait()?;
        if !status.success() {
            bail!("failed to store passphrase via `secret-tool`");
        }
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (key_id, passphrase);
        bail!("OS keyring helper is not available on this platform")
    }
}

/// Retrieve a passphrase from the OS keyring (`security` on macOS, `secret-tool` on Linux).
pub fn keyring_get(key_id: &str) -> Result<Zeroizing<String>> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("security")
            .args([
                "find-generic-password",
                "-s",
                KEYRING_SERVICE,
                "-a",
                key_id,
                "-w",
            ])
            .output()
            .context("invoking macOS `security` CLI")?;
        if !output.status.success() {
            bail!("no keyring entry found for key {key_id}");
        }
        let secret = String::from_utf8(output.stdout)
            .context("decoding keyring secret")?
            .trim_end_matches(['\r', '\n'])
            .to_string();
        Ok(Zeroizing::new(secret))
    }
    #[cfg(target_os = "linux")]
    {
        let output = std::process::Command::new("secret-tool")
            .args(["lookup", "service", KEYRING_SERVICE, "account", key_id])
            .output()
            .context("invoking `secret-tool`")?;
        if !output.status.success() {
            bail!("no keyring entry found for key {key_id}");
        }
        let secret = String::from_utf8(output.stdout)
            .context("decoding keyring secret")?
            .trim_end_matches(['\r', '\n'])
            .to_string();
        Ok(Zeroizing::new(secret))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = key_id;
        bail!("OS keyring helper is not available on this platform")
    }
}

/// Compute a short, opaque SHA-256 fingerprint for a hybrid public key pair.
fn compute_key_id(mlkem_ek: &[u8], x25519_pk: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    hasher.update(BACKUP_PURPOSE.as_bytes());
    hasher.update(mlkem_ek);
    hasher.update(x25519_pk);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Derive a 32-byte content encryption key from both `ML-KEM-768` and `X25519` shared secrets.
fn derive_hybrid_cek(
    mlkem_ss: &[u8],
    x25519_ss: &[u8],
    eph_x25519_pk: &[u8],
    mlkem_ct: &[u8],
    key_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(mlkem_ss.len() + x25519_ss.len()));
    ikm.extend_from_slice(mlkem_ss);
    ikm.extend_from_slice(x25519_ss);

    let mut info = Vec::with_capacity(
        BACKUP_PURPOSE.len() + key_id.len() + eph_x25519_pk.len() + mlkem_ct.len(),
    );
    info.extend_from_slice(BACKUP_PURPOSE.as_bytes());
    info.extend_from_slice(key_id.as_bytes());
    info.extend_from_slice(eph_x25519_pk);
    info.extend_from_slice(mlkem_ct);

    let hk = Hkdf::<Sha256>::new(Some(BACKUP_PURPOSE.as_bytes()), &ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut())
        .map_err(|_| anyhow::anyhow!("HKDF-SHA256 expansion failed"))?;
    Ok(okm)
}

/// Derive a 32-byte key-wrapping key from a user passphrase using `Argon2id`.
fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(out)
}

fn envelope_aad(
    version: u32,
    purpose: &str,
    blob_id: &str,
    key_id: &str,
    eph_pk_b64: &str,
    mlkem_ct_b64: &str,
) -> Vec<u8> {
    format!("{version}|{purpose}|{blob_id}|{key_id}|{eph_pk_b64}|{mlkem_ct_b64}").into_bytes()
}

fn keywrap_aad(version: u32, key_id: &str, m_kib: u32, t_cost: u32, p_cost: u32) -> Vec<u8> {
    format!("keywrap|{version}|{key_id}|{m_kib}|{t_cost}|{p_cost}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::CdpCookie;
    use crate::remote_proto::PROTO_VERSION;

    fn sample_bundle() -> CookieBundle {
        CookieBundle {
            version: PROTO_VERSION,
            generated_at: 1_900_000_000,
            domains: vec!["github.com".to_string()],
            cookies: vec![CdpCookie {
                name: "_gh_sess".to_string(),
                value: "pq-secret".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: 1_999_000_000.0,
                size: 16,
                http_only: true,
                secure: true,
                session: false,
                same_site: "Lax".to_string(),
                priority: "High".to_string(),
                source_scheme: "Secure".to_string(),
                source_port: 443,
            }],
        }
    }

    #[test]
    fn hybrid_seal_and_open_round_trips() {
        let kp = BackupKeypair::generate();
        let pubkey = kp.public_key();
        let bundle = sample_bundle();
        let env = seal_backup(&pubkey, &bundle, "macbook", "blob-001").unwrap();

        // Outer envelope must not leak domains, cookies, or hostnames.
        let json = serde_json::to_string(&env).unwrap();
        assert!(!json.contains("github.com"));
        assert!(!json.contains("_gh_sess"));
        assert!(!json.contains("macbook"));
        assert!(!json.contains("pq-secret"));

        let opened = open_backup(&env, &kp).unwrap();
        assert_eq!(opened.source_host, "macbook");
        assert_eq!(opened.bundle.cookies.len(), 1);
        assert_eq!(opened.bundle.cookies[0].value, "pq-secret");
    }

    #[test]
    fn wrong_key_and_tampered_aad_are_rejected() {
        let kp1 = BackupKeypair::generate();
        let kp2 = BackupKeypair::generate();
        let env = seal_backup(&kp1.public_key(), &sample_bundle(), "host", "blob-1").unwrap();

        assert!(open_backup(&env, &kp2).is_err());

        let mut swapped = env.clone();
        swapped.blob_id = "blob-2".to_string();
        assert!(open_backup(&swapped, &kp1).is_err());
    }

    #[test]
    fn argon2id_keyfile_round_trips_and_rejects_wrong_passphrase() {
        let kp = BackupKeypair::generate();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backup.key");

        kp.save_to_path(&path, Some("correct horse battery staple"))
            .unwrap();
        let file = load_keyfile(&path).unwrap();
        assert!(file.encrypted);
        assert!(file.secret_material.is_none());

        assert!(BackupKeypair::load_from_path(&path, None).is_err());
        assert!(BackupKeypair::load_from_path(&path, Some("wrong")).is_err());

        let loaded =
            BackupKeypair::load_from_path(&path, Some("correct horse battery staple")).unwrap();
        assert_eq!(loaded.key_id, kp.key_id);

        let env = seal_backup(&kp.public_key(), &sample_bundle(), "home", "b").unwrap();
        let opened = open_backup(&env, &loaded).unwrap();
        assert_eq!(opened.bundle.cookies[0].name, "_gh_sess");
    }
}
