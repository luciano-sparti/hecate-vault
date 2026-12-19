use crate::buffer::SecretBuffer;
use crate::envelope::{
    KEY_SIZE_256, decrypt_aes_gcm, decrypt_chacha20_poly1305, encrypt_aes_gcm,
    encrypt_chacha20_poly1305, generate_key_256, hmac_sha256, unwrap_key, verify_hmac_sha256,
    wrap_key,
};
use anyhow::{Result, anyhow};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

const WRAP_AAD: &[u8] = b"HECATE_KEY_WRAP_V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    PreActive,
    Active,
    Deactivated,
    Compromised,
    Destroyed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    Aes256Gcm,
    ChaCha20Poly1305,
    HmacSha256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HsmKeyMetadata {
    pub key_id: String,
    pub key_alias: String,
    pub key_type: KeyType,
    pub current_version: u32,
    pub state: KeyState,
    pub created_at: String,
    pub updated_at: String,
    pub tags: HashMap<String, String>,
}

struct KeyEntry {
    metadata: HsmKeyMetadata,
    versions: BTreeMap<u32, SecretBuffer>,
}

#[derive(Serialize, Deserialize)]
struct ExportedKeyEntry {
    metadata: HsmKeyMetadata,
    #[serde(default)]
    versions: BTreeMap<u32, Vec<u8>>,
    /// Legacy single-version field kept for backward compatibility with v0.3.x vaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_key_bytes: Option<Vec<u8>>,
}

/// An in-memory, software-isolated HSM cryptographic boundary.
/// Plaintext keys never leave this boundary unencrypted.
pub struct SoftwareHsm {
    master_key: Option<SecretBuffer>,
    keys: HashMap<String, KeyEntry>,
}

impl Default for SoftwareHsm {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftwareHsm {
    /// Create a new, uninitialized Software HSM instance.
    pub fn new() -> Self {
        Self {
            master_key: None,
            keys: HashMap::new(),
        }
    }

    /// Initialize the Software HSM with a Master Key.
    pub fn init(&mut self, master_key: SecretBuffer) -> Result<()> {
        if master_key.len() != KEY_SIZE_256 {
            return Err(anyhow!("Invalid Master Key length: expected 32 bytes"));
        }
        self.master_key = Some(master_key);
        Ok(())
    }

    /// Check if the Software HSM is unlocked and initialized.
    pub fn is_initialized(&self) -> bool {
        self.master_key.is_some()
    }

    fn ensure_initialized(&self) -> Result<&SecretBuffer> {
        self.master_key
            .as_ref()
            .ok_or_else(|| anyhow!("Software HSM is locked or uninitialized"))
    }

    fn encrypt_with_type(
        key_type: KeyType,
        key: &SecretBuffer,
        plaintext: &SecretBuffer,
        aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        match key_type {
            KeyType::Aes256Gcm => encrypt_aes_gcm(key, plaintext, aad),
            KeyType::ChaCha20Poly1305 => encrypt_chacha20_poly1305(key, plaintext, aad),
            KeyType::HmacSha256 => Err(anyhow!(
                "Key type HmacSha256 cannot be used for encryption; use sign_hmac/verify_hmac"
            )),
        }
    }

    fn decrypt_with_type(
        key_type: KeyType,
        key: &SecretBuffer,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<SecretBuffer> {
        match key_type {
            KeyType::Aes256Gcm => decrypt_aes_gcm(key, nonce, ciphertext, aad),
            KeyType::ChaCha20Poly1305 => decrypt_chacha20_poly1305(key, nonce, ciphertext, aad),
            KeyType::HmacSha256 => Err(anyhow!(
                "Key type HmacSha256 cannot be used for decryption; use sign_hmac/verify_hmac"
            )),
        }
    }

    fn resolve_decrypt_candidates(
        entry: &KeyEntry,
        version: Option<u32>,
    ) -> Result<Vec<&SecretBuffer>> {
        match version {
            Some(v) if v > 0 => {
                let key = entry.versions.get(&v).ok_or_else(|| {
                    anyhow!(
                        "Version {} of key '{}' not found in HSM",
                        v,
                        entry.metadata.key_id
                    )
                })?;
                Ok(vec![key])
            }
            _ => {
                if entry.versions.is_empty() {
                    return Err(anyhow!(
                        "No key material available for key '{}'",
                        entry.metadata.key_id
                    ));
                }
                // Try newest version first, then historical versions in descending order.
                Ok(entry.versions.values().rev().collect())
            }
        }
    }

    /// Generate and register a new key within the HSM boundary.
    pub fn generate_key(
        &mut self,
        key_alias: &str,
        key_type: KeyType,
        tags: HashMap<String, String>,
    ) -> Result<HsmKeyMetadata> {
        self.ensure_initialized()?;

        let key_id = format!(
            "key-{}",
            hex::encode(&crate::envelope::generate_nonce_96()[..8])
        );
        let raw_key = generate_key_256();
        let now = Timestamp::now().to_string();

        let metadata = HsmKeyMetadata {
            key_id: key_id.clone(),
            key_alias: key_alias.to_string(),
            key_type,
            current_version: 1,
            state: KeyState::Active,
            created_at: now.clone(),
            updated_at: now,
            tags,
        };

        let mut versions = BTreeMap::new();
        versions.insert(1, raw_key);

        self.keys.insert(
            key_id,
            KeyEntry {
                metadata: metadata.clone(),
                versions,
            },
        );
        Ok(metadata)
    }

    /// Wrap an external or secondary DEK using an HSM-managed KEK (current version).
    pub fn wrap_key(
        &self,
        kek_id: &str,
        dek_to_wrap: &SecretBuffer,
    ) -> Result<(Vec<u8>, Vec<u8>, u32)> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get(kek_id)
            .ok_or_else(|| anyhow!("KEK with ID '{}' not found in HSM", kek_id))?;

        if entry.metadata.state != KeyState::Active {
            return Err(anyhow!(
                "KEK is not in Active state (current: {:?})",
                entry.metadata.state
            ));
        }

        let kek = entry
            .versions
            .get(&entry.metadata.current_version)
            .ok_or_else(|| anyhow!("Active version of KEK '{}' missing", kek_id))?;

        let (wrapped_dek, nonce) = match entry.metadata.key_type {
            KeyType::Aes256Gcm => wrap_key(kek, dek_to_wrap)?,
            KeyType::ChaCha20Poly1305 => encrypt_chacha20_poly1305(kek, dek_to_wrap, WRAP_AAD)?,
            KeyType::HmacSha256 => {
                return Err(anyhow!("HmacSha256 keys cannot wrap Data Encryption Keys"));
            }
        };
        Ok((wrapped_dek, nonce, entry.metadata.current_version))
    }

    /// Unwrap a DEK using an HSM-managed KEK (auto-detecting historical version).
    pub fn unwrap_key(
        &self,
        kek_id: &str,
        wrapped_dek: &[u8],
        nonce: &[u8],
    ) -> Result<SecretBuffer> {
        self.unwrap_key_version(kek_id, wrapped_dek, nonce, None)
    }

    /// Unwrap a DEK using a specific KEK version (or scanning retained versions when `None`).
    pub fn unwrap_key_version(
        &self,
        kek_id: &str,
        wrapped_dek: &[u8],
        nonce: &[u8],
        version: Option<u32>,
    ) -> Result<SecretBuffer> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get(kek_id)
            .ok_or_else(|| anyhow!("KEK with ID '{}' not found in HSM", kek_id))?;

        if !matches!(
            entry.metadata.state,
            KeyState::Active | KeyState::Deactivated
        ) {
            return Err(anyhow!(
                "KEK cannot be used (state: {:?})",
                entry.metadata.state
            ));
        }

        let candidates = Self::resolve_decrypt_candidates(entry, version)?;
        let mut last_err = anyhow!("Failed to unwrap DEK");
        for kek in candidates {
            let attempt = match entry.metadata.key_type {
                KeyType::Aes256Gcm => unwrap_key(kek, wrapped_dek, nonce),
                KeyType::ChaCha20Poly1305 => {
                    decrypt_chacha20_poly1305(kek, nonce, wrapped_dek, WRAP_AAD)
                }
                KeyType::HmacSha256 => {
                    return Err(anyhow!(
                        "HmacSha256 keys cannot unwrap Data Encryption Keys"
                    ));
                }
            };
            match attempt {
                Ok(dek) => return Ok(dek),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Re-wrap an existing wrapped DEK under the KEK's latest active version without exporting plaintext DEK.
    pub fn rewrap_key(
        &self,
        kek_id: &str,
        wrapped_dek: &[u8],
        nonce: &[u8],
        source_version: Option<u32>,
    ) -> Result<(Vec<u8>, Vec<u8>, u32)> {
        let dek = self.unwrap_key_version(kek_id, wrapped_dek, nonce, source_version)?;
        self.wrap_key(kek_id, &dek)
    }

    /// Encrypt plaintext data inside the HSM boundary using an HSM key's current version.
    pub fn encrypt(
        &self,
        key_id: &str,
        plaintext: &SecretBuffer,
        aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, u32)> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if entry.metadata.state != KeyState::Active {
            return Err(anyhow!(
                "Key is not Active for encryption (state: {:?})",
                entry.metadata.state
            ));
        }

        let key = entry
            .versions
            .get(&entry.metadata.current_version)
            .ok_or_else(|| anyhow!("Active version of key '{}' missing", key_id))?;

        let (ciphertext, nonce) =
            Self::encrypt_with_type(entry.metadata.key_type, key, plaintext, aad)?;
        Ok((ciphertext, nonce, entry.metadata.current_version))
    }

    /// Decrypt ciphertext data inside the HSM boundary (auto-detecting historical version).
    pub fn decrypt(
        &self,
        key_id: &str,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<SecretBuffer> {
        self.decrypt_version(key_id, ciphertext, nonce, aad, None)
    }

    /// Decrypt ciphertext data using a specific key version (or scanning retained versions when `None`).
    pub fn decrypt_version(
        &self,
        key_id: &str,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
        version: Option<u32>,
    ) -> Result<SecretBuffer> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if !matches!(
            entry.metadata.state,
            KeyState::Active | KeyState::Deactivated
        ) {
            return Err(anyhow!(
                "Key cannot be used for decryption (state: {:?})",
                entry.metadata.state
            ));
        }

        let candidates = Self::resolve_decrypt_candidates(entry, version)?;
        let mut last_err = anyhow!("Decryption failed");
        for key in candidates {
            match Self::decrypt_with_type(entry.metadata.key_type, key, nonce, ciphertext, aad) {
                Ok(plain) => return Ok(plain),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Re-encrypt ciphertext produced by an older version under the key's latest active version.
    pub fn reencrypt(
        &self,
        key_id: &str,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
        source_version: Option<u32>,
    ) -> Result<(Vec<u8>, Vec<u8>, u32)> {
        let plaintext = self.decrypt_version(key_id, ciphertext, nonce, aad, source_version)?;
        self.encrypt(key_id, &plaintext, aad)
    }

    /// Compute an HMAC-SHA256 tag inside the HSM boundary using an `HmacSha256` key.
    pub fn sign_hmac(&self, key_id: &str, message: &[u8]) -> Result<(Vec<u8>, u32)> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if entry.metadata.key_type != KeyType::HmacSha256 {
            return Err(anyhow!(
                "Key '{}' has type {:?}, expected HmacSha256",
                key_id,
                entry.metadata.key_type
            ));
        }
        if entry.metadata.state != KeyState::Active {
            return Err(anyhow!(
                "Key is not Active for signing (state: {:?})",
                entry.metadata.state
            ));
        }

        let key = entry
            .versions
            .get(&entry.metadata.current_version)
            .ok_or_else(|| anyhow!("Active version of key '{}' missing", key_id))?;

        let mac = hmac_sha256(key, message)?;
        Ok((mac, entry.metadata.current_version))
    }

    /// Verify an HMAC-SHA256 tag using a specific version or any retained version.
    pub fn verify_hmac(
        &self,
        key_id: &str,
        message: &[u8],
        mac: &[u8],
        version: Option<u32>,
    ) -> Result<bool> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if entry.metadata.key_type != KeyType::HmacSha256 {
            return Err(anyhow!(
                "Key '{}' has type {:?}, expected HmacSha256",
                key_id,
                entry.metadata.key_type
            ));
        }
        if !matches!(
            entry.metadata.state,
            KeyState::Active | KeyState::Deactivated
        ) {
            return Err(anyhow!(
                "Key cannot be used for HMAC verification (state: {:?})",
                entry.metadata.state
            ));
        }

        let candidates = Self::resolve_decrypt_candidates(entry, version)?;
        for key in candidates {
            if verify_hmac_sha256(key, message, mac)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Rotate an HSM key by generating new key bytes and incrementing the version.
    /// Historical versions are preserved for decrypt/unwrap/verify operations.
    pub fn rotate_key(&mut self, key_id: &str) -> Result<u32> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get_mut(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if entry.metadata.state != KeyState::Active {
            return Err(anyhow!(
                "Cannot rotate key '{}' in state {:?}",
                key_id,
                entry.metadata.state
            ));
        }

        let new_version = entry.metadata.current_version + 1;
        entry.versions.insert(new_version, generate_key_256());
        entry.metadata.current_version = new_version;
        entry.metadata.updated_at = Timestamp::now().to_string();

        Ok(new_version)
    }

    /// Transition an Active key to Deactivated (decrypt/unwrap/verify-only).
    pub fn deactivate_key(&mut self, key_id: &str) -> Result<()> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get_mut(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if matches!(
            entry.metadata.state,
            KeyState::Destroyed | KeyState::Compromised
        ) {
            return Err(anyhow!(
                "Cannot deactivate key '{}' from terminal state {:?}",
                key_id,
                entry.metadata.state
            ));
        }

        entry.metadata.state = KeyState::Deactivated;
        entry.metadata.updated_at = Timestamp::now().to_string();
        Ok(())
    }

    /// Mark an HSM key as Compromised, immediately blocking all cryptographic operations.
    pub fn mark_compromised(&mut self, key_id: &str) -> Result<()> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get_mut(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        if entry.metadata.state == KeyState::Destroyed {
            return Err(anyhow!("Key '{}' is already Destroyed", key_id));
        }

        entry.metadata.state = KeyState::Compromised;
        entry.metadata.updated_at = Timestamp::now().to_string();
        Ok(())
    }

    /// Destroy an HSM key, securely zeroizing and wiping all retained version buffers.
    pub fn destroy_key(&mut self, key_id: &str) -> Result<()> {
        self.ensure_initialized()?;

        let entry = self
            .keys
            .get_mut(key_id)
            .ok_or_else(|| anyhow!("Key with ID '{}' not found in HSM", key_id))?;

        entry.versions.clear();
        entry.metadata.state = KeyState::Destroyed;
        entry.metadata.updated_at = Timestamp::now().to_string();

        Ok(())
    }

    /// Get key metadata by ID.
    pub fn get_key_metadata(&self, key_id: &str) -> Option<HsmKeyMetadata> {
        self.keys.get(key_id).map(|e| e.metadata.clone())
    }

    /// List retained version numbers for a key.
    pub fn key_versions(&self, key_id: &str) -> Option<Vec<u32>> {
        self.keys
            .get(key_id)
            .map(|e| e.versions.keys().copied().collect())
    }

    /// List all key metadata.
    pub fn list_keys(&self) -> Vec<HsmKeyMetadata> {
        self.keys.values().map(|e| e.metadata.clone()).collect()
    }

    /// Export encrypted HSM keys (all versions) using the Master Key.
    pub fn export_encrypted_keys(&self) -> Result<(String, String)> {
        let mk = self.ensure_initialized()?;
        let entries: Vec<ExportedKeyEntry> = self
            .keys
            .values()
            .map(|e| ExportedKeyEntry {
                metadata: e.metadata.clone(),
                versions: e
                    .versions
                    .iter()
                    .map(|(v, buf)| (*v, buf.as_bytes().to_vec()))
                    .collect(),
                raw_key_bytes: None,
            })
            .collect();

        let serialized = serde_json::to_vec(&entries)?;
        let (ciphertext, nonce) = encrypt_aes_gcm(
            mk,
            &SecretBuffer::from_slice(&serialized),
            b"HECATE_HSM_STATE",
        )?;

        Ok((hex::encode(ciphertext), hex::encode(nonce)))
    }

    /// Import encrypted HSM keys using the Master Key (supports both v0.4 multi-version and v0.3 legacy formats).
    pub fn import_encrypted_keys(&mut self, ciphertext_hex: &str, nonce_hex: &str) -> Result<()> {
        let mk = self.ensure_initialized()?;
        let ciphertext = hex::decode(ciphertext_hex)?;
        let nonce = hex::decode(nonce_hex)?;

        let decrypted = decrypt_aes_gcm(mk, &nonce, &ciphertext, b"HECATE_HSM_STATE")?;
        let entries: Vec<ExportedKeyEntry> = serde_json::from_slice(decrypted.as_bytes())?;

        for entry in entries {
            let mut versions = BTreeMap::new();
            if !entry.versions.is_empty() {
                for (ver, bytes) in entry.versions {
                    versions.insert(ver, SecretBuffer::from_slice(&bytes));
                }
            } else if let Some(raw) = entry.raw_key_bytes
                && !raw.is_empty()
            {
                versions.insert(
                    entry.metadata.current_version.max(1),
                    SecretBuffer::from_slice(&raw),
                );
            }
            self.keys.insert(
                entry.metadata.key_id.clone(),
                KeyEntry {
                    metadata: entry.metadata,
                    versions,
                },
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_software_hsm_lifecycle() -> Result<()> {
        let mut hsm = SoftwareHsm::new();
        let master_key = generate_key_256();
        hsm.init(master_key.clone())?;

        // Generate KEK
        let kek_meta = hsm.generate_key("primary-kek", KeyType::Aes256Gcm, HashMap::new())?;
        assert_eq!(kek_meta.current_version, 1);

        // Wrap & Unwrap DEK under v1
        let raw_dek = generate_key_256();
        let (wrapped_dek_v1, wrap_nonce_v1, version) = hsm.wrap_key(&kek_meta.key_id, &raw_dek)?;
        assert_eq!(version, 1);

        let unwrapped_dek = hsm.unwrap_key(&kek_meta.key_id, &wrapped_dek_v1, &wrap_nonce_v1)?;
        assert_eq!(raw_dek.as_bytes(), unwrapped_dek.as_bytes());

        // In-HSM Encrypt under v1
        let plaintext = SecretBuffer::from_str("ConfidentialDocument123");
        let (ct_v1, enc_nonce_v1, ver) = hsm.encrypt(&kek_meta.key_id, &plaintext, b"aad_data")?;
        assert_eq!(ver, 1);

        // Rotate Key to v2 & v3 — historical v1 ciphertext and wrapped DEK must still decrypt!
        assert_eq!(hsm.rotate_key(&kek_meta.key_id)?, 2);
        assert_eq!(hsm.rotate_key(&kek_meta.key_id)?, 3);
        assert_eq!(hsm.key_versions(&kek_meta.key_id), Some(vec![1, 2, 3]));

        // Explicit version decrypt & auto-detect decrypt
        let dec_explicit = hsm.decrypt_version(
            &kek_meta.key_id,
            &ct_v1,
            &enc_nonce_v1,
            b"aad_data",
            Some(1),
        )?;
        assert_eq!(plaintext.as_bytes(), dec_explicit.as_bytes());

        let dec_auto = hsm.decrypt(&kek_meta.key_id, &ct_v1, &enc_nonce_v1, b"aad_data")?;
        assert_eq!(plaintext.as_bytes(), dec_auto.as_bytes());

        // Wrong explicit version fails
        assert!(
            hsm.decrypt_version(
                &kek_meta.key_id,
                &ct_v1,
                &enc_nonce_v1,
                b"aad_data",
                Some(2)
            )
            .is_err()
        );

        // Historical wrapped DEK still unwraps and can be rewrapped to v3
        let unwrapped_after_rot =
            hsm.unwrap_key_version(&kek_meta.key_id, &wrapped_dek_v1, &wrap_nonce_v1, Some(1))?;
        assert_eq!(raw_dek.as_bytes(), unwrapped_after_rot.as_bytes());

        let (wrapped_v3, nonce_v3, new_ver) =
            hsm.rewrap_key(&kek_meta.key_id, &wrapped_dek_v1, &wrap_nonce_v1, Some(1))?;
        assert_eq!(new_ver, 3);
        let unwrapped_v3 =
            hsm.unwrap_key_version(&kek_meta.key_id, &wrapped_v3, &nonce_v3, Some(3))?;
        assert_eq!(raw_dek.as_bytes(), unwrapped_v3.as_bytes());

        // Re-encrypt v1 ciphertext to v3
        let (ct_v3, nonce_ct_v3, ct_ver) = hsm.reencrypt(
            &kek_meta.key_id,
            &ct_v1,
            &enc_nonce_v1,
            b"aad_data",
            Some(1),
        )?;
        assert_eq!(ct_ver, 3);
        let dec_v3 =
            hsm.decrypt_version(&kek_meta.key_id, &ct_v3, &nonce_ct_v3, b"aad_data", Some(3))?;
        assert_eq!(plaintext.as_bytes(), dec_v3.as_bytes());

        // Export and Import preserves all 3 historical versions
        let (enc_hex, nonce_hex) = hsm.export_encrypted_keys()?;
        let mut new_hsm = SoftwareHsm::new();
        new_hsm.init(master_key)?;
        new_hsm.import_encrypted_keys(&enc_hex, &nonce_hex)?;
        assert_eq!(new_hsm.key_versions(&kek_meta.key_id), Some(vec![1, 2, 3]));
        let recovered_from_import = new_hsm.decrypt_version(
            &kek_meta.key_id,
            &ct_v1,
            &enc_nonce_v1,
            b"aad_data",
            Some(1),
        )?;
        assert_eq!(plaintext.as_bytes(), recovered_from_import.as_bytes());

        // Deactivate key: blocks encrypt/rotate, still allows decrypt
        hsm.deactivate_key(&kek_meta.key_id)?;
        assert!(
            hsm.encrypt(&kek_meta.key_id, &plaintext, b"aad_data")
                .is_err()
        );
        assert!(hsm.rotate_key(&kek_meta.key_id).is_err());
        assert_eq!(
            hsm.decrypt(&kek_meta.key_id, &ct_v1, &enc_nonce_v1, b"aad_data")?
                .as_bytes(),
            plaintext.as_bytes()
        );

        // Compromise key: blocks decrypt too
        hsm.mark_compromised(&kek_meta.key_id)?;
        assert!(
            hsm.decrypt(&kek_meta.key_id, &ct_v1, &enc_nonce_v1, b"aad_data")
                .is_err()
        );

        // Destroy key: wipes all versions
        hsm.destroy_key(&kek_meta.key_id)?;
        assert_eq!(hsm.key_versions(&kek_meta.key_id), Some(vec![]));
        assert!(hsm.encrypt(&kek_meta.key_id, &plaintext, b"").is_err());

        Ok(())
    }

    #[test]
    fn test_chacha20_and_hmac_algorithms() -> Result<()> {
        let mut hsm = SoftwareHsm::new();
        hsm.init(generate_key_256())?;

        // ChaCha20-Poly1305 encrypt/decrypt/wrap/rotate
        let chacha = hsm.generate_key("chacha-kek", KeyType::ChaCha20Poly1305, HashMap::new())?;
        let msg = SecretBuffer::from_str("StreamCipherSecret");
        let (ct1, n1, v1) = hsm.encrypt(&chacha.key_id, &msg, b"chacha-aad")?;
        assert_eq!(v1, 1);

        hsm.rotate_key(&chacha.key_id)?;
        let dec = hsm.decrypt_version(&chacha.key_id, &ct1, &n1, b"chacha-aad", Some(1))?;
        assert_eq!(dec.as_bytes(), msg.as_bytes());

        let dek = generate_key_256();
        let (wdek, wn, wv) = hsm.wrap_key(&chacha.key_id, &dek)?;
        assert_eq!(wv, 2);
        let udek = hsm.unwrap_key_version(&chacha.key_id, &wdek, &wn, Some(2))?;
        assert_eq!(udek.as_bytes(), dek.as_bytes());

        // HMAC-SHA256 sign/verify across rotations and rejection of encrypt/wrap
        let hmac_key = hsm.generate_key("audit-hmac", KeyType::HmacSha256, HashMap::new())?;
        assert!(hsm.encrypt(&hmac_key.key_id, &msg, b"").is_err());
        assert!(hsm.wrap_key(&hmac_key.key_id, &dek).is_err());

        let (mac_v1, ver) = hsm.sign_hmac(&hmac_key.key_id, b"signed-payload")?;
        assert_eq!(ver, 1);
        hsm.rotate_key(&hmac_key.key_id)?;
        assert!(hsm.verify_hmac(&hmac_key.key_id, b"signed-payload", &mac_v1, Some(1))?);
        assert!(hsm.verify_hmac(&hmac_key.key_id, b"signed-payload", &mac_v1, None)?);
        assert!(!hsm.verify_hmac(&hmac_key.key_id, b"tampered-payload", &mac_v1, Some(1))?);
        Ok(())
    }

    #[test]
    fn test_uninitialized_hsm_rejects_operations() {
        let mut hsm = SoftwareHsm::new();
        assert!(
            hsm.generate_key("kek-01", KeyType::Aes256Gcm, HashMap::new())
                .is_err()
        );
        assert!(hsm.rotate_key("non-existent").is_err());
        assert!(hsm.export_encrypted_keys().is_err());
        let secret = SecretBuffer::from_str("data");
        assert!(hsm.encrypt("key-01", &secret, b"").is_err());
    }

    #[test]
    fn test_hsm_non_existent_key_operations() -> Result<()> {
        let mut hsm = SoftwareHsm::new();
        hsm.init(generate_key_256())?;

        let secret = SecretBuffer::from_str("payload");
        assert!(hsm.encrypt("fake-key-id", &secret, b"").is_err());
        assert!(hsm.rotate_key("fake-key-id").is_err());
        assert!(
            hsm.unwrap_key("fake-key-id", &[0u8; 32], &[0u8; 12])
                .is_err()
        );
        assert!(hsm.destroy_key("fake-key-id").is_err());
        Ok(())
    }

    #[test]
    fn test_hsm_aad_mismatch_fails_decryption() -> Result<()> {
        let mut hsm = SoftwareHsm::new();
        hsm.init(generate_key_256())?;

        let kek = hsm.generate_key("kek-aad", KeyType::Aes256Gcm, HashMap::new())?;
        let plaintext = SecretBuffer::from_str("AuthenticatedPayload");
        let (ct, nonce, _) = hsm.encrypt(&kek.key_id, &plaintext, b"correct-aad")?;

        assert!(hsm.decrypt(&kek.key_id, &ct, &nonce, b"wrong-aad").is_err());
        let recovered = hsm.decrypt(&kek.key_id, &ct, &nonce, b"correct-aad")?;
        assert_eq!(plaintext.as_bytes(), recovered.as_bytes());
        Ok(())
    }
}
