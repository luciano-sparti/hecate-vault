use anyhow::{Result, anyhow};
use hecate_crypto::{
    SecretBuffer, decrypt_aes_gcm, derive_key_argon2id, encrypt_aes_gcm, generate_salt,
};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

/// Maximum permitted header length (64 KiB) to prevent OOM DoS on malformed envelopes.
pub const MAX_HEADER_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileHeader {
    pub magic: String,
    pub version: u32,
    pub key_id: String,
    pub salt_hex: String,
    pub nonce_hex: String,
}

/// V3 envelope header backed by Core HSM 3-tier key wrapping (KEK wraps per-file random DEK).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileHeaderV3 {
    pub magic: String,
    pub version: u32,
    pub key_id: String,
    pub kek_version: u32,
    pub wrapped_dek_hex: String,
    pub wrap_nonce_hex: String,
    pub data_nonce_hex: String,
}

pub struct FileGuard;

impl FileGuard {
    const MAGIC_V2: &'static str = "HECATE_GUARD_V2";
    const MAGIC_V3: &'static str = "HECATE_GUARD_V3";
    const AAD_V2: &'static [u8] = b"HECATE_FILE_GUARD";
    const AAD_V3: &'static [u8] = b"HECATE_FILE_GUARD_V3";

    fn read_header_bytes(file: &mut File) -> Result<Vec<u8>> {
        let mut len_bytes = [0u8; 4];
        file.read_exact(&mut len_bytes)?;
        let header_len = u32::from_be_bytes(len_bytes) as usize;
        if header_len == 0 || header_len > MAX_HEADER_LEN {
            return Err(anyhow!(
                "Invalid Hecate guard header length: {} bytes (max {})",
                header_len,
                MAX_HEADER_LEN
            ));
        }

        let mut header_json = vec![0u8; header_len];
        file.read_exact(&mut header_json)?;
        Ok(header_json)
    }

    /// Check whether an encrypted file uses the V3 Core-HSM-wrapped envelope format.
    pub fn is_v3_file(source_path: &Path) -> Result<bool> {
        let mut file = File::open(source_path)?;
        let header_json = Self::read_header_bytes(&mut file)?;
        let val: serde_json::Value = serde_json::from_slice(&header_json)?;
        Ok(val.get("magic").and_then(|v| v.as_str()) == Some(Self::MAGIC_V3))
    }

    /// Inspect a V3 envelope header (to obtain `key_id`, `kek_version`, `wrapped_dek_hex`, `wrap_nonce_hex`).
    pub fn read_v3_header(source_path: &Path) -> Result<EncryptedFileHeaderV3> {
        let mut file = File::open(source_path)?;
        let header_json = Self::read_header_bytes(&mut file)?;
        let header: EncryptedFileHeaderV3 = serde_json::from_slice(&header_json)?;
        if header.magic != Self::MAGIC_V3 {
            return Err(anyhow!("Not a HECATE_GUARD_V3 file"));
        }
        Ok(header)
    }

    /// Encrypt a file using offline passphrase derivation (V2 format).
    pub fn encrypt_file(
        source_path: &Path,
        dest_path: &Path,
        key_id: &str,
        passphrase: &SecretBuffer,
    ) -> Result<()> {
        let mut source_file = File::open(source_path)?;
        let mut plaintext = Vec::new();
        source_file.read_to_end(&mut plaintext)?;

        let salt = generate_salt();
        let dek = derive_key_argon2id(passphrase, &salt)?;

        let (ciphertext, nonce) =
            encrypt_aes_gcm(&dek, &SecretBuffer::from_slice(&plaintext), Self::AAD_V2)?;

        let header = EncryptedFileHeader {
            magic: Self::MAGIC_V2.to_string(),
            version: 2,
            key_id: key_id.to_string(),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
        };

        let header_json = serde_json::to_vec(&header)?;
        let header_len = (header_json.len() as u32).to_be_bytes();

        let mut dest_file = File::create(dest_path)?;
        dest_file.write_all(&header_len)?;
        dest_file.write_all(&header_json)?;
        dest_file.write_all(&ciphertext)?;
        dest_file.flush()?;

        Ok(())
    }

    /// Decrypt an offline passphrase-protected file (V2 format).
    pub fn decrypt_file(
        source_path: &Path,
        dest_path: &Path,
        passphrase: &SecretBuffer,
    ) -> Result<()> {
        let mut file = File::open(source_path)?;
        let header_json = Self::read_header_bytes(&mut file)?;

        let header: EncryptedFileHeader = serde_json::from_slice(&header_json)?;
        if header.magic != Self::MAGIC_V2 {
            return Err(anyhow!(
                "Invalid file format or corrupted Hecate guard header"
            ));
        }

        let salt = hex::decode(&header.salt_hex)?;
        let nonce = hex::decode(&header.nonce_hex)?;
        let mut ciphertext = Vec::new();
        file.read_to_end(&mut ciphertext)?;

        let dek = derive_key_argon2id(passphrase, &salt)?;
        let plaintext = decrypt_aes_gcm(&dek, &nonce, &ciphertext, Self::AAD_V2)?;

        let mut dest_file = File::create(dest_path)?;
        dest_file.write_all(plaintext.as_bytes())?;
        dest_file.flush()?;

        Ok(())
    }

    /// Encrypt a file with a random per-file DEK whose HSM-wrapped representation is stored in the V3 header.
    pub fn encrypt_file_hsm(
        source_path: &Path,
        dest_path: &Path,
        key_id: &str,
        kek_version: u32,
        dek: &SecretBuffer,
        wrapped_dek: &[u8],
        wrap_nonce: &[u8],
    ) -> Result<()> {
        let mut source_file = File::open(source_path)?;
        let mut plaintext = Vec::new();
        source_file.read_to_end(&mut plaintext)?;

        let (ciphertext, data_nonce) =
            encrypt_aes_gcm(dek, &SecretBuffer::from_slice(&plaintext), Self::AAD_V3)?;

        let header = EncryptedFileHeaderV3 {
            magic: Self::MAGIC_V3.to_string(),
            version: 3,
            key_id: key_id.to_string(),
            kek_version,
            wrapped_dek_hex: hex::encode(wrapped_dek),
            wrap_nonce_hex: hex::encode(wrap_nonce),
            data_nonce_hex: hex::encode(data_nonce),
        };

        let header_json = serde_json::to_vec(&header)?;
        let header_len = (header_json.len() as u32).to_be_bytes();

        let mut dest_file = File::create(dest_path)?;
        dest_file.write_all(&header_len)?;
        dest_file.write_all(&header_json)?;
        dest_file.write_all(&ciphertext)?;
        dest_file.flush()?;

        Ok(())
    }

    /// Decrypt a V3 HSM-backed envelope file using the unwrapped DEK.
    pub fn decrypt_file_hsm(
        source_path: &Path,
        dest_path: &Path,
        dek: &SecretBuffer,
    ) -> Result<()> {
        let mut file = File::open(source_path)?;
        let header_json = Self::read_header_bytes(&mut file)?;

        let header: EncryptedFileHeaderV3 = serde_json::from_slice(&header_json)?;
        if header.magic != Self::MAGIC_V3 {
            return Err(anyhow!(
                "Invalid V3 file format or corrupted Hecate guard header"
            ));
        }

        let data_nonce = hex::decode(&header.data_nonce_hex)?;
        let mut ciphertext = Vec::new();
        file.read_to_end(&mut ciphertext)?;

        let plaintext = decrypt_aes_gcm(dek, &data_nonce, &ciphertext, Self::AAD_V3)?;

        let mut dest_file = File::create(dest_path)?;
        dest_file.write_all(plaintext.as_bytes())?;
        dest_file.flush()?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hecate_crypto::{generate_key_256, unwrap_key, wrap_key};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_file_guard_encrypt_and_decrypt_cycle() -> Result<()> {
        let dir = tempdir()?;
        let src = dir.path().join("plaintext.txt");
        let enc = dir.path().join("ciphertext.enc");
        let restored = dir.path().join("restored.txt");

        let original_data = b"DatabaseCredentials,SecretKeys,API_TOKENS_2026";
        fs::write(&src, original_data)?;

        let passphrase = SecretBuffer::from_str("AgentGuardPassphrase123!");

        FileGuard::encrypt_file(&src, &enc, "kek-prod-db", &passphrase)?;
        assert!(enc.exists());
        assert!(!FileGuard::is_v3_file(&enc)?);

        FileGuard::decrypt_file(&enc, &restored, &passphrase)?;
        let decrypted_bytes = fs::read(&restored)?;
        assert_eq!(original_data.as_slice(), decrypted_bytes.as_slice());

        let wrong_passphrase = SecretBuffer::from_str("WrongPassphrase!");
        let wrong_dest = dir.path().join("wrong.txt");
        assert!(FileGuard::decrypt_file(&enc, &wrong_dest, &wrong_passphrase).is_err());

        let corrupt_file = dir.path().join("corrupt.enc");
        fs::write(&corrupt_file, b"NOT_A_VALID_HEADER")?;
        assert!(FileGuard::decrypt_file(&corrupt_file, &wrong_dest, &passphrase).is_err());

        Ok(())
    }

    #[test]
    fn test_file_guard_v3_hsm_envelope_cycle() -> Result<()> {
        let dir = tempdir()?;
        let src = dir.path().join("hsm_plain.csv");
        let enc = dir.path().join("hsm_cipher.enc");
        let restored = dir.path().join("hsm_restored.csv");
        let original = b"id,secret\n1,hsm-wrapped-dek-payload";
        fs::write(&src, original)?;

        let kek = generate_key_256();
        let dek = generate_key_256();
        let (wrapped_dek, wrap_nonce) = wrap_key(&kek, &dek)?;

        FileGuard::encrypt_file_hsm(&src, &enc, "key-hsm-01", 2, &dek, &wrapped_dek, &wrap_nonce)?;
        assert!(FileGuard::is_v3_file(&enc)?);

        let hdr = FileGuard::read_v3_header(&enc)?;
        assert_eq!(hdr.key_id, "key-hsm-01");
        assert_eq!(hdr.kek_version, 2);

        let unwrapped = unwrap_key(
            &kek,
            &hex::decode(&hdr.wrapped_dek_hex)?,
            &hex::decode(&hdr.wrap_nonce_hex)?,
        )?;
        FileGuard::decrypt_file_hsm(&enc, &restored, &unwrapped)?;
        assert_eq!(fs::read(&restored)?, original);
        Ok(())
    }

    #[test]
    fn test_oversized_header_length_rejected_without_oom() -> Result<()> {
        let dir = tempdir()?;
        let hostile = dir.path().join("hostile.enc");
        let out = dir.path().join("out.txt");
        // Claim a 1 GiB header length with only 8 bytes of payload
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(1024u32 * 1024 * 1024).to_be_bytes());
        bytes.extend_from_slice(b"junk");
        fs::write(&hostile, bytes)?;

        let err = FileGuard::decrypt_file(&hostile, &out, &SecretBuffer::from_str("pass"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid Hecate guard header length"));
        Ok(())
    }
}
