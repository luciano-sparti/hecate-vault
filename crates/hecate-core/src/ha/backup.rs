use crate::secrets::VaultDatabase;
use anyhow::{Context, Result, anyhow};
use hecate_crypto::{
    SecretBuffer, decrypt_aes_gcm, derive_key_argon2id, encrypt_aes_gcm, generate_salt,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const DEFAULT_BACKUP_PASSPHRASE: &str = "disaster_recovery_master_pass";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasterRecoveryArchive {
    pub version: String,
    pub created_at: String,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub encrypted_payload_hex: String,
    pub payload_sha256: String,
}

/// Complete Hecate Core Disaster Recovery snapshot bundling all persistent state files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullDrBundle {
    pub bundle_version: u32,
    pub vault_db: VaultDatabase,
    pub policies_json: Option<String>,
    pub agents_json: Option<String>,
    pub pki_json: Option<String>,
    pub signing_key_hex: Option<String>,
    pub audit_log: Option<String>,
}

/// Resolve DR backup passphrase from CLI flag, `HECATE_BACKUP_PASSPHRASE` env var, or fallback default.
pub fn resolve_backup_passphrase(cli_override: Option<&str>) -> SecretBuffer {
    let pass = cli_override
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("HECATE_BACKUP_PASSPHRASE").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_BACKUP_PASSPHRASE.to_string());
    SecretBuffer::from_str(&pass)
}

/// Create an encrypted Disaster Recovery archive containing raw payload bytes.
pub fn create_dr_backup(
    data_payload: &[u8],
    passphrase: &SecretBuffer,
) -> Result<(Vec<u8>, String)> {
    let salt = generate_salt();
    let key = derive_key_argon2id(passphrase, &salt)?;

    let mut hasher = Sha256::new();
    hasher.update(data_payload);
    let payload_sha256 = hex::encode(hasher.finalize());

    let (ciphertext, nonce) = encrypt_aes_gcm(
        &key,
        &SecretBuffer::from_slice(data_payload),
        b"HECATE_DR_BACKUP",
    )?;

    let archive = DisasterRecoveryArchive {
        version: "3.0.0".to_string(),
        created_at: jiff::Timestamp::now().to_string(),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        encrypted_payload_hex: hex::encode(ciphertext),
        payload_sha256: payload_sha256.clone(),
    };

    let serialized = serde_json::to_vec_pretty(&archive)?;
    Ok((serialized, payload_sha256))
}

/// Restore and decrypt raw payload bytes from a Disaster Recovery archive.
pub fn restore_dr_backup(archive_bytes: &[u8], passphrase: &SecretBuffer) -> Result<Vec<u8>> {
    let archive: DisasterRecoveryArchive = serde_json::from_slice(archive_bytes)
        .context("Invalid disaster recovery archive format")?;

    let salt = hex::decode(&archive.salt_hex)?;
    let nonce = hex::decode(&archive.nonce_hex)?;
    let ciphertext = hex::decode(&archive.encrypted_payload_hex)?;

    let key = derive_key_argon2id(passphrase, &salt)?;
    let decrypted = decrypt_aes_gcm(&key, &nonce, &ciphertext, b"HECATE_DR_BACKUP")?;

    let mut hasher = Sha256::new();
    hasher.update(decrypted.as_bytes());
    let recalculated_sha256 = hex::encode(hasher.finalize());

    if recalculated_sha256 != archive.payload_sha256 {
        return Err(anyhow!(
            "Disaster recovery archive integrity verification failed"
        ));
    }

    Ok(decrypted.as_bytes().to_vec())
}

fn read_optional_string(path: &Path) -> Result<Option<String>> {
    if path.exists() {
        Ok(Some(fs::read_to_string(path)?))
    } else {
        Ok(None)
    }
}

/// Bundle the entire Core directory (vault DB + encrypted HSM state, policies, agents, PKI, signing key, audit ledger)
/// into an encrypted `.hct` DR archive.
pub fn create_full_dr_backup(
    base_dir: &Path,
    vault_db: &VaultDatabase,
    passphrase: &SecretBuffer,
) -> Result<(Vec<u8>, String)> {
    let bundle = FullDrBundle {
        bundle_version: 1,
        vault_db: vault_db.clone(),
        policies_json: read_optional_string(&base_dir.join("policies.json"))?,
        agents_json: read_optional_string(&base_dir.join("agents.json"))?,
        pki_json: read_optional_string(&base_dir.join("pki.json"))?,
        signing_key_hex: read_optional_string(&base_dir.join("signing_key.hex"))?,
        audit_log: read_optional_string(&base_dir.join("audit.log"))?,
    };
    let payload = serde_json::to_vec(&bundle)?;
    create_dr_backup(&payload, passphrase)
}

/// Restore a complete DR archive (or legacy vault-DB-only archive) into `target_dir`.
pub fn restore_full_dr_backup(
    archive_bytes: &[u8],
    passphrase: &SecretBuffer,
    target_dir: &Path,
) -> Result<VaultDatabase> {
    let decrypted = restore_dr_backup(archive_bytes, passphrase)?;
    fs::create_dir_all(target_dir)?;

    if let Ok(bundle) = serde_json::from_slice::<FullDrBundle>(&decrypted) {
        if let Some(policies) = bundle.policies_json {
            fs::write(target_dir.join("policies.json"), policies)?;
        }
        if let Some(agents) = bundle.agents_json {
            fs::write(target_dir.join("agents.json"), agents)?;
        }
        if let Some(pki) = bundle.pki_json {
            fs::write(target_dir.join("pki.json"), pki)?;
        }
        if let Some(signing_key) = bundle.signing_key_hex {
            fs::write(target_dir.join("signing_key.hex"), signing_key)?;
        }
        if let Some(audit) = bundle.audit_log {
            fs::write(target_dir.join("audit.log"), audit)?;
        }
        return Ok(bundle.vault_db);
    }

    // Legacy v0.3.x archive containing raw VaultDatabase JSON.
    let db: VaultDatabase = serde_json::from_slice(&decrypted)
        .context("Failed to parse Disaster Recovery payload as FullDrBundle or VaultDatabase")?;
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_dr_backup_create_and_restore_cycle() -> Result<()> {
        let payload = b"VaultState: Keys=5, Policies=3, Agents=2, LedgerHeight=100";
        let passphrase = SecretBuffer::from_str("CorrectDisasterRecoveryPassphrase2026!");

        // 1. Create backup
        let (archive_bytes, sha256_hash) = create_dr_backup(payload, &passphrase)?;
        assert!(!archive_bytes.is_empty());
        assert_eq!(sha256_hash.len(), 64);

        // 2. Restore with correct passphrase
        let restored = restore_dr_backup(&archive_bytes, &passphrase)?;
        assert_eq!(payload.as_slice(), restored.as_slice());

        // 3. Restore with wrong passphrase must fail
        let wrong_pass = SecretBuffer::from_str("WrongPassphrase!");
        assert!(restore_dr_backup(&archive_bytes, &wrong_pass).is_err());

        // 4. Tampered archive integrity failure
        let mut archive: DisasterRecoveryArchive = serde_json::from_slice(&archive_bytes)?;
        archive.payload_sha256 =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        let tampered_bytes = serde_json::to_vec(&archive)?;
        assert!(restore_dr_backup(&tampered_bytes, &passphrase).is_err());

        Ok(())
    }

    #[test]
    fn test_full_dr_bundle_roundtrip() -> Result<()> {
        let src_dir = tempdir()?;
        let dst_dir = tempdir()?;

        let db =
            VaultDatabase::with_quorum("prod", hex::encode(generate_salt()), "tpm2".into(), 5, 3);
        fs::write(
            src_dir.path().join("policies.json"),
            r#"{"policies":{},"sequence_number":3}"#,
        )?;
        fs::write(
            src_dir.path().join("agents.json"),
            r#"{"tokens":{},"agents":{}}"#,
        )?;
        fs::write(
            src_dir.path().join("pki.json"),
            r#"{"ca_cert_pem":"CA","ca_key_pem":"KEY"}"#,
        )?;
        fs::write(src_dir.path().join("signing_key.hex"), "deadbeef")?;
        fs::write(src_dir.path().join("audit.log"), "{\"index\":1}\n")?;

        let pass = SecretBuffer::from_str("SuperStrongBackupPassphrase!");
        let (archive, sha) = create_full_dr_backup(src_dir.path(), &db, &pass)?;
        assert_eq!(sha.len(), 64);

        let restored_db = restore_full_dr_backup(&archive, &pass, dst_dir.path())?;
        assert_eq!(restored_db.vault_name, "prod");
        assert_eq!(restored_db.shamir_shares, 5);
        assert_eq!(restored_db.shamir_threshold, 3);
        assert_eq!(
            fs::read_to_string(dst_dir.path().join("signing_key.hex"))?,
            "deadbeef"
        );
        assert!(dst_dir.path().join("policies.json").exists());
        assert!(dst_dir.path().join("agents.json").exists());
        assert!(dst_dir.path().join("pki.json").exists());
        assert!(dst_dir.path().join("audit.log").exists());

        Ok(())
    }
}
