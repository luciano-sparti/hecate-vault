pub mod buffer;
pub mod envelope;
pub mod hsm;
pub mod kdf;
pub mod shamir;
pub mod signing;
pub mod tpm;

pub use buffer::SecretBuffer;
pub use envelope::{
    EncryptedEnvelope, decrypt_aes_gcm, decrypt_chacha20_poly1305, encrypt_aes_gcm,
    encrypt_chacha20_poly1305, generate_key_256, generate_nonce_96, hmac_sha256, unwrap_key,
    verify_hmac_sha256, wrap_key,
};
pub use hsm::{HsmKeyMetadata, KeyState, KeyType, SoftwareHsm};
pub use kdf::{derive_key_argon2id, generate_salt};
pub use shamir::{ShamirShare, combine_shares, split_secret};
pub use signing::{PolicySigner, verify_signature, verify_signature_hex};
pub use tpm::{RootTrustProvider, detect_root_trust};
