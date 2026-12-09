#![no_main]

use hecate_crypto::{
    buffer::SecretBuffer,
    envelope::decrypt_aes_gcm,
    shamir::ShamirShare,
    signing::verify_signature,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = ShamirShare::from_formatted_string(s);
    }

    if data.len() >= 96 {
        let (pubkey, rest) = data.split_at(32);
        let (sig, msg) = rest.split_at(64);
        let _ = verify_signature(pubkey, msg, sig);
    }

    if data.len() >= 44 {
        let (key_bytes, rest) = data.split_at(32);
        let (nonce, ciphertext) = rest.split_at(12);
        let key = SecretBuffer::from_slice(key_bytes);
        let _ = decrypt_aes_gcm(&key, nonce, ciphertext, None);
    }
});
