# 🔐 `hecate-crypto`

> **Cryptographic Core, Software HSM State Machine, and Envelope Encryption Engine for Hecate Vault.**

[![Crates.io](https://img.shields.io/crates/v/hecate-crypto.svg?logo=rust)](https://crates.io/crates/hecate-crypto)
[![Docs.rs](https://docs.rs/hecate-crypto/badge.svg)](https://docs.rs/hecate-crypto)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/luciano-sparti/hecate-vault)

`hecate-crypto` is the high-assurance cryptographic foundation powering [Hecate Vault](https://github.com/luciano-sparti/hecate-vault). It provides memory-locked key buffers, Shamir $(k, n)$ secret sharing, multi-version envelope key wrapping, multi-algorithm AEAD/MAC operations, and an isolated Software HSM engine.

---

## ✨ Features

- **3-Tier Envelope Encryption**: Master Key (MK) $\to$ Key Encryption Key (KEK) $\to$ Data Encryption Key (DEK) hierarchy using **AES-256-GCM**, **ChaCha20-Poly1305**, and **HMAC-SHA256**.
- **Multi-Version Software HSM (`SoftwareHsm`)**: Opaque key handles, non-exportable KEKs, historical version retention on rotation, in-HSM `rewrap_key` / `reencrypt`, and strict key lifecycle transitions (`Active` $\to$ `Deactivated` $\to$ `Compromised` / `Destroyed`).
- **$M$-of-$N$ Shamir Multi-Party Custody**: Secret sharing over $GF(2^8)$ with irreducible polynomial $x^8 + x^4 + x^3 + x^2 + 1$ (`0x11D`).
- **Memory Pinning & Instant Zeroization**: `SecretBuffer` pinned via POSIX `mlock` (preventing paging to swap) with `ZeroizeOnDrop`.
- **Argon2id Key Derivation**: High-memory and iteration cost parameters for Master Key passphrase hashing.
- **Asymmetric Governance**: **Ed25519** signature generation and verification for tamper-evident policy envelopes.

---

## 📦 Installation

Add `hecate-crypto` to your `Cargo.toml`:

```toml
[dependencies]
hecate-crypto = "0.4.0"
```

---

## 🚀 Quick Example

```rust
use hecate_crypto::{KeyType, SecretBuffer, SoftwareHsm, generate_key_256, split_secret};
use std::collections::HashMap;

fn main() -> anyhow::Result<()> {
    // 1. Initialize Software HSM with a 256-bit Master Key
    let mut hsm = SoftwareHsm::new();
    let master_key = generate_key_256();
    hsm.init(master_key.clone())?;

    // 2. Generate and rotate a Key Encryption Key (retaining v1 for decrypt/unwrap)
    let kek = hsm.generate_key("database-kek", KeyType::Aes256Gcm, HashMap::new())?;
    let raw_dek = generate_key_256();
    let (wrapped_v1, nonce_v1, ver) = hsm.wrap_key(&kek.key_id, &raw_dek)?;
    assert_eq!(ver, 1);

    hsm.rotate_key(&kek.key_id)?;
    // Re-wrap v1 DEK under v2 without exposing plaintext outside the HSM
    let (_wrapped_v2, _nonce_v2, new_ver) =
        hsm.rewrap_key(&kek.key_id, &wrapped_v1, &nonce_v1, Some(1))?;
    assert_eq!(new_ver, 2);

    // 3. Split Master Key into 3-of-5 Shamir recovery shares
    let shares = split_secret(&master_key, 3, 5)?;
    assert_eq!(shares.len(), 5);

    Ok(())
}
```

---

## 🔗 Links

- **Main Repository**: [github.com/luciano-sparti/hecate-vault](https://github.com/luciano-sparti/hecate-vault)
- **Documentation**: [docs.rs/hecate-crypto](https://docs.rs/hecate-crypto)
- **Report Issues**: [github.com/luciano-sparti/hecate-vault/issues](https://github.com/luciano-sparti/hecate-vault/issues)
