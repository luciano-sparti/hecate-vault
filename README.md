```
██╗  ██╗███████╗ ██████╗ █████╗ ████████╗███████╗   ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗
██║  ██║██╔════╝██╔════╝██╔══██╗╚══██╔══╝██╔════╝   ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝
███████║█████╗  ██║     ███████║   ██║   █████╗     ██║   ██║███████║██║   ██║██║     ██║   
██╔══██║██╔══╝  ██║     ██╔══██║   ██║   ██╔══╝     ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║   
██║  ██║███████╗╚██████╗██║  ██║   ██║   ███████╗    ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║   
╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚══════╝     ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝   
```

<div align="center">

### Enterprise Software HSM, Asymmetric Policy Governance, Transparent File Guard, and Tamper-Evident Security Vault in Rust.

[![Crates.io](https://img.shields.io/crates/v/hecate-core.svg?logo=rust)](https://crates.io/crates/hecate-core)
[![Docs.rs](https://docs.rs/hecate-core/badge.svg)](https://docs.rs/hecate-core)
[![CI](https://github.com/luciano-sparti/hecate-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/luciano-sparti/hecate-vault/actions)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/luciano-sparti/hecate-vault/badge)](https://scorecard.dev/viewer/?uri=github.com/luciano-sparti/hecate-vault)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17871/badge)](https://www.bestpractices.dev/projects/17871)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Rust: 2024 Edition](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Built with Ratatui](https://img.shields.io/badge/TUI-Ratatui%200.30-green.svg)](https://ratatui.rs)
[![gRPC: Tonic & Prost](https://img.shields.io/badge/gRPC-Tonic%200.14-purple.svg)](https://github.com/hyperium/tonic)
[![Crypto: AES--256--GCM | ChaCha20 | HMAC](https://img.shields.io/badge/Crypto-AES--256--GCM%20%7C%20ChaCha20%20%7C%20Ed25519-red.svg)](crates/hecate-crypto)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-lightgrey.svg?logo=linux)](https://kernel.org)
[![Support: Ko-fi](https://img.shields.io/badge/Support-Ko--fi-F16061?logo=ko-fi&logoColor=white)](https://ko-fi.com/lucianosp)

<br/>

```
┌─ [🛡️ HECATE VAULT] ───────────┬─ [Overview: Executive Posture Dashboard] ──────────────────────┐
│                               │                                                                │
│  [1] 📊 Overview              │  ┌─ HSM Root of Trust ──┐ ┌─ Key Inventory ──┐ ┌─ Agent Nodes ─┐  │
│  [2] 🛡️ Agents & Clients      │  │ State: ACTIVE 🟢     │ │ Managed KEKs: 2  │ │ Enrolled: 1   │  │
│  [3] 🔑 Key Management        │  │ Provider: TPM2-SEAL  │ │ Total Ver:   3   │ │ Compliant: 1  │  │
│  [4] 📁 Guard Points          │  └──────────────────────┘ └──────────────────┘ └───────────────┘  │
│  [5] 📜 Audit Ledger          │                                                                │
│  [6] 🛟 Disaster Recovery     │  ┌─ Active Guard Points ─────────────────────────────────────┐  │
│                               │  │ • gp-prod-db → /data/secure_mount [AES-256-GCM] (deny_root) │  │
│ ───────────────────────────── │  └───────────────────────────────────────────────────────────┘  │
│  System Telemetry:            │                                                                │
│  • Memory: mlock [ON]         │  ┌─ Live Audit Activity Stream ──────────────────────────────┐  │
│  • Chain Proof: VALID ✓       │  │ [12:30:05] admin     ROTATE_KEY     Key: key-c2d08db (v2) │  │
│  • gRPC: 127.0.0.1:50051      │  │ [12:30:15] agent-01  ENROLL_AGENT   Node: node-prod-01    │  │
│                               │  └───────────────────────────────────────────────────────────┘  │
├───────────────────────────────┴────────────────────────────────────────────────────────────────┤
│ [1-6/Tab] Switch Tabs │ [↑/↓/j/k] Navigate │ [n] New │ [r] Rotate/Revoke │ [?] Help │ [q] Quit │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
```

<br/>

[Overview](#-overview) • [Why Hecate Vault](#-why-hecate-vault) • [Architecture](#-technical-architecture) • [Features](#-key-features) • [Interactive TUI](#-interactive-terminal-ui) • [Quick Start](#-quick-start--demo) • [CLI Reference](#-cli-command-reference) • [Threat Model](#-threat-model--security-boundary) • [Soft-HSM vs Physical HSM](#-software-hsm-vs-physical-hardware-hsm-an-objective-assessment)

</div>

---

## 🏛️ Overview

**Hecate Vault** is a high-assurance, defense-in-depth **Software Hardware Security Module (Soft-HSM)**, Key Management Server, and Transparent Data Encryption (TDE) agent ecosystem inspired by enterprise security appliances like Thales CipherTrust and HashiCorp Vault.

Built from the ground up in Rust (2024 Edition), Hecate Vault enforces a strict separation of concerns between two independent subsystems:

1. **`hecate-core` (Software HSM & Management Plane)**: An isolated cryptographic authority managing Master Keys (MK), Key Encryption Keys (KEK), dynamic policy distribution, internal X.509 PKI, Shamir $(k, n)$ disaster recovery custody, and a tamper-evident SHA-256 hash-chained audit ledger.
2. **`hecate-agent` (Endpoint Enforcement Daemon)**: A lightweight client daemon running on protected nodes that establishes mutual TLS (mTLS), synchronizes policies verified via asymmetric **Ed25519** signatures, and enforces transparent file-level envelope encryption with strict process access controls (`deny_root_unauthorized`, UID/GID matching, and binary digest validation).

---

## 💡 Why Hecate Vault?

| Capability | Hecate Vault | HashiCorp Vault | Thales CipherTrust | Linux dm-crypt / LUKS |
| :--- | :--- | :--- | :--- | :--- |
| **Form Factor** | **Software HSM & Agent** (Zero-vendor lock-in) | Secret Store Server | Proprietary Hardware Appliance | Block Device Kernel Layer |
| **Endpoint Guard Points** | **Transparent File-Level Access Guard** | Key storage only (requires app SDK) | Transparent Encryption Agent (CTE) | Full-disk only (no user/process ACLs) |
| **Memory Isolation** | **Page-Locked (`mlock`) + `ZeroizeOnDrop`** | Best-effort swap disable | Hardware Secure Enclave | Kernel keyring buffer |
| **Policy Integrity** | **Asymmetric Ed25519 Signed Envelopes** | Centralized API RBAC | Proprietary HSM Signatures | File permissions (DAC/POSIX) |
| **Disaster Recovery** | **Shamir $(k, n)$ Quorum over $GF(2^8)$** | Raft snapshot + Shamir unseal | Hardware backup tokens | Manual LUKS header backup |
| **Operator UX** | **Interactive Ratatui TUI + CLI + gRPC** | Web UI + CLI + HTTP API | Enterprise Web Console | Command-line utilities |

---

## 🏗️ Technical Architecture

Hecate Vault is partitioned into four modular, decoupled workspace crates:

```mermaid
flowchart TD
    subgraph CryptoLayer ["📦 crates/hecate-crypto"]
        MK["Master Key (MK)"]
        HSM["Software HSM State Machine"]
        BUF["Page-Locked Memory (mlock + ZeroizeOnDrop)"]
        SHAMIR["Shamir (k, n) Quorum (GF(2^8) Poly 0x11D)"]
        SIGN["Ed25519 Policy Signer / Verifier"]
        ENV["AES-256-GCM / ChaCha20 Envelope Engine"]
    end

    subgraph ProtoLayer ["📦 crates/hecate-protocol"]
        PROTOS["gRPC & Protocol Buffers (hsm.proto, policy.proto, agent.proto, admin.proto)"]
    end

    subgraph CoreLayer ["📦 crates/hecate-core (Control Plane)"]
        TUI["Interactive Ratatui TUI"]
        CLI_CORE["hecate-core CLI"]
        GRPC_SRV["Tonic gRPC + mTLS Server"]
        VAULT_DB["Atomic Vault Database (fd-lock)"]
        PKI["Internal PKI (90-day X.509 Client Certs)"]
        POLICY_STORE["Policy Store (Monotonic Counters)"]
        AUDIT_LEDGER["SHA-256 Hash-Chained Audit Ledger"]
        DR_BACKUP["Disaster Recovery Archive (.hct)"]
    end

    subgraph AgentLayer ["📦 crates/hecate-agent (Data Plane)"]
        CLI_AGENT["hecate-agent Daemon"]
        MTLS_CLIENT["Tonic mTLS Client"]
        SYNC_ENGINE["Policy Synchronizer (Ed25519 Verified)"]
        AUTH_GATE["Process Context Authorizer (deny_root, UID, SHA256)"]
        KEY_CACHE["Volatile Memory-Locked DEK Cache"]
        FILE_GUARD["Transparent File Envelope Guard"]
    end

    CryptoLayer --> CoreLayer
    CryptoLayer --> AgentLayer
    ProtoLayer --> CoreLayer
    ProtoLayer --> AgentLayer
    CoreLayer <== "gRPC over mTLS / OTET Token" ==> AgentLayer
```

---

## ✨ Key Features

### 🔐 Software HSM & 3-Tier Envelope Encryption
- **Memory-Locked Key Isolation**: Sensitive cryptographic keys are housed in `SecretBuffer` containers backed by POSIX `mlock` to prevent swap dumping and guaranteed memory erasure via `zeroize::ZeroizeOnDrop`.
- **3-Tier Hierarchy & Multi-Algorithm Support**: Master Key (Tier 1) $\longrightarrow$ Key Encryption Keys / KEKs (Tier 2) $\longrightarrow$ Data Encryption Keys / DEKs (Tier 3), supporting **AES-256-GCM**, **ChaCha20-Poly1305**, and **HMAC-SHA256** keys.
- **Multi-Version Key Retention & Lifecycle Governance**: Rotating a key generates a new active version while retaining historical versions (`BTreeMap<u32, SecretBuffer>`) for decrypt/unwrap/verify and in-HSM `rewrap_key` / `reencrypt`. Keys support full lifecycle transitions (`Active` $\to$ `Deactivated` $\to$ `Compromised` / `Destroyed`).

### 🛡️ Shamir $(k, n)$ Threshold Secret Sharing Custody
- **Bare-Metal Quorum Reconstruction**: Master Keys can be divided into $n$ custody shares with a configurable threshold $k$ (e.g. 3-of-5 quorum) over $GF(2^8)$ utilizing the primitive polynomial $x^8 + x^4 + x^3 + x^2 + 1$ (`0x11D`).
- **Standard Share Serialization**: Shares formatted as human-verifiable `HCT-SHR-<threshold>-<total>-<index>-<hex_data>` tokens.

### 📜 Tamper-Evident SHA-256 Hash-Chained Audit Ledger
- **Cryptographic Audit Proof**: Every HSM action, key generation, policy mutation, and agent enrollment is recorded into a persistent ledger where entry hash $H_i = \text{SHA256}(i \parallel t_i \parallel \text{action} \parallel \text{actor} \parallel \text{details} \parallel H_{i-1})$.
- **Instant Chain Verification**: Any out-of-band byte alteration in the audit log breaks the cryptographic chain and triggers instant visual tamper alerts.

### 📁 Transparent Guard Points & Root Containment
- **Granular Access Control Policies**: Guard points bind target mount points to backing ciphertext stores under fine-grained privilege matrices (`Read`, `Write`, `List`, `KeyRotation`, `Chown`, `AuditOnly`) with strict UID/GID and binary executable SHA-256 validation.
- **Root Containment Gate (`deny_root_unauthorized`)**: Rejects unauthorized access attempts even from UID 0 (`root`), mitigating rogue superuser compromise on protected nodes.
- **Bi-directional gRPC Streaming Policy Synchronization & mTLS**: Core supports TLS (`--tls`) and mutual TLS (`--mtls`) with Internal CA server certificates and agent-generated CSR enrollment (agent private keys never leave the node). Agents subscribe to `StreamPolicies` for real-time push distribution of signed policies and instant revocation broadcasts.
- **HSM-Backed File Envelopes (`HECATE_GUARD_V3`)**: `hecate-agent protect --use-core` wraps a random per-file DEK with a Core HSM KEK (surviving KEK rotations via pinned `kek_version`), alongside offline passphrase mode (`HECATE_GUARD_V2`).
- **Asymmetric Signature Verification**: Agent synchronizes policies from Core with asymmetric **Ed25519** signatures and monotonic sequence numbers to thwart policy spoofing and replay attacks.

### 📊 Observability, Metrics & Telemetry
- **Prometheus Telemetry Exporter**: Lightweight embedded HTTP server (`/metrics` or `hecate-core metrics`) serving live Prometheus counters and gauges for HSM crypto operations, agent heartbeats, active policies, and hash-chain block length.
- **Shell Autocompletions**: Built-in completion script generation for `bash`, `zsh`, `fish`, and `powershell` via `hecate-core completions <shell>`.

### 🛟 Disaster Recovery & Encrypted Snapshots
- **Complete Encrypted Backup Archive (`.hct`)**: Single-file encrypted bundle containing the full Core state (`vault.json` + encrypted HSM key rings, `policies.json`, `agents.json`, `pki.json`, `signing_key.hex`, and `audit.log`) sealed with Argon2id KDF and AES-256-GCM using operator-provided passphrases (`--passphrase` / `HECATE_BACKUP_PASSPHRASE`).
- **Shamir Quorum Recovery CLI**: Verify individual recovery shares (`hecate-core recovery verify-share`) and reconstruct or re-key the Master Key from any $k$-of-$n$ shares (`hecate-core recovery reconstruct --shares ... --new-passphrase ...`).

---

## 🖥️ Interactive Terminal UI

Hecate Vault includes a modern, high-performance Terminal User Interface built with **Ratatui 0.30** and **Crossterm**:

```bash
# Launch interactive TUI
hecate-tui

# Or launch via hecate-core subcommand
hecate-core tui

# Point to custom data directory
hecate-tui --data-dir ~/.hecate
```

### TUI Capabilities & Shortcuts

- **[1] 📊 Overview**: Executive posture dashboard with live KPI cards, Root of Trust badge, and live activity stream.
- **[2] 🛡️ Agents & Clients**: Interactive client table with split compliance details drawer, `[n]` Generate OTET Token modal, and `[r]` Certificate Revocation.
- **[3] 🔑 Key Management**: HSM KEK inventory, version histories, cryptographic algorithms, `[n]` Create Key Wizard, and `[r]` Version Rotation.
- **[4] 📁 Guard Points**: Policies table, mount inspection, root-containment toggles, and access rules breakdown (`[n]` Policy Wizard, `[a]` Add Rule).
- **[5] 📜 Audit Ledger**: Live SHA-256 hash-chain viewer, `[v]` Re-verify Chain Proof, and `[Enter]` JSON Entry Inspector.
- **[6] 🛟 Disaster Recovery**: Shamir $(k, n)$ custody configuration and `[b]` One-Click DR Backup Creation.

| Shortcut | Description |
| :--- | :--- |
| `[1]` – `[6]` | Switch directly to the corresponding sidebar section |
| `[Tab]` | Toggle focus between Sidebar and Main Content / Next input field |
| `[↑/↓/j/k]` | Navigate tables and selectable rows |
| `[n]` | Create New Item (Key, Policy, Agent Token) |
| `[r]` | Rotate selected KEK / Revoke selected Agent |
| `[a]` | Add Rule to selected Guard Point policy |
| `[v]` | Re-calculate and verify full SHA-256 audit ledger hash chain |
| `[b]` | Create encrypted Disaster Recovery archive (`.hct`) |
| `[?]` | Toggle keyboard shortcuts help overlay |
| `[Esc]` | Close active modal dialog |
| `[q]` / `[Ctrl+C]` | Gracefully quit and restore terminal state |

---

## 🚀 Quick Start & Demo

### 1. Installation via Cargo

Install pre-packaged CLI binaries directly from [crates.io](https://crates.io):

```bash
# Install Software HSM & Management Plane CLI + TUI
cargo install hecate-core

# Install Endpoint Guard Point Agent Daemon
cargo install hecate-agent
```

### 2. Run the Turnkey Automated Demo

The repository includes a self-contained demonstration script that builds all crates, initializes the Soft-HSM with 3-of-5 Shamir custody, creates and rotates KEKs, spins up the gRPC server, enrolls an agent via OTET, synchronizes policies, executes file encryption/decryption at a Guard Point, verifies compliance telemetry, tests the audit hash chain, and executes a full DR backup/restore:

```bash
chmod +x ./demo.sh
./demo.sh
```

### 3. Manual CLI Walkthrough

> [!TIP]
> If developing directly from git source without installing binaries, you can prefix commands with `cargo run --bin <crate> -- ...`.

#### Step A: Initialize Core HSM
```bash
# Initialize Core with 3-of-5 Shamir Master Key shares
hecate-core init --shares 5 --threshold 3 --passphrase "admin_master_pass"
```

#### Step B: Create and Rotate KEKs
```bash
# Generate a primary KEK
hecate-core key create --alias prod-db-kek --key-type aes256gcm

# Rotate KEK to Version 2
hecate-core key rotate --id <KEY_ID>
```

#### Step C: Configure Guard Point Policy
```bash
hecate-core policy add \
  --id gp-prod-db \
  --name "Production Database Guard" \
  --target-path /tmp/secure_mount \
  --backing-path /tmp/backing_store \
  --key-id <KEY_ID> \
  --deny-root \
  --uids 1000
```

#### Step D: Launch Core Daemon & Generate Agent Token
```bash
# Start Management Server in background
hecate-core server --listen 127.0.0.1:50051 &

# Mint an enrollment token (valid for 1 hour)
hecate-core agent token --hostname node-prod-01 --validity-seconds 3600
```

#### Step E: Enroll Agent & Protect Files
```bash
# Enroll agent node with core
hecate-agent enroll --token <OTET_TOKEN> --core http://127.0.0.1:50051

# Protect a plaintext file into a Hecate Guarded envelope
hecate-agent protect --source data.csv --dest data.csv.enc --key-id <KEY_ID> --passphrase "vault_secret"

# Decrypt verified ciphertext envelope
hecate-agent unprotect --source data.csv.enc --dest restored.csv --passphrase "vault_secret"

# Execute a command within authorized Guard Point policy path context
hecate-agent exec --path /tmp/secure_mount /usr/bin/cat /tmp/secure_mount/data.csv
```

---

## 📖 CLI Command Reference

### `hecate-core` — Software HSM & Management Plane

`hecate-core` controls Master Key lifecycle, HSM cryptographic operations, agent registrations, policy distribution, and audit verification.

```
Usage: hecate-core [OPTIONS] <COMMAND>

Commands:
  init        Initialize the Software HSM Master Key and Vault Storage
  server      Start the Core gRPC + mTLS Management Server
  tui         Launch the Interactive Terminal User Interface (TUI)
  key         Key management operations (create, rotate, info, deactivate, compromise, destroy, list)
  policy      Guard point policy operations (add, add-rule, remove, list)
  agent       Agent registration and monitoring operations (token, list, revoke)
  compliance  Compliance monitoring dashboard
  audit       Audit ledger verification and log inspection (--actor, --action, --json)
  backup      Disaster Recovery Backup and Restoration (create, restore)
  recovery    Shamir secret sharing quorum verification and Master Key reconstruction
  metrics     Export Prometheus metrics on stdout or an HTTP endpoint
  completions Generate shell auto-completion scripts (bash, zsh, fish, powershell)
  help        Print this message or the help of the given subcommand(s)

Options:
  -d, --data-dir <DATA_DIR>                Storage directory [default: ~/.hecate]
      --master-passphrase <PASSPHRASE>     Master Key passphrase [env: HECATE_MASTER_PASSPHRASE]
  -h, --help                               Print help
  -V, --version                            Print version
```

#### Subcommand Details:
- **`hecate-core init`**:
  - `-s, --shares <N>`: Total Shamir Master Key shares to create [default: `1`; use e.g. `5` for quorum]
  - `-t, --threshold <K>`: Minimum threshold shares required to unseal [default: `1`; use e.g. `3` for 3-of-5]
  - `-p, --passphrase <PASS>`: Master Key derivation passphrase
- **`hecate-core server`**:
  - `-l, --listen <ADDR>`: gRPC bind host and port [default: `127.0.0.1:50051`]
  - `--metrics-addr <ADDR>`: Prometheus `/metrics` HTTP listen address [default: `127.0.0.1:9090`]
  - `--tls` / `--mtls`: Enable server TLS or mutual TLS using the Internal Root CA (`--tls-san <HOST>` for extra SANs)
- **`hecate-core tui`**: Launch interactive Ratatui dashboard.
- **`hecate-core key`**:
  - `create -a, --alias <ALIAS> [-t, --key-type <aes256gcm|chacha20poly1305|hmacsha256>]`: Generate a new key in the HSM.
  - `rotate -i, --id <KEY_ID>`: Rotate an existing key to a new active version (retaining prior versions for decrypt/unwrap/verify).
  - `info -i, --id <KEY_ID>`: Show detailed metadata and retained versions for a key.
  - `deactivate` / `compromise` / `destroy -i, --id <KEY_ID>`: Transition key lifecycle state or wipe all key material.
  - `list`: Display all managed HSM keys, algorithms, versions, and states.
- **`hecate-core policy`**:
  - `add --id <ID> --name <NAME> --target-path <PATH> --backing-path <PATH> --key-id <ID> [--deny-root] [--uids <UID1,UID2>] [--binary-hashes <SHA256,...>]`: Add or update a Guard Point policy.
  - `add-rule --policy-id <ID> --rule-id <RID> --subject-type <uid|gid|user|binary_hash> --identifier <VAL> [--action <ACTION>] [--deny]`: Append a granular rule to an existing policy.
  - `remove -i, --id <ID>`: Delete a Guard Point policy.
  - `list`: List all active Guard Point policies and assigned key IDs.
- **`hecate-core agent`**:
  - `token --hostname <HOST> [-v, --validity-seconds <SECS>]`: Mint a One-Time Enrollment Token (OTET).
  - `list`: Show all enrolled agent nodes, certificate expiration, and compliance status.
  - `revoke -i, --id <AGENT_ID> -r, --reason <REASON>`: Instantly revoke an agent node's access and push revocation over active streams.
- **`hecate-core compliance`**: Inspect cluster-wide compliance status and posture telemetry.
- **`hecate-core audit`**: Re-verify full SHA-256 hash chain proof and filter entries with `--actor`, `--action`, and `--json`.
- **`hecate-core backup`**:
  - `create -o, --out <FILE.hct> [-p, --passphrase <PASS>]`: Create a full encrypted Disaster Recovery archive (`HECATE_BACKUP_PASSPHRASE`).
  - `restore -f, --file <FILE.hct> [-p, --passphrase <PASS>]`: Restore complete Core state from an encrypted DR archive.
- **`hecate-core recovery`**:
  - `verify-share -s, --share <HCT-SHR-...>`: Validate syntax and quorum metadata of a Shamir share.
  - `reconstruct -s, --shares <S1,S2,...> [--new-passphrase <PASS>]`: Reconstruct the Master Key from $k$-of-$n$ shares, verify HSM unlock, and optionally re-key the vault.
- **`hecate-core metrics`**:
  - `-l, --listen <ADDR>`: Optional HTTP listen address for Prometheus metrics scraping (prints once to stdout when omitted).
- **`hecate-core completions <SHELL>`**:
  - Generate shell completions for `bash`, `zsh`, `fish`, or `powershell`.

---

### `hecate-agent` — Endpoint Guard Point Daemon

`hecate-agent` runs on protected hosts to enforce local Guard Point path encryption, process authorization, and periodic policy synchronization.

```
Usage: hecate-agent [OPTIONS] <COMMAND>

Commands:
  enroll       Enroll the Agent with a Hecate Core cluster using an OTET + local CSR
  run          Run the Agent daemon loop (real-time StreamPolicies push, heartbeat, compliance)
  status       Show local Agent status, active Guard Points, and compliance health
  protect      Encrypt a file into a Hecate Guarded envelope (V2 passphrase or V3 Core HSM)
  unprotect    Decrypt a Hecate Guarded envelope file (auto-detects V3 vs V2)
  exec         Execute a command within an authorized Guard Point access context
  completions  Generate shell auto-completion scripts (bash, zsh, fish, powershell)
  help         Print this message or the help of the given subcommand(s)

Options:
  --config-dir <CONFIG_DIR>  Agent configuration directory [default: ~/.hecate-agent]
  -h, --help                 Print help
  -V, --version              Print version
```

#### Subcommand Details:
- **`hecate-agent enroll`**:
  - `-c, --core <URL>`: Hecate Core gRPC endpoint URL (`http://...` or `https://...`)
  - `-t, --token <OTET_TOKEN>`: One-Time Enrollment Token generated by `hecate-core agent token`
  - `--ca-cert <PATH>`: Optional Core Root CA PEM path (for `https://` TLS enrollment)
- **`hecate-agent run`**:
  - Runs in foreground/systemd service; subscribes to `StreamPolicies` for real-time push policy updates & revocations (pass `--once` for a single sync + compliance cycle).
- **`hecate-agent status`**:
  - Displays agent ID, enrolled core endpoint, CSR mTLS key state, certificate validity, and locally cached Guard Point rules.
- **`hecate-agent protect`**:
  - `-s, --source <PATH>`: Source plaintext file to encrypt.
  - `-d, --dest <PATH>`: Destination ciphertext envelope file.
  - `-k, --key-id <KEY_ID>`: KEK identifier to bind.
  - `--use-core`: Wrap a fresh per-file random DEK via the enrolled Core HSM (`HECATE_GUARD_V3`).
  - `-p, --passphrase <PASS>`: Optional offline encryption passphrase (`HECATE_GUARD_V2`).
- **`hecate-agent unprotect`**:
  - `-s, --source <PATH>`: Source ciphertext envelope file to decrypt (auto-detects `V3` HSM vs `V2` passphrase).
  - `-d, --dest <PATH>`: Destination plaintext output file.
  - `--use-core`: Explicitly unwrap `V3` DEK via Core HSM.
  - `-p, --passphrase <PASS>`: Optional decryption passphrase (`V2`).
- **`hecate-agent exec`**:
  - `-p, --path <PATH>`: Target Guard Point path.
  - `<COMMAND> [-- <ARGS>...]`: Command and arguments to execute under policy inspection.

---

## 🔒 Threat Model & Security Boundary

Hecate Vault provides robust defense-in-depth cryptographic security with explicit, honest threat modeling on Linux:

| Threat / Attack Vector | Defense Mechanism | Assurance Level |
| :--- | :--- | :--- |
| **Physical Storage Theft** | AES-256-GCM authenticated encryption on all vault files; Master Key protected via TPM 2.0 / OS Keyring. | **High (FIPS-grade crypto)** |
| **Swap & Memory Dumping** | All active key material stored in POSIX `mlock` pages + automatic `ZeroizeOnDrop`. | **High (User-space memory locked)** |
| **Policy Tampering & MitM** | Asymmetric **Ed25519** signatures on all policy envelopes + monotonic sequence anti-replay counters. | **High (Cryptographically enforced)** |
| **Audit Log Forgery** | Tamper-evident SHA-256 hash chaining; historical logs cannot be mutated without breaking chain proof. | **High (Immutable proof)** |
| **Unauthorized Root Process** | Agent verifies UID/GID and binary hash (`/proc/<pid>/exe`); rejects unauthorized root access (`deny_root_unauthorized`). | **Defense-in-depth (User-space boundary)** |
| **Kernel / Ring 0 Compromise** | *Note*: An attacker with root kernel capabilities (e.g. `/dev/mem` or custom kernel modules) can bypass user-space controls. | **Scope Limitation (Requires eBPF LSM / TEE for kernel-level boundary)** |

---

## ⚖️ Software HSM vs. Physical Hardware HSM: An Objective Assessment

A fundamental question when evaluating Hecate Vault: **Does a software system actually act like a Hardware Security Module (HSM)?**

In cryptographic engineering and compliance frameworks (such as **FIPS 140-2/3** and **NIST SP 800-57**), Hecate Vault is formally classified as a **Software Cryptographic Module (FIPS 140 Level 1)** or a **Key Management Server (KMS) with a Soft-HSM Engine** — analogous to OpenDNSSEC’s `SoftHSMv2` or HashiCorp Vault’s Transit engine.

### 1. Where Hecate Vault Objectively Acts Like an HSM

| HSM Requirement | How Hecate Vault Implements It | Objective Verdict |
| :--- | :--- | :--- |
| **Opaque Key Handles & Non-Exportability** | Clients and agents never receive raw Key Encryption Keys (KEKs). They pass opaque key IDs (`key-c2d08db...`) to the Core, and cryptographic operations (`wrap_key`, `unwrap_key`, `encrypt`, `rotate`) execute **strictly inside the `SoftwareHsm` memory boundary**. | **Identical to HSM API** (PKCS#11 / KMIP model) |
| **3-Tier Envelope Encryption** | Implements the standard Master Key (MK) $\to$ Key Encryption Key (KEK) $\to$ Data Encryption Key (DEK) hierarchy specified in NIST SP 800-38F. | **Identical to HSM Key Lifecycle** |
| **M-of-N Multi-Party Custody** | Master Key is split using Shamir Secret Sharing over $GF(2^8)$ with primitive polynomial `0x11D`. No single administrator can unseal or restore a bare-metal Core without a $k$-of-$n$ quorum (e.g. 3 of 5 custodians). | **Identical to HSM Smartcard/PED Quorums** (e.g., Thales Luna M-of-N) |
| **Memory Pinning & Instant Zeroization** | Uses POSIX `mlock` to prevent keys from ever hitting swap partitions, and `zeroize::ZeroizeOnDrop` to scrub volatile RAM upon destruction or panic. | **Industry Best-Practice for Soft-HSM** |
| **Tamper-Evident Auditability** | All key operations and policy mutations are recorded in a SHA-256 hash-chained immutable ledger. | **Equivalent to HSM Audit Logs** |

### 2. Where Software Inherently Diverges from Physical Hardware

| Threat Vector | True Hardware HSM (FIPS 140-2 Level 3/4) | Software HSM (Hecate Vault / SoftHSM) |
| :--- | :--- | :--- |
| **Host `root` / Kernel Compromise** | **Immune**: The HSM is a physically segregated board (PCIe/USB/Network). A compromised host `root` cannot read HSM internal RAM. | **Vulnerable**: A root attacker with kernel capabilities on the Core host (e.g. `/dev/mem`, custom kernel module, or `gdb`/`ptrace`) can theoretically inspect process memory while unlocked. |
| **Physical Tampering & Probe Attacks** | **Immune**: Encased in resin with active tamper meshes; zeroizes key material instantly upon chassis breach, temperature drop, or voltage anomaly. | **Non-Existent**: A software binary running on general-purpose servers has no physical tamper detection. |
| **Side-Channel & Cold Boot Attacks** | **Hardened**: Dedicated cryptographic ASIC resistant to Differential Power Analysis (DPA) and bus sniffing. | **Vulnerable to CPU Bugs**: Susceptible to microarchitectural side-channels (Spectre, Meltdown, cache timing) unless running inside hardware enclaves. |

### 3. How to Bridge the Gap in Production

To achieve near-hardware equivalence in cloud and bare-metal environments:
1. Run `hecate-core` inside a **Confidential VM / Hardware Enclave** (such as AWS Nitro Enclaves, Intel SGX, or AMD SEV-SNP) to protect memory from host hypervisors and root users.
2. Bind the Master Key encryption passphrase directly to a physical motherboard **TPM 2.0 PCR seal**.

---

## 🧪 Testing & Verification

The codebase is backed by a comprehensive unit and end-to-end integration test suite:

```bash
# Run all workspace tests (hecate-crypto, hecate-protocol, hecate-core, hecate-agent)
cargo test --workspace

# Run the complete end-to-end multi-process lifecycle test suite
cargo test --test e2e_core_agent
```

---

## 🔗 Supply Chain & Release Verification

Every tagged release (`v*.*.*`) is built in hardened GitHub Actions runners with SHA-pinned actions, least-privilege tokens, continuous `cargo-audit` / `cargo-deny` / Gitleaks gates, and produces verifiable supply-chain artifacts:

- **SLSA Build Provenance & SPDX SBOM Attestations** (GitHub Artifact Attestations)
- **Keyless Sigstore Cosign Bundles** (`.sigstore.json`) for the release archive and `SHA256SUMS`
- **Continuous OpenSSF Scorecard** monitoring

### Verify a Release Archive

```bash
# 1. Verify GitHub SLSA build provenance & SBOM attestation
gh attestation verify hecate-vault-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
  --owner luciano-sparti

# 2. Verify keyless Sigstore Cosign bundle
cosign verify-blob \
  --bundle hecate-vault-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/luciano-sparti/hecate-vault/.github/workflows/release.yml@refs/tags/v" \
  hecate-vault-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz
```

To report a security issue, see [SECURITY.md](SECURITY.md).

---

## ☕ Support

If **Hecate Vault** helps secure your infrastructure, streamlines your secrets workflow, or saves you development time, consider [buying me a coffee on Ko-fi](https://ko-fi.com/lucianosp) — it directly supports ongoing maintenance and open-source security tooling! 🙏

---

## 📄 License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

---

<div align="center">
  <sub>Built with ❤️ and high-assurance Rust by <a href="https://github.com/luciano-sparti">Luciano Sparti</a></sub>
</div>
