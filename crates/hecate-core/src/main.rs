use anyhow::{Context, Result, anyhow};
use clap::Parser;
use colored::Colorize;
use hecate_core::audit::AuditLedger;
use hecate_core::cli::{
    AgentCommands, BackupCommands, Cli, Commands, KeyCommands, PolicyCommands, RecoveryCommands,
};
use hecate_core::ha::backup::{
    create_full_dr_backup, resolve_backup_passphrase, restore_full_dr_backup,
};
use hecate_core::metrics::HecateMetrics;
use hecate_core::pki::InternalCertificateAuthority;
use hecate_core::secrets::{VaultDatabase, VaultStorage};
use hecate_core::server::HecateCoreServer;
use hecate_core::{
    load_or_init_core_state_with_passphrase, resolve_base_dir, resolve_master_passphrase,
};
use hecate_crypto::{
    KeyType, PolicySigner, SecretBuffer, ShamirShare, SoftwareHsm, combine_shares,
    derive_key_argon2id, detect_root_trust, generate_salt, split_secret,
};
use hecate_protocol::admin::admin_service_server::AdminServiceServer;
use hecate_protocol::agent::agent_service_server::AgentServiceServer;
use hecate_protocol::hsm::hsm_crypto_service_server::HsmCryptoServiceServer;
use hecate_protocol::policy::{
    GuardPointPolicy, PermissionAction, PolicyRule, PolicySubject, SubjectType,
};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

fn parse_permission_action(action: &str) -> PermissionAction {
    match action.to_lowercase().as_str() {
        "read" => PermissionAction::ActionRead,
        "write" => PermissionAction::ActionWrite,
        "list" => PermissionAction::ActionList,
        "keyrotation" | "key_rotation" => PermissionAction::ActionKeyRotation,
        "chown" => PermissionAction::ActionChown,
        "auditonly" | "audit_only" => PermissionAction::ActionAuditOnly,
        _ => PermissionAction::ActionReadWrite,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    if let Commands::Completions { shell } = args.command {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        clap_complete::generate(shell, &mut cmd, "hecate-core", &mut std::io::stdout());
        return Ok(());
    }
    let base_dir = resolve_base_dir(args.data_dir)?;
    let master_pass = args.master_passphrase.as_deref();

    match args.command {
        Commands::Init {
            passphrase,
            shares,
            threshold,
        } => {
            println!(
                "{} Initializing Hecate Core & Software HSM...",
                "🔐".green()
            );
            let provider = detect_root_trust();
            println!(
                "  Root of Trust Provider: {}",
                provider.to_string().yellow()
            );

            let effective_pass = resolve_master_passphrase(passphrase.as_deref().or(master_pass));
            let salt = generate_salt();
            let master_key = derive_key_argon2id(&SecretBuffer::from_str(&effective_pass), &salt)?;

            let db = VaultDatabase::with_quorum(
                "hecate-core-primary",
                hex::encode(&salt),
                provider.to_string(),
                shares,
                threshold,
            );
            let storage = VaultStorage::new(base_dir.join("vault.json"));
            storage.save(&db)?;

            let mut audit_ledger = AuditLedger::open_or_create(&base_dir.join("audit.log"))?;
            audit_ledger.append(
                "INIT_CORE",
                "admin",
                &format!(
                    "Initialized Hecate Core HSM and Vault (quorum {}-of-{})",
                    threshold, shares
                ),
            )?;

            let _ = InternalCertificateAuthority::generate_or_load(&base_dir.join("pki.json"))?;
            let signer = PolicySigner::generate();
            fs::write(
                base_dir.join("signing_key.hex"),
                hex::encode(signer.to_bytes()),
            )?;

            println!(
                "{} Core initialized successfully in {:?}",
                "✓".green(),
                base_dir
            );

            if threshold > 1 && shares >= threshold {
                println!(
                    "\n{} Generating Shamir Disaster Recovery Key Shares ({}-of-{} quorum)...",
                    "🛡️ ".cyan(),
                    threshold,
                    shares
                );
                let key_shares = split_secret(&master_key, threshold, shares)?;
                for share in key_shares {
                    println!(
                        "  Share #{}: {}",
                        share.id,
                        share.to_formatted_string().bold().magenta()
                    );
                }
                println!(
                    "\n{} Store these shares in distinct physical/offline locations!",
                    "WARNING:".yellow().bold()
                );
            }
        }

        Commands::Server {
            listen,
            metrics_addr,
            tls,
            mtls,
            tls_san,
        } => {
            let addr: SocketAddr = listen.parse().context("Invalid server listen address")?;
            let state = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            let metrics = Arc::new(HecateMetrics::new());
            let core_server = HecateCoreServer::with_metrics(state.clone(), metrics.clone());

            let use_tls = tls || mtls;
            let mut builder = Server::builder();
            if use_tls {
                let (server_cert_pem, server_key_pem, ca_cert_pem) = {
                    let mut st = state.write().await;
                    let pki_path = base_dir.join("pki.json");
                    let (cert, key) = st.pki.ensure_server_certificate(&tls_san, &pki_path)?;
                    (cert, key, st.pki.ca_cert_pem.clone())
                };
                let mut tls_cfg = ServerTlsConfig::new()
                    .identity(Identity::from_pem(server_cert_pem, server_key_pem));
                if mtls {
                    tls_cfg = tls_cfg.client_ca_root(Certificate::from_pem(ca_cert_pem));
                }
                builder = builder
                    .tls_config(tls_cfg)
                    .context("Failed to configure gRPC TLS/mTLS")?;
            }

            let transport_mode = if mtls {
                "mTLS (mutual X.509)"
            } else if tls {
                "TLS (server X.509)"
            } else {
                "plaintext HTTP/2"
            };

            println!(
                "{}",
                "═════════════════════════════════════════════════════".cyan()
            );
            println!(
                "  {} {}",
                "🛡️ ".green(),
                "Hecate Core Management Server & Software HSM".bold()
            );
            println!(
                "  Listening on: {} ({})",
                listen.green().bold(),
                transport_mode.yellow()
            );
            println!("  Data Directory: {:?}", base_dir);

            if let Ok(m_addr) = metrics_addr.parse::<SocketAddr>() {
                let _ = HecateMetrics::start_metrics_server(m_addr, state.clone(), metrics.clone())
                    .await;
                println!(
                    "  Prometheus Metrics: {}",
                    format!("http://{}/metrics", m_addr).magenta().bold()
                );
            }
            println!(
                "{}",
                "═════════════════════════════════════════════════════".cyan()
            );

            builder
                .add_service(AdminServiceServer::new(core_server.clone()))
                .add_service(AgentServiceServer::new(core_server.clone()))
                .add_service(HsmCryptoServiceServer::new(core_server))
                .serve(addr)
                .await?;
        }

        Commands::Key { action } => {
            let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            match action {
                KeyCommands::Create { alias, key_type } => {
                    let mut state = state_arc.write().await;
                    let kt = match key_type.to_lowercase().as_str() {
                        "chacha20poly1305" | "chacha20" => KeyType::ChaCha20Poly1305,
                        "hmacsha256" | "hmac" => KeyType::HmacSha256,
                        _ => KeyType::Aes256Gcm,
                    };
                    let meta = state.hsm.generate_key(&alias, kt, HashMap::new())?;
                    state.audit_ledger.append(
                        "CLI_GENERATE_KEY",
                        "admin",
                        &format!(
                            "Key ID: {}, Alias: {}, Type: {:?}",
                            meta.key_id, meta.key_alias, meta.key_type
                        ),
                    )?;
                    state.persist()?;
                    println!(
                        "{} Created key '{}' (ID: {}, Type: {:?}, Version: {})",
                        "✓".green(),
                        meta.key_alias.cyan(),
                        meta.key_id.yellow(),
                        meta.key_type,
                        meta.current_version
                    );
                }
                KeyCommands::Rotate { id } => {
                    let mut state = state_arc.write().await;
                    let new_ver = state.hsm.rotate_key(&id)?;
                    state.audit_ledger.append(
                        "CLI_ROTATE_KEY",
                        "admin",
                        &format!("Rotated key ID: {}, New Version: {}", id, new_ver),
                    )?;
                    state.persist()?;
                    println!(
                        "{} Rotated key '{}' to version {} (historical versions retained)",
                        "✓".green(),
                        id.yellow(),
                        new_ver
                    );
                }
                KeyCommands::Info { id } => {
                    let state = state_arc.read().await;
                    let meta = state
                        .hsm
                        .get_key_metadata(&id)
                        .ok_or_else(|| anyhow!("Key '{}' not found in HSM", id))?;
                    let versions = state.hsm.key_versions(&id).unwrap_or_default();
                    println!("{}", "=== HSM Key Metadata ===".cyan().bold());
                    println!("  Key ID:            {}", meta.key_id.yellow());
                    println!("  Alias:             {}", meta.key_alias.cyan());
                    println!("  Algorithm:         {:?}", meta.key_type);
                    println!("  State:             {:?}", meta.state);
                    println!("  Current Version:   v{}", meta.current_version);
                    println!("  Retained Versions: {:?}", versions);
                    println!("  Created At:        {}", meta.created_at);
                    println!("  Updated At:        {}", meta.updated_at);
                }
                KeyCommands::Deactivate { id } => {
                    let mut state = state_arc.write().await;
                    state.hsm.deactivate_key(&id)?;
                    state.audit_ledger.append(
                        "CLI_DEACTIVATE_KEY",
                        "admin",
                        &format!("Deactivated key ID: {}", id),
                    )?;
                    state.persist()?;
                    println!(
                        "{} Deactivated key '{}' (decrypt/unwrap/verify only)",
                        "✓".green(),
                        id.yellow()
                    );
                }
                KeyCommands::Compromise { id } => {
                    let mut state = state_arc.write().await;
                    state.hsm.mark_compromised(&id)?;
                    state.audit_ledger.append(
                        "CLI_COMPROMISE_KEY",
                        "admin",
                        &format!("Marked key ID '{}' as COMPROMISED", id),
                    )?;
                    state.persist()?;
                    println!(
                        "{} Marked key '{}' as COMPROMISED (all crypto ops blocked)",
                        "⚠".red(),
                        id.yellow()
                    );
                }
                KeyCommands::Destroy { id } => {
                    let mut state = state_arc.write().await;
                    state.hsm.destroy_key(&id)?;
                    state.audit_ledger.append(
                        "CLI_DESTROY_KEY",
                        "admin",
                        &format!("Destroyed key ID: {}", id),
                    )?;
                    state.persist()?;
                    println!(
                        "{} Destroyed key '{}' and zeroized all version buffers",
                        "✓".green(),
                        id.yellow()
                    );
                }
                KeyCommands::List => {
                    let state = state_arc.read().await;
                    let keys = state.hsm.list_keys();
                    println!("{}", "=== HSM Managed Keys ===".cyan().bold());
                    if keys.is_empty() {
                        println!("  No keys found in HSM.");
                    } else {
                        for k in keys {
                            let retained = state
                                .hsm
                                .key_versions(&k.key_id)
                                .map(|v| v.len())
                                .unwrap_or(0);
                            println!(
                                "  • ID: {} | Alias: {} | Type: {:?} | Ver: {} ({} retained) | State: {:?}",
                                k.key_id.yellow(),
                                k.key_alias.cyan(),
                                k.key_type,
                                k.current_version,
                                retained,
                                k.state
                            );
                        }
                    }
                }
            }
        }

        Commands::Policy { action } => {
            let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            match action {
                PolicyCommands::Add {
                    id,
                    name,
                    target_path,
                    backing_path,
                    key_id,
                    deny_root,
                    uids,
                    binary_hashes,
                    action,
                } => {
                    let mut state = state_arc.write().await;
                    let mut subjects = Vec::new();
                    for uid in uids {
                        subjects.push(PolicySubject {
                            subject_type: SubjectType::Uid as i32,
                            identifier: uid,
                        });
                    }
                    for hash in binary_hashes {
                        subjects.push(PolicySubject {
                            subject_type: SubjectType::BinaryHash as i32,
                            identifier: hash,
                        });
                    }

                    let parsed_action = parse_permission_action(&action);
                    let rule = PolicyRule {
                        rule_id: format!("rule-{}", id),
                        subjects,
                        action: parsed_action as i32,
                        allow: true,
                    };

                    let policy = GuardPointPolicy {
                        policy_id: id.clone(),
                        policy_name: name.clone(),
                        target_path: target_path.clone(),
                        backing_path: backing_path.clone(),
                        key_id: key_id.clone(),
                        deny_root_unauthorized: deny_root,
                        rules: vec![rule],
                        policy_version: 1,
                        updated_at: jiff::Timestamp::now().as_second(),
                    };

                    let pol_id = state.policy_store.add_or_update_policy(policy);
                    state.persist()?;
                    state.audit_ledger.append(
                        "CLI_ADD_POLICY",
                        "admin",
                        &format!("Policy: {}", pol_id),
                    )?;

                    println!(
                        "{} Guard Point policy '{}' registered (Target: {})",
                        "✓".green(),
                        pol_id.cyan(),
                        target_path.yellow()
                    );
                }
                PolicyCommands::AddRule {
                    policy_id,
                    rule_id,
                    subject_type,
                    identifier,
                    action,
                    deny,
                } => {
                    let mut state = state_arc.write().await;
                    let st = match subject_type.to_lowercase().as_str() {
                        "gid" => SubjectType::Gid,
                        "user" | "username" => SubjectType::User,
                        "binary_hash" | "hash" => SubjectType::BinaryHash,
                        _ => SubjectType::Uid,
                    };
                    let rule = PolicyRule {
                        rule_id: rule_id.clone(),
                        subjects: vec![PolicySubject {
                            subject_type: st as i32,
                            identifier: identifier.clone(),
                        }],
                        action: parse_permission_action(&action) as i32,
                        allow: !deny,
                    };
                    let policy = state
                        .policy_store
                        .get_policy_mut(&policy_id)
                        .ok_or_else(|| anyhow!("Policy '{}' not found", policy_id))?;
                    policy.rules.push(rule);
                    policy.policy_version += 1;
                    policy.updated_at = jiff::Timestamp::now().as_second();
                    state.persist()?;
                    state.audit_ledger.append(
                        "CLI_ADD_POLICY_RULE",
                        "admin",
                        &format!(
                            "Rule '{}' ({:?}={}) on policy {}",
                            rule_id, st, identifier, policy_id
                        ),
                    )?;
                    println!(
                        "{} Added rule '{}' to policy '{}'",
                        "✓".green(),
                        rule_id.cyan(),
                        policy_id.yellow()
                    );
                }
                PolicyCommands::Remove { id } => {
                    let mut state = state_arc.write().await;
                    if !state.policy_store.remove_policy(&id) {
                        return Err(anyhow!("Policy '{}' not found", id));
                    }
                    state.persist()?;
                    state.audit_ledger.append(
                        "CLI_REMOVE_POLICY",
                        "admin",
                        &format!("Removed policy ID: {}", id),
                    )?;
                    println!("{} Removed policy '{}'", "✓".green(), id.yellow());
                }
                PolicyCommands::List => {
                    let state = state_arc.read().await;
                    let policies = state.policy_store.list_policies();
                    println!("{}", "=== Guard Point Policies ===".cyan().bold());
                    if policies.is_empty() {
                        println!("  No policies configured.");
                    } else {
                        for p in policies {
                            println!(
                                "  • ID: {} | Name: {} | Target: {} | Backing: {} | Rules: {} | DenyRoot: {}",
                                p.policy_id.yellow(),
                                p.policy_name.cyan(),
                                p.target_path.green(),
                                p.backing_path,
                                p.rules.len(),
                                p.deny_root_unauthorized
                            );
                        }
                    }
                }
            }
        }

        Commands::Agent { action } => {
            let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            match action {
                AgentCommands::Token {
                    hostname,
                    validity_seconds,
                } => {
                    let mut state = state_arc.write().await;
                    let token = state
                        .agent_registry
                        .generate_token(&hostname, validity_seconds);
                    state.persist()?;
                    state.audit_ledger.append(
                        "CLI_GEN_TOKEN",
                        "admin",
                        &format!("Token for {}", hostname),
                    )?;

                    println!(
                        "{} Enrollment Token for '{}':",
                        "✓".green(),
                        hostname.cyan()
                    );
                    println!("  Token: {}", token.token.bold().yellow());
                    println!("  Expires in: {} seconds", validity_seconds);
                }
                AgentCommands::List => {
                    let state = state_arc.read().await;
                    let agents = state.agent_registry.list_agents();
                    println!("{}", "=== Enrolled Agents ===".cyan().bold());
                    if agents.is_empty() {
                        println!("  No agents enrolled.");
                    } else {
                        for a in agents {
                            let status_color = if a.compliance_status == "COMPLIANT" {
                                a.compliance_status.green()
                            } else {
                                a.compliance_status.red()
                            };
                            println!(
                                "  • ID: {} | Host: {} | Status: {} | Revoked: {}",
                                a.agent_id.yellow(),
                                a.hostname.cyan(),
                                status_color,
                                a.is_revoked
                            );
                        }
                    }
                }
                AgentCommands::Revoke { id, reason } => {
                    let mut state = state_arc.write().await;
                    state.agent_registry.revoke_agent(&id)?;
                    state.persist()?;
                    state.audit_ledger.append(
                        "CLI_REVOKE_AGENT",
                        "admin",
                        &format!("Agent: {}, Reason: {}", id, reason),
                    )?;
                    println!("{} Revoked agent '{}'", "✓".green(), id.yellow());
                }
            }
        }

        Commands::Compliance => {
            let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            let state = state_arc.read().await;
            let agents = state.agent_registry.list_agents();
            let total = agents.len();
            let compliant = agents
                .iter()
                .filter(|a| a.compliance_status == "COMPLIANT")
                .count();

            println!("{}", "=== Compliance Posture Dashboard ===".cyan().bold());
            println!("  Total Enrolled Nodes: {}", total);
            println!("  Compliant Nodes: {}", compliant.to_string().green());
            println!(
                "  Non-Compliant Nodes: {}",
                (total - compliant).to_string().red()
            );
        }

        Commands::Audit {
            actor,
            action,
            json,
        } => {
            let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            let state = state_arc.read().await;
            let is_valid = state.audit_ledger.verify_chain()?;
            let filtered: Vec<_> = state
                .audit_ledger
                .entries()
                .iter()
                .filter(|e| {
                    actor
                        .as_deref()
                        .map(|a| e.actor.eq_ignore_ascii_case(a))
                        .unwrap_or(true)
                        && action
                            .as_deref()
                            .map(|act| e.action.eq_ignore_ascii_case(act))
                            .unwrap_or(true)
                })
                .collect();

            if json {
                let report = serde_json::json!({
                    "chain_integrity_valid": is_valid,
                    "total_entries": state.audit_ledger.entries().len(),
                    "matched_entries": filtered.len(),
                    "entries": filtered,
                });
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{}",
                    "=== Tamper-Evident Hash Chain Audit Log ===".cyan().bold()
                );
                println!(
                    "  Chain Integrity Proof: {} ({} matching / {} total)\n",
                    if is_valid {
                        "VALID ✓".green().bold()
                    } else {
                        "COMPROMISED ✗".red().bold()
                    },
                    filtered.len(),
                    state.audit_ledger.entries().len()
                );

                for entry in filtered {
                    println!(
                        "  [{}] {} | Actor: {} | Action: {} | Hash: {}",
                        entry.index,
                        entry.timestamp.cyan(),
                        entry.actor.yellow(),
                        entry.action.green().bold(),
                        &entry.entry_hash[..16]
                    );
                    println!("      Details: {}", entry.details);
                }
            }
        }

        Commands::Backup { action } => match action {
            BackupCommands::Create { out, passphrase } => {
                let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
                let state = state_arc.read().await;
                let pass = resolve_backup_passphrase(passphrase.as_deref());
                let (archive, sha256) = create_full_dr_backup(&base_dir, &state.vault_db, &pass)?;
                fs::write(&out, archive)?;
                println!(
                    "{} Full DR Backup created at '{}' (SHA-256: {})",
                    "✓".green(),
                    out.cyan(),
                    sha256.yellow()
                );
            }
            BackupCommands::Restore { file, passphrase } => {
                let archive_bytes = fs::read(&file)?;
                let pass = resolve_backup_passphrase(passphrase.as_deref());
                let db = restore_full_dr_backup(&archive_bytes, &pass, &base_dir)?;
                let storage = VaultStorage::new(base_dir.join("vault.json"));
                storage.save(&db)?;
                println!(
                    "{} Core (vault, HSM keys, policies, agents, PKI, audit ledger) restored from '{}'",
                    "✓".green(),
                    file.cyan()
                );
            }
        },

        Commands::Recovery { action } => match action {
            RecoveryCommands::VerifyShare { share } => {
                let parsed = ShamirShare::from_formatted_string(share.trim())?;
                println!("{} Valid Shamir Recovery Share", "✓".green().bold());
                println!("  Share Index:   #{}", parsed.id);
                println!("  Quorum:        {}-of-{}", parsed.threshold, parsed.total);
                println!("  Secret Bytes:  {} bytes", parsed.data.len());
            }
            RecoveryCommands::Reconstruct {
                shares,
                new_passphrase,
            } => {
                if shares.is_empty() {
                    return Err(anyhow!("At least one share must be provided via --shares"));
                }
                let parsed: Vec<ShamirShare> = shares
                    .iter()
                    .map(|s| ShamirShare::from_formatted_string(s.trim()))
                    .collect::<Result<_>>()?;
                let reconstructed_mk = combine_shares(&parsed)?;
                println!(
                    "{} Reconstructed 256-bit Master Key from {} shares",
                    "✓".green().bold(),
                    parsed.len()
                );

                let storage = VaultStorage::new(base_dir.join("vault.json"));
                if storage.exists() {
                    let mut db = storage.load()?;
                    let mut hsm = SoftwareHsm::new();
                    hsm.init(reconstructed_mk)?;
                    if let (Some(enc_hex), Some(nonce_hex)) =
                        (&db.encrypted_hsm_state_hex, &db.hsm_nonce_hex)
                    {
                        hsm.import_encrypted_keys(enc_hex, nonce_hex).context(
                            "Reconstructed Master Key did not match the encrypted HSM state in vault.json",
                        )?;
                        println!(
                            "  {} Verified HSM unlock ({} managed key(s) decrypted)",
                            "✓".green(),
                            hsm.list_keys().len()
                        );
                    }

                    if let Some(new_pass) = new_passphrase {
                        let new_salt = generate_salt();
                        let new_mk =
                            derive_key_argon2id(&SecretBuffer::from_str(&new_pass), &new_salt)?;
                        hsm.init(new_mk)?;
                        let (new_enc, new_nonce) = hsm.export_encrypted_keys()?;
                        db.kdf_salt_hex = hex::encode(new_salt);
                        db.encrypted_hsm_state_hex = Some(new_enc);
                        db.hsm_nonce_hex = Some(new_nonce);
                        storage.save(&db)?;

                        let mut audit_ledger =
                            AuditLedger::open_or_create(&base_dir.join("audit.log"))?;
                        audit_ledger.append(
                            "RECOVERY_REKEY",
                            "quorum",
                            &format!(
                                "Vault Master Key reconstructed from {} shares and re-keyed",
                                parsed.len()
                            ),
                        )?;
                        println!(
                            "  {} Re-encrypted HSM state with new Master Key passphrase",
                            "✓".green()
                        );
                    }
                }
            }
        },

        Commands::Completions { .. } => unreachable!(),

        Commands::Metrics { listen } => {
            let state_arc = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            let metrics = HecateMetrics::new();
            if let Some(l) = listen {
                let addr: SocketAddr = l.parse().context("Invalid metrics listen address")?;
                println!(
                    "{} Serving Prometheus metrics at http://{}/metrics",
                    "✓".green(),
                    addr
                );
                HecateMetrics::start_metrics_server(addr, state_arc.clone(), Arc::new(metrics))
                    .await?;
                tokio::signal::ctrl_c().await?;
            } else {
                let state = state_arc.read().await;
                let output = metrics.render_prometheus(&state).await;
                print!("{}", output);
            }
        }

        Commands::Tui => {
            let state = load_or_init_core_state_with_passphrase(&base_dir, master_pass)?;
            hecate_core::tui::run_tui(state).await?;
        }
    }

    Ok(())
}
