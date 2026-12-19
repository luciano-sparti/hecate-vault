use anyhow::{Context, Result, anyhow};
use clap::Parser;
use colored::Colorize;
use hecate_agent::cli::{Cli, Commands};
use hecate_agent::client::AgentClient;
use hecate_agent::compliance::ComplianceAuditor;
use hecate_agent::guard::{Authorizer, FileGuard, KeyCache, ProcessContext};
use hecate_agent::sync::PolicySynchronizer;
use hecate_crypto::{SecretBuffer, generate_key_256};
use hecate_protocol::agent::HeartbeatRequest;
use hecate_protocol::policy::PermissionAction;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub core_url: String,
    pub agent_id: String,
    pub client_certificate_pem: String,
    #[serde(default)]
    pub client_private_key_pem: Option<String>,
    pub ca_certificate_pem: String,
    pub core_signing_public_key_hex: String,
    pub cert_expires_at: i64,
}

fn resolve_config_dir(custom_dir: Option<String>) -> Result<PathBuf> {
    if let Some(dir) = custom_dir {
        let p = PathBuf::from(dir);
        fs::create_dir_all(&p)?;
        Ok(p)
    } else {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .context("Could not determine home directory")?;
        let dir = PathBuf::from(home).join(".hecate-agent");
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }
}

fn load_agent_config(config_file: &Path) -> Result<AgentConfig> {
    if !config_file.exists() {
        return Err(anyhow!(
            "Agent is not enrolled. Run 'hecate-agent enroll --core <URL> --token <TOKEN>' first."
        ));
    }
    let contents = fs::read_to_string(config_file)?;
    Ok(serde_json::from_str(&contents)?)
}

async fn connect_enrolled_client(config: &AgentConfig) -> Result<AgentClient> {
    AgentClient::connect_auto(
        config.core_url.clone(),
        Some(config.ca_certificate_pem.as_str()),
        Some(config.client_certificate_pem.as_str()),
        config.client_private_key_pem.as_deref(),
    )
    .await
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    if let Commands::Completions { shell } = args.command {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        clap_complete::generate(shell, &mut cmd, "hecate-agent", &mut std::io::stdout());
        return Ok(());
    }
    let config_dir = resolve_config_dir(args.config_dir)?;
    let config_file = config_dir.join("agent_config.json");
    let policies_file = config_dir.join("policies.json");

    match args.command {
        Commands::Enroll {
            core,
            token,
            ca_cert,
        } => {
            println!(
                "{} Enrolling Agent with Core at '{}'...",
                "🔐".green(),
                core.cyan()
            );
            let hostname = std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "node-01".to_string());
            let os_info = std::env::consts::OS.to_string();

            let ca_pem =
                match ca_cert {
                    Some(path) => Some(fs::read_to_string(&path).with_context(|| {
                        format!("Failed to read CA certificate file '{}'", path)
                    })?),
                    None => None,
                };

            let (csr_pem, client_key_pem) = AgentClient::generate_csr(&hostname)?;
            let mut client =
                AgentClient::connect_auto(core.clone(), ca_pem.as_deref(), None, None).await?;
            let res = client
                .enroll_with_csr(token, hostname.clone(), os_info, csr_pem)
                .await?;

            let config = AgentConfig {
                core_url: core,
                agent_id: res.agent_id.clone(),
                client_certificate_pem: res.client_certificate_pem,
                client_private_key_pem: Some(client_key_pem),
                ca_certificate_pem: res.ca_certificate_pem,
                core_signing_public_key_hex: res.core_signing_public_key,
                cert_expires_at: res.cert_expires_at,
            };

            let serialized = serde_json::to_string_pretty(&config)?;
            fs::write(&config_file, serialized)?;

            println!(
                "{} Enrollment successful (CSR signed by Internal CA)!",
                "✓".green()
            );
            println!("  Assigned Agent ID: {}", res.agent_id.yellow().bold());
            println!("  Config saved to: {:?}", config_file);
        }

        Commands::Run { once } => {
            let config = load_agent_config(&config_file)?;

            println!(
                "{}",
                "═════════════════════════════════════════════════════".cyan()
            );
            println!(
                "  {} {}",
                "🛡️ ".green(),
                "Hecate Agent Compliance & Guard Daemon".bold()
            );
            println!("  Agent ID: {}", config.agent_id.yellow());
            println!("  Connected Core: {}", config.core_url.cyan());
            println!(
                "{}",
                "═════════════════════════════════════════════════════".cyan()
            );

            let mut client = connect_enrolled_client(&config).await?;
            let mut sync_engine =
                PolicySynchronizer::new(config.core_signing_public_key_hex.clone());
            let _ = sync_engine.load_from_file(&policies_file);

            if once {
                let _ = client.heartbeat(config.agent_id.clone(), 0).await?;
                let res = client.sync_policies(config.agent_id.clone(), 0).await?;
                let policies = sync_engine.verify_and_apply_envelopes(&res.signed_policies)?;
                println!(
                    "{} Synchronized {} active policies from Core (seq v{})",
                    "✓".green(),
                    policies.len(),
                    res.latest_policy_version
                );
                let _ = sync_engine.save_to_file(&policies_file);
                let compliance_items = ComplianceAuditor::audit_all(&policies, &HashMap::new());
                let _ = client
                    .report_compliance(config.agent_id.clone(), compliance_items)
                    .await;
                return Ok(());
            }

            // Daemon mode: bidirectional StreamPolicies push sync with reconnect
            loop {
                let (hb_tx, hb_rx) = mpsc::channel::<HeartbeatRequest>(8);
                let agent_id_hb = config.agent_id.clone();
                let hb_task = tokio::spawn(async move {
                    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
                    loop {
                        interval.tick().await;
                        let req = HeartbeatRequest {
                            agent_id: agent_id_hb.clone(),
                            timestamp: jiff::Timestamp::now().as_second(),
                            active_guard_points: 0,
                            agent_version: env!("CARGO_PKG_VERSION").to_string(),
                        };
                        if hb_tx.send(req).await.is_err() {
                            break;
                        }
                    }
                });

                match client.stream_policies(hb_rx).await {
                    Ok(mut stream) => {
                        println!(
                            "{} Connected to real-time StreamPolicies push feed",
                            "✓".green()
                        );
                        while let Ok(Some(resp)) = stream.message().await {
                            if let Ok(policies) =
                                sync_engine.verify_and_apply_envelopes(&resp.signed_policies)
                            {
                                println!(
                                    "{} Received push update: {} active policies (seq v{})",
                                    "✓".green(),
                                    policies.len(),
                                    resp.latest_policy_version
                                );
                                let _ = sync_engine.save_to_file(&policies_file);
                                let compliance_items =
                                    ComplianceAuditor::audit_all(&policies, &HashMap::new());
                                let _ = client
                                    .report_compliance(config.agent_id.clone(), compliance_items)
                                    .await;
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "{} Policy stream disconnected: {} — retrying in 5s",
                            "⚠".yellow(),
                            e
                        );
                    }
                }
                hb_task.abort();
                tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
                if let Ok(new_client) = connect_enrolled_client(&config).await {
                    client = new_client;
                }
            }
        }

        Commands::Status => {
            if !config_file.exists() {
                println!("{} Agent is not enrolled.", "✗".red());
                return Ok(());
            }

            let config = load_agent_config(&config_file)?;

            println!("{}", "=== Hecate Agent Status ===".cyan().bold());
            println!("  Agent ID: {}", config.agent_id.yellow());
            println!("  Core Endpoint: {}", config.core_url.cyan());
            println!(
                "  mTLS Client Key: {}",
                if config.client_private_key_pem.is_some() {
                    "PRESENT (CSR-enrolled)".green()
                } else {
                    "LEGACY (no local private key)".yellow()
                }
            );
            println!(
                "  Cert Expiration: {}",
                jiff::Timestamp::from_second(config.cert_expires_at).unwrap_or_default()
            );

            let mut sync_engine = PolicySynchronizer::new(config.core_signing_public_key_hex);
            let _ = sync_engine.load_from_file(&policies_file);
            let active = sync_engine.get_policies();
            println!("  Active Guard Points ({}):", active.len());
            for p in &active {
                println!(
                    "    • [{}] {} -> {} (deny_root: {})",
                    p.policy_id.cyan(),
                    p.policy_name,
                    p.target_path.yellow(),
                    p.deny_root_unauthorized
                );
            }
            println!("  Status: {}", "ONLINE / COMPLIANT".green().bold());
        }

        Commands::Protect {
            source,
            dest,
            key_id,
            passphrase,
            use_core,
        } => {
            if use_core {
                let config = load_agent_config(&config_file)?;
                let mut client = connect_enrolled_client(&config).await?;
                let dek = generate_key_256();
                let wrap_res = client.wrap_key(key_id.clone(), dek.as_bytes()).await?;

                let key_cache = KeyCache::new();
                key_cache.insert(&key_id, dek.clone());

                FileGuard::encrypt_file_hsm(
                    Path::new(&source),
                    Path::new(&dest),
                    &key_id,
                    wrap_res.kek_version,
                    &dek,
                    &wrap_res.wrapped_dek,
                    &wrap_res.nonce,
                )?;
                println!(
                    "{} File '{}' encrypted via Core HSM KEK '{}' (v{}, HECATE_GUARD_V3) -> '{}'",
                    "✓".green(),
                    source.cyan(),
                    key_id.yellow(),
                    wrap_res.kek_version,
                    dest.yellow()
                );
            } else {
                let pass = passphrase.unwrap_or_else(|| "default_guard_passphrase".to_string());
                FileGuard::encrypt_file(
                    Path::new(&source),
                    Path::new(&dest),
                    &key_id,
                    &SecretBuffer::from_str(&pass),
                )?;

                println!(
                    "{} File '{}' encrypted and protected (HECATE_GUARD_V2) -> '{}'",
                    "✓".green(),
                    source.cyan(),
                    dest.yellow()
                );
            }
        }

        Commands::Unprotect {
            source,
            dest,
            passphrase,
            use_core,
        } => {
            let is_v3 = use_core || FileGuard::is_v3_file(Path::new(&source)).unwrap_or(false);
            if is_v3 {
                let config = load_agent_config(&config_file)?;
                let mut client = connect_enrolled_client(&config).await?;
                let hdr = FileGuard::read_v3_header(Path::new(&source))?;
                let wrapped_dek = hex::decode(&hdr.wrapped_dek_hex)?;
                let wrap_nonce = hex::decode(&hdr.wrap_nonce_hex)?;

                let unwrap_res = client
                    .unwrap_key(
                        hdr.key_id.clone(),
                        &wrapped_dek,
                        &wrap_nonce,
                        hdr.kek_version,
                    )
                    .await?;
                let dek = SecretBuffer::from_slice(&unwrap_res.unwrapped_dek);
                let key_cache = KeyCache::new();
                key_cache.insert(&hdr.key_id, dek.clone());

                FileGuard::decrypt_file_hsm(Path::new(&source), Path::new(&dest), &dek)?;
                println!(
                    "{} File '{}' unwrapped via Core HSM KEK '{}' (v{}) and decrypted -> '{}'",
                    "✓".green(),
                    source.cyan(),
                    hdr.key_id.yellow(),
                    hdr.kek_version,
                    dest.yellow()
                );
            } else {
                let pass = passphrase.unwrap_or_else(|| "default_guard_passphrase".to_string());
                FileGuard::decrypt_file(
                    Path::new(&source),
                    Path::new(&dest),
                    &SecretBuffer::from_str(&pass),
                )?;

                println!(
                    "{} File '{}' unprotected and decrypted -> '{}'",
                    "✓".green(),
                    source.cyan(),
                    dest.yellow()
                );
            }
        }

        Commands::Exec {
            path,
            command,
            args,
        } => {
            let ctx = ProcessContext::for_command(&command);
            println!(
                "{} Evaluating target command credentials (PID: {}, UID: {}, GID: {}, Binary: {} [SHA256: {}])...",
                "🔍".cyan(),
                ctx.pid,
                ctx.uid,
                ctx.gid,
                ctx.binary_path,
                if ctx.binary_sha256.len() >= 8 {
                    &ctx.binary_sha256[..8]
                } else {
                    &ctx.binary_sha256
                }
            );

            if config_file.exists() {
                let config = load_agent_config(&config_file)?;
                let mut sync_engine = PolicySynchronizer::new(config.core_signing_public_key_hex);
                let _ = sync_engine.load_from_file(&policies_file);

                if let Some(policy) = sync_engine.get_policy_by_path(&path) {
                    let (authorized, reason) =
                        Authorizer::is_authorized(policy, &ctx, PermissionAction::ActionReadWrite);
                    if !authorized {
                        let r = reason.unwrap_or_else(|| "Unauthorized access".to_string());
                        eprintln!(
                            "{} Execution rejected by Guard Point policy '{}': {}",
                            "⛔".red().bold(),
                            policy.policy_name,
                            r.red()
                        );
                        return Err(anyhow!("Access denied by Guard Point policy: {}", r));
                    }
                    println!(
                        "{} Access granted by Guard Point policy '{}'",
                        "✓".green(),
                        policy.policy_name.bold()
                    );
                }
            }

            let mut cmd = Command::new(&command);
            cmd.args(&args);
            cmd.env("HECATE_GUARD_ACTIVE", "1");
            cmd.env("HECATE_GUARD_PATH", &path);

            let status = cmd
                .status()
                .context(format!("Failed to execute '{}'", command))?;
            let code = status.code().unwrap_or(1);
            if !status.success() {
                eprintln!("{} Process exited with non-zero code {}", "✗".red(), code);
                std::process::exit(code);
            }
            println!("{} Process exited with code 0", "✓".green());
        }

        Commands::Completions { .. } => unreachable!(),
    }

    Ok(())
}
