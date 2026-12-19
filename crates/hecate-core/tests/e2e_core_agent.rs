use anyhow::Result;
use hecate_agent::client::AgentClient;
use hecate_agent::compliance::ComplianceAuditor;
use hecate_agent::guard::{Authorizer, FileGuard, ProcessContext};
use hecate_agent::sync::PolicySynchronizer;
use hecate_core::agents::AgentRegistry;
use hecate_core::audit::AuditLedger;
use hecate_core::ha::backup::{create_full_dr_backup, restore_full_dr_backup};
use hecate_core::pki::InternalCertificateAuthority;
use hecate_core::policy::PolicyStore;
use hecate_core::secrets::{VaultDatabase, VaultStorage};
use hecate_core::server::{CoreState, HecateCoreServer};
use hecate_crypto::{
    KeyType, PolicySigner, SecretBuffer, SoftwareHsm, combine_shares, generate_key_256,
    generate_salt, split_secret,
};
use hecate_protocol::admin::admin_service_server::{AdminService, AdminServiceServer};
use hecate_protocol::admin::{AuditExportRequest, CreatePolicyRequest, RevokeAgentRequest};
use hecate_protocol::agent::HeartbeatRequest;
use hecate_protocol::agent::agent_service_server::AgentServiceServer;
use hecate_protocol::hsm::hsm_crypto_service_server::{HsmCryptoService, HsmCryptoServiceServer};
use hecate_protocol::hsm::{GetKeyInfoRequest, KeyState as ProtoKeyState, KeyType as ProtoKeyType};
use hecate_protocol::policy::{
    GuardPointPolicy, PermissionAction, PolicyRule, PolicySubject, SubjectType,
};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, mpsc};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::Request;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

#[tokio::test]
async fn test_full_lifecycle_core_and_agent_e2e() -> Result<()> {
    let temp_core_dir = tempdir()?;
    let core_base_dir = temp_core_dir.path().to_path_buf();

    // 1. Initialize Software HSM, Master Key, and Shamir 3-of-5 split
    let master_key = generate_key_256();
    let key_shares = split_secret(&master_key, 3, 5)?;
    assert_eq!(key_shares.len(), 5);

    let recovered_mk = combine_shares(&key_shares[0..3])?;
    assert_eq!(master_key.as_bytes(), recovered_mk.as_bytes());

    let mut hsm = SoftwareHsm::new();
    hsm.init(master_key.clone())?;

    let kek_meta = hsm.generate_key("primary-kek", KeyType::Aes256Gcm, HashMap::new())?;
    assert_eq!(kek_meta.current_version, 1);

    // 2. Setup Core Storage, PKI, Audit Ledger, Policy Store
    let vault_storage = VaultStorage::new(core_base_dir.join("vault.json"));
    let salt = generate_salt();
    let vault_db =
        VaultDatabase::with_quorum("e2e-vault", hex::encode(salt), "tpm2".to_string(), 5, 3);
    vault_storage.save(&vault_db)?;

    let mut policy_store = PolicyStore::new();
    let policy_signer = PolicySigner::generate();
    fs::write(
        core_base_dir.join("signing_key.hex"),
        hex::encode(policy_signer.to_bytes()),
    )?;
    let mut agent_registry = AgentRegistry::new();
    let mut audit_ledger = AuditLedger::open_or_create(&core_base_dir.join("audit.log"))?;
    audit_ledger.append("INIT_HSM", "admin", "Initialized HSM Master Key and KEK")?;

    let pki = InternalCertificateAuthority::generate_or_load(&core_base_dir.join("pki.json"))?;
    let enrollment_token = agent_registry.generate_token("test-agent-node", 3600);

    let test_guard_dir = tempdir()?;
    let target_path = test_guard_dir.path().join("secure_mount");
    let backing_path = test_guard_dir.path().join("backing_store");
    fs::create_dir_all(&target_path)?;
    fs::create_dir_all(&backing_path)?;

    let policy = GuardPointPolicy {
        policy_id: "gp-e2e-01".to_string(),
        policy_name: "prod-database-guard".to_string(),
        target_path: target_path.to_string_lossy().to_string(),
        backing_path: backing_path.to_string_lossy().to_string(),
        key_id: kek_meta.key_id.clone(),
        deny_root_unauthorized: true,
        rules: vec![PolicyRule {
            rule_id: "rule-allow-uid-1000".to_string(),
            subjects: vec![PolicySubject {
                subject_type: SubjectType::Uid as i32,
                identifier: "1000".to_string(),
            }],
            action: PermissionAction::ActionReadWrite as i32,
            allow: true,
        }],
        policy_version: 1,
        updated_at: jiff::Timestamp::now().as_second(),
    };
    policy_store.add_or_update_policy(policy.clone());

    let core_state = Arc::new(RwLock::new(CoreState {
        hsm,
        vault_storage,
        vault_db,
        policy_store,
        policy_signer: policy_signer.clone(),
        agent_registry,
        audit_ledger,
        pki,
        base_dir: core_base_dir.clone(),
    }));
    core_state.write().await.persist()?;

    // 3. Start Core gRPC Server on OS-assigned ephemeral local port
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;
    let server_core = HecateCoreServer::new(core_state.clone());

    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(AdminServiceServer::new(server_core.clone()))
            .add_service(AgentServiceServer::new(server_core.clone()))
            .add_service(HsmCryptoServiceServer::new(server_core))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    let core_url = format!("http://{}", local_addr);

    // 4. Agent Enrolls with Core using a locally-generated CSR
    let mut agent_client = AgentClient::connect(core_url).await?;
    let (csr_pem, _priv_key) = AgentClient::generate_csr("test-agent-node")?;
    let enroll_res = agent_client
        .enroll_with_csr(
            enrollment_token.token,
            "test-agent-node".to_string(),
            "linux".to_string(),
            csr_pem,
        )
        .await?;

    assert_eq!(
        enroll_res.core_signing_public_key,
        policy_signer.public_key_hex()
    );
    assert!(!enroll_res.agent_id.is_empty());

    // 5. Agent Synchronizes Policies from Core & Verifies Ed25519 Signature
    let mut policy_sync = PolicySynchronizer::new(enroll_res.core_signing_public_key);
    let sync_res = agent_client
        .sync_policies(enroll_res.agent_id.clone(), 0)
        .await?;

    let verified_policies = policy_sync.verify_and_apply_envelopes(&sync_res.signed_policies)?;
    assert_eq!(verified_policies.len(), 1);
    assert_eq!(verified_policies[0].policy_id, "gp-e2e-01");
    assert!(sync_res.latest_policy_version >= 1);

    // 6. Test File Encryption at Guard Point (both V2 passphrase and V3 HSM-wrapped DEK)
    let plain_file = target_path.join("sensitive_data.txt");
    let enc_file = backing_path.join("sensitive_data.enc");
    let restored_file = target_path.join("restored_data.txt");

    fs::write(&plain_file, b"TOP_SECRET_ENTERPRISE_DATABASE_PAYLOAD_12345")?;
    let dek = generate_key_256();

    FileGuard::encrypt_file(&plain_file, &enc_file, &kek_meta.key_id, &dek)?;
    assert!(enc_file.exists());

    FileGuard::decrypt_file(&enc_file, &restored_file, &dek)?;
    let restored_content = fs::read(&restored_file)?;
    assert_eq!(
        restored_content,
        b"TOP_SECRET_ENTERPRISE_DATABASE_PAYLOAD_12345"
    );

    // 7. Verify Process Credential Authorizer
    let auth_ctx = ProcessContext {
        pid: 100,
        uid: 1000,
        gid: 1000,
        binary_path: "/usr/bin/app".to_string(),
        binary_sha256: "abc".to_string(),
    };
    let (authorized, _) =
        Authorizer::is_authorized(&policy, &auth_ctx, PermissionAction::ActionRead);
    assert!(authorized, "UID 1000 should be authorized");

    let unauth_ctx = ProcessContext {
        pid: 101,
        uid: 1001,
        gid: 1001,
        binary_path: "/usr/bin/unauth".to_string(),
        binary_sha256: "xyz".to_string(),
    };
    let (denied, _) = Authorizer::is_authorized(&policy, &unauth_ctx, PermissionAction::ActionRead);
    assert!(!denied, "UID 1001 should be denied");

    let root_unauth_ctx = ProcessContext {
        pid: 102,
        uid: 0,
        gid: 0,
        binary_path: "/bin/bash".to_string(),
        binary_sha256: "root_hash".to_string(),
    };
    let (root_denied, reason) =
        Authorizer::is_authorized(&policy, &root_unauth_ctx, PermissionAction::ActionRead);
    assert!(
        !root_denied,
        "Root without explicit rule must be denied by deny_root_unauthorized"
    );
    assert!(reason.unwrap().contains("deny_root_unauthorized"));

    // 8. Agent Audits Compliance and Reports to Core
    let compliance_items = ComplianceAuditor::audit_all(&verified_policies, &HashMap::new());
    assert_eq!(compliance_items.len(), 1);
    assert_eq!(compliance_items[0].status, "COMPLIANT");

    let comp_res = agent_client
        .report_compliance(enroll_res.agent_id.clone(), compliance_items)
        .await?;
    assert!(comp_res.recorded);

    // 9. Verify Core Audit Ledger Chain Integrity
    let state_guard = core_state.read().await;
    assert!(state_guard.audit_ledger.verify_chain()?);
    assert!(state_guard.audit_ledger.entries().len() >= 2);

    // 10. Test Full Disaster Recovery Backup & Restore into a clean directory
    let dr_pass = SecretBuffer::from_str("disaster_recovery_secure_password_test");
    let (dr_archive, sha256) =
        create_full_dr_backup(&core_base_dir, &state_guard.vault_db, &dr_pass)?;
    assert_eq!(sha256.len(), 64);

    let restored_dir = tempdir()?;
    let restored_db = restore_full_dr_backup(&dr_archive, &dr_pass, restored_dir.path())?;
    assert_eq!(restored_db.vault_name, "e2e-vault");
    assert_eq!(restored_db.shamir_shares, 5);
    assert_eq!(restored_db.shamir_threshold, 3);
    assert!(restored_dir.path().join("policies.json").exists());
    assert!(restored_dir.path().join("agents.json").exists());
    assert!(restored_dir.path().join("pki.json").exists());
    assert!(restored_dir.path().join("signing_key.hex").exists());
    assert!(restored_dir.path().join("audit.log").exists());

    Ok(())
}

#[tokio::test]
async fn test_mtls_push_streaming_hsm_v3_and_key_info() -> Result<()> {
    let temp_core_dir = tempdir()?;
    let core_base_dir = temp_core_dir.path().to_path_buf();

    let mut hsm = SoftwareHsm::new();
    hsm.init(generate_key_256())?;
    let kek_meta = hsm.generate_key("mtls-kek", KeyType::Aes256Gcm, HashMap::new())?;

    let vault_storage = VaultStorage::new(core_base_dir.join("vault.json"));
    let vault_db = VaultDatabase::new("mtls-vault", hex::encode(generate_salt()), "tpm2".into());
    vault_storage.save(&vault_db)?;

    let policy_store = PolicyStore::new();
    let policy_signer = PolicySigner::generate();
    let mut agent_registry = AgentRegistry::new();
    let audit_ledger = AuditLedger::open_or_create(&core_base_dir.join("audit.log"))?;
    let mut pki = InternalCertificateAuthority::generate_or_load(&core_base_dir.join("pki.json"))?;

    // Issue server cert + CSR-signed client cert for mTLS
    let (server_cert_pem, server_key_pem) =
        pki.ensure_server_certificate(&[], &core_base_dir.join("pki.json"))?;
    let ca_cert_pem = pki.ca_cert_pem.clone();

    let (client_csr_pem, client_key_pem) = AgentClient::generate_csr("mtls-node-01")?;
    let (client_cert_pem, _) = pki.sign_client_csr(&client_csr_pem)?;
    let agent = agent_registry.register_agent(
        "agent-mtls-01".to_string(),
        "mtls-node-01".to_string(),
        "linux".to_string(),
    );

    let core_state = Arc::new(RwLock::new(CoreState {
        hsm,
        vault_storage,
        vault_db,
        policy_store,
        policy_signer: policy_signer.clone(),
        agent_registry,
        audit_ledger,
        pki,
        base_dir: core_base_dir.clone(),
    }));
    core_state.write().await.persist()?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;
    let server_core = HecateCoreServer::new(core_state.clone());

    let tls_cfg = ServerTlsConfig::new()
        .identity(Identity::from_pem(server_cert_pem, server_key_pem))
        .client_ca_root(Certificate::from_pem(ca_cert_pem.clone()));

    let server_handle = server_core.clone();
    tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(tls_cfg)
            .unwrap()
            .add_service(AdminServiceServer::new(server_handle.clone()))
            .add_service(AgentServiceServer::new(server_handle.clone()))
            .add_service(HsmCryptoServiceServer::new(server_handle))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(80)).await;
    let mtls_url = format!("https://{}", local_addr);

    // 1. Client WITHOUT client cert must be rejected by mTLS server
    let no_cert_res =
        AgentClient::connect_tls(mtls_url.clone(), &ca_cert_pem, None, "localhost").await;
    if let Ok(mut client) = no_cert_res {
        assert!(
            client.heartbeat(agent.agent_id.clone(), 0).await.is_err(),
            "mTLS server must reject RPC without client certificate"
        );
    }

    // 2. Client WITH CA-signed client cert succeeds over mTLS
    let mut mtls_client = AgentClient::connect_auto(
        mtls_url.clone(),
        Some(&ca_cert_pem),
        Some(&client_cert_pem),
        Some(&client_key_pem),
    )
    .await?;

    let hb = mtls_client.heartbeat(agent.agent_id.clone(), 0).await?;
    assert!(hb.acknowledge);

    // 3. Verify GetKeyInfo returns accurate proto KeyType, KeyState, and non-zero timestamps
    let key_info = server_core
        .get_key_info(Request::new(GetKeyInfoRequest {
            key_id: kek_meta.key_id.clone(),
        }))
        .await?
        .into_inner();
    assert_eq!(key_info.key_type, ProtoKeyType::Aes256Gcm as i32);
    assert_eq!(key_info.state, ProtoKeyState::Active as i32);
    assert!(key_info.created_at > 0);
    assert!(key_info.updated_at > 0);

    // 4. Verify V3 HSM-wrapped file envelope survives KEK rotation (v1 -> v2)
    let work_dir = tempdir()?;
    let src_file = work_dir.path().join("payload.bin");
    let enc_file = work_dir.path().join("payload.v3.enc");
    let dec_file = work_dir.path().join("payload.restored.bin");
    fs::write(&src_file, b"mTLS + HSM V3 Envelope Data Across Rotation")?;

    let file_dek = generate_key_256();
    let wrap_resp = mtls_client
        .wrap_key(kek_meta.key_id.clone(), file_dek.as_bytes())
        .await?;
    assert_eq!(wrap_resp.kek_version, 1);

    FileGuard::encrypt_file_hsm(
        &src_file,
        &enc_file,
        &kek_meta.key_id,
        wrap_resp.kek_version,
        &file_dek,
        &wrap_resp.wrapped_dek,
        &wrap_resp.nonce,
    )?;

    // Rotate KEK to v2 inside Core HSM
    core_state.write().await.hsm.rotate_key(&kek_meta.key_id)?;

    // Unwrap V3 file using pinned v1 KEK version over mTLS
    let hdr = FileGuard::read_v3_header(&enc_file)?;
    let unwrap_resp = mtls_client
        .unwrap_key(
            hdr.key_id.clone(),
            &hex::decode(&hdr.wrapped_dek_hex)?,
            &hex::decode(&hdr.wrap_nonce_hex)?,
            hdr.kek_version,
        )
        .await?;
    FileGuard::decrypt_file_hsm(
        &enc_file,
        &dec_file,
        &SecretBuffer::from_slice(&unwrap_resp.unwrapped_dek),
    )?;
    assert_eq!(
        fs::read(&dec_file)?,
        b"mTLS + HSM V3 Envelope Data Across Rotation"
    );

    // 5. Verify event-driven push over StreamPolicies (create policy -> pushed immediately -> revoke -> error)
    let (hb_tx, hb_rx) = mpsc::channel::<HeartbeatRequest>(4);
    let mut stream = mtls_client.stream_policies(hb_rx).await?;
    hb_tx
        .send(HeartbeatRequest {
            agent_id: agent.agent_id.clone(),
            timestamp: jiff::Timestamp::now().as_second(),
            active_guard_points: 0,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        })
        .await?;

    // Initial sync response (0 policies)
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.message())
        .await??
        .expect("initial stream message");
    assert_eq!(first.signed_policies.len(), 0);

    // Admin creates a policy -> server immediately broadcasts push update!
    server_core
        .create_policy(Request::new(CreatePolicyRequest {
            policy: Some(GuardPointPolicy {
                policy_id: "gp-stream-push".to_string(),
                policy_name: "Stream Push Test".to_string(),
                target_path: "/tmp/push".to_string(),
                backing_path: "/tmp/push_backing".to_string(),
                key_id: kek_meta.key_id.clone(),
                deny_root_unauthorized: true,
                rules: vec![],
                policy_version: 1,
                updated_at: 0,
            }),
        }))
        .await?;

    let pushed = tokio::time::timeout(std::time::Duration::from_secs(2), stream.message())
        .await??
        .expect("pushed policy update");
    assert_eq!(pushed.signed_policies.len(), 1);
    let mut sync_engine = PolicySynchronizer::new(policy_signer.public_key_hex());
    let applied = sync_engine.verify_and_apply_envelopes(&pushed.signed_policies)?;
    assert_eq!(applied[0].policy_id, "gp-stream-push");

    // Admin revokes agent -> server pushes PermissionDenied on stream & blocks future sync_policies
    server_core
        .revoke_agent(Request::new(RevokeAgentRequest {
            agent_id: agent.agent_id.clone(),
            reason: "Compromised node test".to_string(),
        }))
        .await?;

    let revoked_msg =
        tokio::time::timeout(std::time::Duration::from_secs(2), stream.message()).await?;
    assert!(
        revoked_msg.is_err(),
        "Revoked agent must receive PermissionDenied error on StreamPolicies"
    );

    // 6. Verify ExportAuditLogs timestamp filtering
    let future_ts = jiff::Timestamp::now().as_second() + 3600;
    let empty_audit = server_core
        .export_audit_logs(Request::new(AuditExportRequest {
            from_timestamp: future_ts,
            to_timestamp: 0,
        }))
        .await?
        .into_inner();
    assert!(empty_audit.records.is_empty());

    let all_audit = server_core
        .export_audit_logs(Request::new(AuditExportRequest {
            from_timestamp: 0,
            to_timestamp: 0,
        }))
        .await?
        .into_inner();
    assert!(all_audit.chain_integrity_valid);
    assert!(!all_audit.records.is_empty());

    Ok(())
}
