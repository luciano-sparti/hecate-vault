use crate::agents::AgentRegistry;
use crate::audit::AuditLedger;
use crate::ha::backup::{create_full_dr_backup, restore_full_dr_backup};
use crate::pki::InternalCertificateAuthority;
use crate::policy::PolicyStore;
use crate::secrets::{VaultDatabase, VaultStorage};
use anyhow::Result;
use hecate_crypto::{PolicySigner, SecretBuffer, SoftwareHsm, generate_key_256};
use hecate_protocol::admin::admin_service_server::AdminService;
use hecate_protocol::admin::*;
use hecate_protocol::agent::agent_service_server::AgentService;
use hecate_protocol::agent::*;
use hecate_protocol::hsm::hsm_crypto_service_server::HsmCryptoService;
use hecate_protocol::hsm::*;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, broadcast};
use tonic::{Request, Response, Status};

pub struct CoreState {
    pub hsm: SoftwareHsm,
    pub vault_storage: VaultStorage,
    pub vault_db: VaultDatabase,
    pub policy_store: PolicyStore,
    pub policy_signer: PolicySigner,
    pub agent_registry: AgentRegistry,
    pub audit_ledger: AuditLedger,
    pub pki: InternalCertificateAuthority,
    pub base_dir: PathBuf,
}

impl CoreState {
    pub fn persist(&mut self) -> Result<()> {
        if let Ok((enc_hex, nonce_hex)) = self.hsm.export_encrypted_keys() {
            self.vault_db.encrypted_hsm_state_hex = Some(enc_hex);
            self.vault_db.hsm_nonce_hex = Some(nonce_hex);
        }
        self.vault_storage.save(&self.vault_db)?;
        self.policy_store
            .save(&self.base_dir.join("policies.json"))?;
        self.agent_registry
            .save(&self.base_dir.join("agents.json"))?;
        Ok(())
    }

    pub fn reload_from_disk(&mut self) {
        let agents_path = self.base_dir.join("agents.json");
        if agents_path.exists()
            && let Ok(reg) = AgentRegistry::load_or_create(&agents_path)
        {
            self.agent_registry = reg;
        }
        let policies_path = self.base_dir.join("policies.json");
        if policies_path.exists()
            && let Ok(store) = PolicyStore::load_or_create(&policies_path)
        {
            self.policy_store = store;
        }
        let _ = self.audit_ledger.reload();
    }
}

fn to_proto_key_type(kt: hecate_crypto::KeyType) -> i32 {
    match kt {
        hecate_crypto::KeyType::Aes256Gcm => KeyType::Aes256Gcm as i32,
        hecate_crypto::KeyType::ChaCha20Poly1305 => KeyType::Chacha20Poly1305 as i32,
        hecate_crypto::KeyType::HmacSha256 => KeyType::HmacSha256 as i32,
    }
}

fn to_proto_key_state(ks: hecate_crypto::KeyState) -> i32 {
    match ks {
        hecate_crypto::KeyState::PreActive => KeyState::PreActive as i32,
        hecate_crypto::KeyState::Active => KeyState::Active as i32,
        hecate_crypto::KeyState::Deactivated => KeyState::Deactivated as i32,
        hecate_crypto::KeyState::Compromised => KeyState::Compromised as i32,
        hecate_crypto::KeyState::Destroyed => KeyState::Destroyed as i32,
    }
}

fn parse_rfc3339_seconds(ts: &str) -> i64 {
    ts.parse::<jiff::Timestamp>()
        .map(|t| t.as_second())
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct HecateCoreServer {
    state: Arc<RwLock<CoreState>>,
    metrics: Arc<crate::metrics::HecateMetrics>,
    policy_broadcast: broadcast::Sender<u32>,
}

impl HecateCoreServer {
    pub fn new(state: Arc<RwLock<CoreState>>) -> Self {
        Self::with_metrics(state, Arc::new(crate::metrics::HecateMetrics::new()))
    }

    pub fn with_metrics(
        state: Arc<RwLock<CoreState>>,
        metrics: Arc<crate::metrics::HecateMetrics>,
    ) -> Self {
        let (policy_broadcast, _) = broadcast::channel(64);
        Self {
            state,
            metrics,
            policy_broadcast,
        }
    }

    pub fn metrics(&self) -> Arc<crate::metrics::HecateMetrics> {
        self.metrics.clone()
    }

    /// Notify all streaming agents of a policy or revocation state change.
    pub fn notify_policy_change(&self, version: u32) {
        let _ = self.policy_broadcast.send(version);
    }
}

#[tonic::async_trait]
impl HsmCryptoService for HecateCoreServer {
    async fn generate_key(
        &self,
        request: Request<GenerateKeyRequest>,
    ) -> Result<Response<GenerateKeyResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;

        let key_type = match req.key_type() {
            KeyType::Aes256Gcm => hecate_crypto::KeyType::Aes256Gcm,
            KeyType::Chacha20Poly1305 => hecate_crypto::KeyType::ChaCha20Poly1305,
            KeyType::HmacSha256 => hecate_crypto::KeyType::HmacSha256,
            KeyType::Unspecified => hecate_crypto::KeyType::Aes256Gcm,
        };

        let meta = state
            .hsm
            .generate_key(&req.key_alias, key_type, req.tags)
            .map_err(|e| Status::internal(e.to_string()))?;

        state
            .audit_ledger
            .append(
                "GENERATE_KEY",
                "admin",
                &format!("Key ID: {}, Alias: {}", meta.key_id, meta.key_alias),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();

        self.metrics
            .record_crypto_op("generate_key", &meta.key_id)
            .await;

        Ok(Response::new(GenerateKeyResponse {
            key_id: meta.key_id,
            version: meta.current_version,
            state: to_proto_key_state(meta.state),
        }))
    }

    async fn wrap_key(
        &self,
        request: Request<WrapKeyRequest>,
    ) -> Result<Response<WrapKeyResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        let dek = SecretBuffer::from_slice(&req.dek_to_wrap);
        let (wrapped, nonce, kek_version) = state
            .hsm
            .wrap_key(&req.kek_id, &dek)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.metrics.record_crypto_op("wrap_key", &req.kek_id).await;

        Ok(Response::new(WrapKeyResponse {
            wrapped_dek: wrapped,
            nonce,
            kek_version,
        }))
    }

    async fn unwrap_key(
        &self,
        request: Request<UnwrapKeyRequest>,
    ) -> Result<Response<UnwrapKeyResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        let version = if req.kek_version == 0 {
            None
        } else {
            Some(req.kek_version)
        };
        let unwrapped = state
            .hsm
            .unwrap_key_version(&req.kek_id, &req.wrapped_dek, &req.nonce, version)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.metrics
            .record_crypto_op("unwrap_key", &req.kek_id)
            .await;

        Ok(Response::new(UnwrapKeyResponse {
            unwrapped_dek: unwrapped.as_bytes().to_vec(),
        }))
    }

    async fn encrypt(
        &self,
        request: Request<EncryptRequest>,
    ) -> Result<Response<EncryptResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        let (ciphertext, nonce, version) = state
            .hsm
            .encrypt(
                &req.key_id,
                &SecretBuffer::from_slice(&req.plaintext),
                &req.aad,
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        self.metrics.record_crypto_op("encrypt", &req.key_id).await;

        Ok(Response::new(EncryptResponse {
            ciphertext,
            nonce,
            tag: Vec::new(),
            key_version: version,
        }))
    }

    async fn decrypt(
        &self,
        request: Request<DecryptRequest>,
    ) -> Result<Response<DecryptResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        let version = if req.key_version == 0 {
            None
        } else {
            Some(req.key_version)
        };
        let decrypted = state
            .hsm
            .decrypt_version(&req.key_id, &req.ciphertext, &req.nonce, &req.aad, version)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.metrics.record_crypto_op("decrypt", &req.key_id).await;

        Ok(Response::new(DecryptResponse {
            plaintext: decrypted.as_bytes().to_vec(),
        }))
    }

    async fn rotate_key(
        &self,
        request: Request<RotateKeyRequest>,
    ) -> Result<Response<RotateKeyResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;

        let new_version = state
            .hsm
            .rotate_key(&req.key_id)
            .map_err(|e| Status::internal(e.to_string()))?;

        state
            .audit_ledger
            .append(
                "ROTATE_KEY",
                "admin",
                &format!("Key ID: {}, New Version: {}", req.key_id, new_version),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();

        self.metrics
            .record_crypto_op("rotate_key", &req.key_id)
            .await;

        Ok(Response::new(RotateKeyResponse {
            key_id: req.key_id,
            new_version,
        }))
    }

    async fn get_key_info(
        &self,
        request: Request<GetKeyInfoRequest>,
    ) -> Result<Response<GetKeyInfoResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        let meta = state
            .hsm
            .get_key_metadata(&req.key_id)
            .ok_or_else(|| Status::not_found(format!("Key '{}' not found", req.key_id)))?;

        Ok(Response::new(GetKeyInfoResponse {
            key_id: meta.key_id,
            key_alias: meta.key_alias,
            key_type: to_proto_key_type(meta.key_type),
            current_version: meta.current_version,
            state: to_proto_key_state(meta.state),
            created_at: parse_rfc3339_seconds(&meta.created_at),
            updated_at: parse_rfc3339_seconds(&meta.updated_at),
        }))
    }

    async fn destroy_key(
        &self,
        request: Request<DestroyKeyRequest>,
    ) -> Result<Response<DestroyKeyResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;

        state
            .hsm
            .destroy_key(&req.key_id)
            .map_err(|e| Status::internal(e.to_string()))?;

        state
            .audit_ledger
            .append("DESTROY_KEY", "admin", &format!("Key ID: {}", req.key_id))
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();

        Ok(Response::new(DestroyKeyResponse {
            success: true,
            destroyed_at: jiff::Timestamp::now().as_second(),
        }))
    }
}

#[tonic::async_trait]
impl AgentService for HecateCoreServer {
    async fn enroll_agent(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;
        state.reload_from_disk();

        let agent_id = state
            .agent_registry
            .validate_and_consume_token(&req.one_time_token)
            .map_err(|e| Status::unauthenticated(e.to_string()))?;

        let (client_cert_pem, cert_expires_at) = if !req.client_csr.trim().is_empty() {
            state
                .pki
                .sign_client_csr(&req.client_csr)
                .map_err(|e| Status::invalid_argument(e.to_string()))?
        } else {
            let (cert_pem, _, expires) = state
                .pki
                .issue_client_certificate(&req.hostname, &agent_id)
                .map_err(|e| Status::internal(e.to_string()))?;
            (cert_pem, expires)
        };

        state.agent_registry.register_agent(
            agent_id.clone(),
            req.hostname.clone(),
            req.os_info.clone(),
        );

        state
            .audit_ledger
            .append(
                "ENROLL_AGENT",
                &agent_id,
                &format!("Agent enrolled: hostname={}", req.hostname),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();

        Ok(Response::new(EnrollResponse {
            agent_id,
            client_certificate_pem: client_cert_pem,
            ca_certificate_pem: state.pki.ca_cert_pem.clone(),
            core_signing_public_key: state.policy_signer.public_key_hex(),
            cert_expires_at,
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let req = request.into_inner();
        self.metrics.record_heartbeat();
        let mut state = self.state.write().await;
        state.reload_from_disk();

        state
            .agent_registry
            .record_heartbeat(&req.agent_id)
            .map_err(|e| Status::unauthenticated(e.to_string()))?;

        let policy_update_available = state.policy_store.sequence_number() > 0;

        Ok(Response::new(HeartbeatResponse {
            acknowledge: true,
            policy_update_available,
        }))
    }

    async fn sync_policies(
        &self,
        request: Request<SyncPolicyRequest>,
    ) -> Result<Response<SyncPolicyResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;
        state.reload_from_disk();

        if !req.agent_id.is_empty()
            && let Some(agent) = state.agent_registry.get_registered_agent(&req.agent_id)
            && agent.is_revoked
        {
            return Err(Status::permission_denied(
                "Agent certificate has been revoked",
            ));
        }

        let signer = state.policy_signer.clone();
        let envelopes = state
            .policy_store
            .sign_policies(&signer)
            .map_err(|e| Status::internal(e.to_string()))?;
        let latest_policy_version = state.policy_store.sequence_number();

        Ok(Response::new(SyncPolicyResponse {
            signed_policies: envelopes,
            latest_policy_version,
        }))
    }

    type StreamPoliciesStream = std::pin::Pin<
        Box<
            dyn tonic::codegen::tokio_stream::Stream<Item = Result<SyncPolicyResponse, Status>>
                + Send
                + 'static,
        >,
    >;

    async fn stream_policies(
        &self,
        request: Request<tonic::Streaming<HeartbeatRequest>>,
    ) -> Result<Response<Self::StreamPoliciesStream>, Status> {
        let mut in_stream = request.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let state = self.state.clone();
        let metrics = self.metrics.clone();
        let mut policy_rx = self.policy_broadcast.subscribe();

        tokio::spawn(async move {
            let mut connected_agent_id: Option<String> = None;

            loop {
                tokio::select! {
                    msg = in_stream.message() => {
                        match msg {
                            Ok(Some(heartbeat)) => {
                                metrics.record_heartbeat();
                                connected_agent_id = Some(heartbeat.agent_id.clone());
                                let mut st = state.write().await;
                                st.reload_from_disk();
                                if let Err(e) = st.agent_registry.record_heartbeat(&heartbeat.agent_id) {
                                    let _ = tx.send(Err(Status::permission_denied(e.to_string()))).await;
                                    break;
                                }
                                let signer = st.policy_signer.clone();
                                if let Ok(envelopes) = st.policy_store.sign_policies(&signer) {
                                    let latest_policy_version = st.policy_store.sequence_number();
                                    let resp = SyncPolicyResponse {
                                        signed_policies: envelopes,
                                        latest_policy_version,
                                    };
                                    if tx.send(Ok(resp)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    event = policy_rx.recv() => {
                        match event {
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                                let mut st = state.write().await;
                                st.reload_from_disk();
                                if let Some(ref aid) = connected_agent_id
                                    && let Some(agent) = st.agent_registry.get_registered_agent(aid)
                                        && agent.is_revoked {
                                            let _ = tx.send(Err(Status::permission_denied("Agent certificate has been revoked"))).await;
                                            break;
                                        }
                                let signer = st.policy_signer.clone();
                                if let Ok(envelopes) = st.policy_store.sign_policies(&signer) {
                                    let latest_policy_version = st.policy_store.sequence_number();
                                    let resp = SyncPolicyResponse {
                                        signed_policies: envelopes,
                                        latest_policy_version,
                                    };
                                    if tx.send(Ok(resp)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        let out_stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        Ok(Response::new(
            Box::pin(out_stream) as Self::StreamPoliciesStream
        ))
    }

    async fn report_compliance(
        &self,
        request: Request<ComplianceReportRequest>,
    ) -> Result<Response<ComplianceReportResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;
        state.reload_from_disk();

        if let Some(agent) = state.agent_registry.get_registered_agent(&req.agent_id)
            && agent.is_revoked
        {
            return Err(Status::permission_denied(
                "Agent certificate has been revoked",
            ));
        }

        state
            .agent_registry
            .update_compliance(&req.agent_id, req.items)
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();

        Ok(Response::new(ComplianceReportResponse { recorded: true }))
    }

    async fn fetch_guard_key(
        &self,
        request: Request<GuardKeyRequest>,
    ) -> Result<Response<GuardKeyResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        if !req.agent_id.is_empty()
            && let Some(agent) = state.agent_registry.get_registered_agent(&req.agent_id)
            && agent.is_revoked
        {
            return Err(Status::permission_denied(
                "Agent certificate has been revoked",
            ));
        }

        let (wrapped, nonce, version) = state
            .hsm
            .wrap_key(&req.key_id, &generate_key_256())
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(GuardKeyResponse {
            wrapped_dek: wrapped,
            nonce,
            key_version: version,
        }))
    }
}

#[tonic::async_trait]
impl AdminService for HecateCoreServer {
    async fn generate_enrollment_token(
        &self,
        request: Request<GenerateTokenRequest>,
    ) -> Result<Response<GenerateTokenResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;
        state.reload_from_disk();

        let token = state
            .agent_registry
            .generate_token(&req.agent_hostname, req.validity_seconds);

        state
            .audit_ledger
            .append(
                "GENERATE_TOKEN",
                "admin",
                &format!("Token generated for {}", req.agent_hostname),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();

        Ok(Response::new(GenerateTokenResponse {
            token: token.token,
            expires_at: token.expires_at,
        }))
    }

    async fn list_agents(
        &self,
        _request: Request<ListAgentsRequest>,
    ) -> Result<Response<ListAgentsResponse>, Status> {
        let mut state = self.state.write().await;
        state.reload_from_disk();
        let agents = state.agent_registry.list_agents();
        Ok(Response::new(ListAgentsResponse { agents }))
    }

    async fn revoke_agent(
        &self,
        request: Request<RevokeAgentRequest>,
    ) -> Result<Response<RevokeAgentResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;
        state.reload_from_disk();

        state
            .agent_registry
            .revoke_agent(&req.agent_id)
            .map_err(|e| Status::not_found(e.to_string()))?;

        state
            .audit_ledger
            .append(
                "REVOKE_AGENT",
                "admin",
                &format!("Revoked agent {}: {}", req.agent_id, req.reason),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let seq = state.policy_store.sequence_number();
        let _ = state.persist();
        drop(state);

        self.notify_policy_change(seq);

        Ok(Response::new(RevokeAgentResponse { success: true }))
    }

    async fn create_policy(
        &self,
        request: Request<CreatePolicyRequest>,
    ) -> Result<Response<CreatePolicyResponse>, Status> {
        let req = request.into_inner();
        let policy = req
            .policy
            .ok_or_else(|| Status::invalid_argument("Missing policy payload"))?;

        let mut state = self.state.write().await;
        state.reload_from_disk();
        let id = state.policy_store.add_or_update_policy(policy);
        let seq = state.policy_store.sequence_number();

        state
            .audit_ledger
            .append(
                "CREATE_POLICY",
                "admin",
                &format!("Created policy ID: {}", id),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();
        drop(state);

        self.notify_policy_change(seq);

        Ok(Response::new(CreatePolicyResponse { policy_id: id }))
    }

    async fn update_policy(
        &self,
        request: Request<UpdatePolicyRequest>,
    ) -> Result<Response<UpdatePolicyResponse>, Status> {
        let req = request.into_inner();
        let policy = req
            .policy
            .ok_or_else(|| Status::invalid_argument("Missing policy payload"))?;

        let mut state = self.state.write().await;
        state.reload_from_disk();
        let id = state.policy_store.add_or_update_policy(policy);
        let new_version = state
            .policy_store
            .get_policy(&id)
            .map(|p| p.policy_version)
            .unwrap_or(1);
        let seq = state.policy_store.sequence_number();

        state
            .audit_ledger
            .append(
                "UPDATE_POLICY",
                "admin",
                &format!("Updated policy ID: {} (v{})", id, new_version),
            )
            .map_err(|e| Status::internal(e.to_string()))?;

        let _ = state.persist();
        drop(state);

        self.notify_policy_change(seq);

        Ok(Response::new(UpdatePolicyResponse {
            success: true,
            new_version,
        }))
    }

    async fn list_policies(
        &self,
        _request: Request<ListPoliciesRequest>,
    ) -> Result<Response<ListPoliciesResponse>, Status> {
        let mut state = self.state.write().await;
        state.reload_from_disk();
        let policies = state.policy_store.list_policies();
        Ok(Response::new(ListPoliciesResponse { policies }))
    }

    async fn get_compliance_dashboard(
        &self,
        _request: Request<ComplianceDashboardRequest>,
    ) -> Result<Response<ComplianceDashboardResponse>, Status> {
        let mut state = self.state.write().await;
        state.reload_from_disk();
        let agents = state.agent_registry.list_agents();
        let total = agents.len() as u32;
        let compliant = agents
            .iter()
            .filter(|a| a.compliance_status == "COMPLIANT")
            .count() as u32;
        let non_compliant = total.saturating_sub(compliant);

        Ok(Response::new(ComplianceDashboardResponse {
            total_agents: total,
            compliant_agents: compliant,
            non_compliant_agents: non_compliant,
            agent_details: agents,
        }))
    }

    async fn export_audit_logs(
        &self,
        request: Request<AuditExportRequest>,
    ) -> Result<Response<AuditExportResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;
        let records = state
            .audit_ledger
            .entries()
            .iter()
            .filter(|e| {
                let ts = parse_rfc3339_seconds(&e.timestamp);
                let after_from = req.from_timestamp <= 0 || ts >= req.from_timestamp;
                let before_to = req.to_timestamp <= 0 || ts <= req.to_timestamp;
                after_from && before_to
            })
            .map(|e| AuditRecord {
                index: e.index,
                timestamp: e.timestamp.clone(),
                action: e.action.clone(),
                actor: e.actor.clone(),
                details: e.details.clone(),
                prev_hash: e.prev_hash.clone(),
                entry_hash: e.entry_hash.clone(),
            })
            .collect();

        let chain_valid = state.audit_ledger.verify_chain().unwrap_or(false);

        Ok(Response::new(AuditExportResponse {
            records,
            chain_integrity_valid: chain_valid,
        }))
    }

    async fn create_backup(
        &self,
        request: Request<CreateBackupRequest>,
    ) -> Result<Response<CreateBackupResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;

        let (archive, sha256) = create_full_dr_backup(
            &state.base_dir,
            &state.vault_db,
            &SecretBuffer::from_str(&req.backup_passphrase),
        )
        .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(CreateBackupResponse {
            encrypted_archive: archive,
            archive_sha256: sha256,
        }))
    }

    async fn restore_backup(
        &self,
        request: Request<RestoreBackupRequest>,
    ) -> Result<Response<RestoreBackupResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;

        let db = restore_full_dr_backup(
            &req.encrypted_archive,
            &SecretBuffer::from_str(&req.backup_passphrase),
            &state.base_dir,
        )
        .map_err(|e| Status::internal(e.to_string()))?;

        state.vault_db = db;
        state.reload_from_disk();
        state
            .persist()
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(RestoreBackupResponse {
            success: true,
            message: "Full Core disaster recovery bundle restored successfully".to_string(),
        }))
    }
}
