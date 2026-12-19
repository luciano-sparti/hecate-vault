use anyhow::{Result, anyhow};
use hecate_protocol::agent::agent_service_client::AgentServiceClient;
use hecate_protocol::agent::*;
use hecate_protocol::hsm::hsm_crypto_service_client::HsmCryptoServiceClient;
use hecate_protocol::hsm::{UnwrapKeyRequest, UnwrapKeyResponse, WrapKeyRequest, WrapKeyResponse};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Streaming;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

pub struct AgentClient {
    inner: AgentServiceClient<Channel>,
    hsm: HsmCryptoServiceClient<Channel>,
}

impl AgentClient {
    /// Connect to Hecate Core over plaintext HTTP/2.
    pub async fn connect(core_url: String) -> Result<Self> {
        let channel = Channel::from_shared(core_url)?.connect().await?;
        Ok(Self {
            inner: AgentServiceClient::new(channel.clone()),
            hsm: HsmCryptoServiceClient::new(channel),
        })
    }

    /// Connect to Hecate Core over TLS or mutual TLS (mTLS).
    pub async fn connect_tls(
        core_url: String,
        ca_cert_pem: &str,
        client_identity: Option<(&str, &str)>,
        domain_name: &str,
    ) -> Result<Self> {
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca_cert_pem))
            .domain_name(domain_name.to_string());

        if let Some((cert_pem, key_pem)) = client_identity {
            tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
        }

        let channel = Channel::from_shared(core_url)?
            .tls_config(tls)?
            .connect()
            .await?;

        Ok(Self {
            inner: AgentServiceClient::new(channel.clone()),
            hsm: HsmCryptoServiceClient::new(channel),
        })
    }

    /// Automatically choose TLS/mTLS for `https://` URLs or plaintext for `http://` URLs.
    pub async fn connect_auto(
        core_url: String,
        ca_cert_pem: Option<&str>,
        client_cert_pem: Option<&str>,
        client_key_pem: Option<&str>,
    ) -> Result<Self> {
        if core_url.starts_with("https://") {
            let ca = ca_cert_pem.ok_or_else(|| {
                anyhow!(
                    "HTTPS Core endpoint requires a CA certificate (--ca-cert or enrolled config)"
                )
            })?;
            let identity = match (client_cert_pem, client_key_pem) {
                (Some(c), Some(k)) if !c.is_empty() && !k.is_empty() => Some((c, k)),
                _ => None,
            };
            let domain = extract_tls_domain(&core_url);
            Self::connect_tls(core_url, ca, identity, &domain).await
        } else {
            Self::connect(core_url).await
        }
    }

    /// Generate a local agent private key and PEM Certificate Signing Request (CSR).
    pub fn generate_csr(hostname: &str) -> Result<(String, String)> {
        let key_pair =
            KeyPair::generate().map_err(|e| anyhow!("Failed to generate agent keypair: {}", e))?;
        let mut params = CertificateParams::default();
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .distinguished_name
            .push(DnType::CommonName, format!("hecate-agent-{}", hostname));
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Hecate Agent Node");

        let csr = params
            .serialize_request(&key_pair)
            .map_err(|e| anyhow!("Failed to generate CSR: {}", e))?;
        let csr_pem = csr
            .pem()
            .map_err(|e| anyhow!("Failed to encode CSR PEM: {}", e))?;
        Ok((csr_pem, key_pair.serialize_pem()))
    }

    pub async fn enroll(
        &mut self,
        token: String,
        hostname: String,
        os_info: String,
    ) -> Result<EnrollResponse> {
        self.enroll_with_csr(token, hostname, os_info, String::new())
            .await
    }

    pub async fn enroll_with_csr(
        &mut self,
        token: String,
        hostname: String,
        os_info: String,
        client_csr: String,
    ) -> Result<EnrollResponse> {
        let req = EnrollRequest {
            one_time_token: token,
            hostname,
            os_info,
            client_csr,
        };
        let res = self.inner.enroll_agent(req).await?;
        Ok(res.into_inner())
    }

    pub async fn heartbeat(
        &mut self,
        agent_id: String,
        active_guard_points: u32,
    ) -> Result<HeartbeatResponse> {
        let req = HeartbeatRequest {
            agent_id,
            timestamp: jiff::Timestamp::now().as_second(),
            active_guard_points,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let res = self.inner.heartbeat(req).await?;
        Ok(res.into_inner())
    }

    pub async fn sync_policies(
        &mut self,
        agent_id: String,
        version: u32,
    ) -> Result<SyncPolicyResponse> {
        let req = SyncPolicyRequest {
            agent_id,
            current_policy_version: version,
        };
        let res = self.inner.sync_policies(req).await?;
        Ok(res.into_inner())
    }

    /// Open a bidirectional `StreamPolicies` HTTP/2 stream for real-time policy push and revocation.
    pub async fn stream_policies(
        &mut self,
        heartbeat_rx: mpsc::Receiver<HeartbeatRequest>,
    ) -> Result<Streaming<SyncPolicyResponse>> {
        let outbound = ReceiverStream::new(heartbeat_rx);
        let res = self.inner.stream_policies(outbound).await?;
        Ok(res.into_inner())
    }

    pub async fn report_compliance(
        &mut self,
        agent_id: String,
        items: Vec<GuardPointCompliance>,
    ) -> Result<ComplianceReportResponse> {
        let req = ComplianceReportRequest {
            agent_id,
            timestamp: jiff::Timestamp::now().as_second(),
            items,
        };
        let res = self.inner.report_compliance(req).await?;
        Ok(res.into_inner())
    }

    pub async fn fetch_guard_key(
        &mut self,
        agent_id: String,
        policy_id: String,
        key_id: String,
    ) -> Result<GuardKeyResponse> {
        let req = GuardKeyRequest {
            agent_id,
            policy_id,
            key_id,
        };
        let res = self.inner.fetch_guard_key(req).await?;
        Ok(res.into_inner())
    }

    /// Wrap a DEK using a Core HSM Key Encryption Key (KEK).
    pub async fn wrap_key(&mut self, kek_id: String, dek: &[u8]) -> Result<WrapKeyResponse> {
        let res = self
            .hsm
            .wrap_key(WrapKeyRequest {
                kek_id,
                dek_to_wrap: dek.to_vec(),
            })
            .await?;
        Ok(res.into_inner())
    }

    /// Unwrap a DEK using a Core HSM Key Encryption Key (KEK), optionally pinning `kek_version`.
    pub async fn unwrap_key(
        &mut self,
        kek_id: String,
        wrapped_dek: &[u8],
        nonce: &[u8],
        kek_version: u32,
    ) -> Result<UnwrapKeyResponse> {
        let res = self
            .hsm
            .unwrap_key(UnwrapKeyRequest {
                kek_id,
                wrapped_dek: wrapped_dek.to_vec(),
                nonce: nonce.to_vec(),
                kek_version,
            })
            .await?;
        Ok(res.into_inner())
    }
}

fn extract_tls_domain(url: &str) -> String {
    let stripped = url
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host_port = stripped.split('/').next().unwrap_or("localhost");
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("localhost")
    } else {
        host_port.split(':').next().unwrap_or("localhost")
    };
    if host.is_empty() || host == "127.0.0.1" || host == "::1" {
        "localhost".to_string()
    } else {
        host.to_string()
    }
}
