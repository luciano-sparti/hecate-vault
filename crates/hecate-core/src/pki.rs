use anyhow::{Result, anyhow};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPkiStore {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    #[serde(default)]
    pub server_cert_pem: Option<String>,
    #[serde(default)]
    pub server_key_pem: Option<String>,
}

pub struct InternalCertificateAuthority {
    pub ca_cert_pem: String,
    ca_key_pair: KeyPair,
    ca_cert: Certificate,
    server_cert_pem: Option<String>,
    server_key_pem: Option<String>,
}

impl InternalCertificateAuthority {
    fn build_ca_params() -> CertificateParams {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        params.key_usages.push(KeyUsagePurpose::CrlSign);
        params
            .distinguished_name
            .push(DnType::CommonName, "Hecate Internal Root CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Hecate Security Ecosystem");
        params
    }

    pub fn generate_or_load(path: &Path) -> Result<Self> {
        if path.exists() {
            let contents = fs::read_to_string(path)?;
            let store: InternalPkiStore = serde_json::from_str(&contents)?;
            let key_pair = KeyPair::from_pem(&store.ca_key_pem)
                .map_err(|e| anyhow!("Failed to parse CA key PEM: {}", e))?;

            let ca_params = Self::build_ca_params();
            let ca_cert = ca_params
                .self_signed(&key_pair)
                .map_err(|e| anyhow!("Failed to rebuild CA certificate: {}", e))?;

            Ok(Self {
                ca_cert_pem: store.ca_cert_pem,
                ca_key_pair: key_pair,
                ca_cert,
                server_cert_pem: store.server_cert_pem,
                server_key_pem: store.server_key_pem,
            })
        } else {
            let ca_key_pair =
                KeyPair::generate().map_err(|e| anyhow!("Failed to generate CA keypair: {}", e))?;

            let ca_params = Self::build_ca_params();
            let ca_cert = ca_params
                .self_signed(&ca_key_pair)
                .map_err(|e| anyhow!("Failed to self-sign Root CA: {}", e))?;

            let ca_cert_pem = ca_cert.pem();
            let ca_key_pem = ca_key_pair.serialize_pem();

            let store = InternalPkiStore {
                ca_cert_pem: ca_cert_pem.clone(),
                ca_key_pem,
                server_cert_pem: None,
                server_key_pem: None,
            };

            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
                let _ = fs::write(parent.join("ca.pem"), &ca_cert_pem);
            }
            let serialized = serde_json::to_string_pretty(&store)?;
            fs::write(path, serialized)?;

            Ok(Self {
                ca_cert_pem,
                ca_key_pair,
                ca_cert,
                server_cert_pem: None,
                server_key_pem: None,
            })
        }
    }

    /// Issue a new X.509 server certificate signed by the Internal Root CA with the given SANs.
    pub fn issue_server_certificate(&self, sans: &[String]) -> Result<(String, String)> {
        let server_key_pair =
            KeyPair::generate().map_err(|e| anyhow!("Failed to generate server keypair: {}", e))?;

        let mut effective_sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        for san in sans {
            if !effective_sans.contains(san) {
                effective_sans.push(san.clone());
            }
        }

        let mut params = CertificateParams::new(effective_sans)
            .map_err(|e| anyhow!("Invalid server SANs: {}", e))?;
        params.is_ca = IsCa::NoCa;
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params
            .distinguished_name
            .push(DnType::CommonName, "hecate-core");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Hecate Security Ecosystem");

        let cert = params
            .signed_by(&server_key_pair, &self.ca_cert, &self.ca_key_pair)
            .map_err(|e| anyhow!("Failed to sign server certificate: {}", e))?;

        Ok((cert.pem(), server_key_pair.serialize_pem()))
    }

    /// Return cached server cert/key or generate and persist one if absent or custom SANs requested.
    pub fn ensure_server_certificate(
        &mut self,
        sans: &[String],
        pki_path: &Path,
    ) -> Result<(String, String)> {
        if sans.is_empty()
            && let (Some(cert), Some(key)) = (&self.server_cert_pem, &self.server_key_pem)
        {
            return Ok((cert.clone(), key.clone()));
        }

        let (cert_pem, key_pem) = self.issue_server_certificate(sans)?;
        self.server_cert_pem = Some(cert_pem.clone());
        self.server_key_pem = Some(key_pem.clone());

        let store = InternalPkiStore {
            ca_cert_pem: self.ca_cert_pem.clone(),
            ca_key_pem: self.ca_key_pair.serialize_pem(),
            server_cert_pem: self.server_cert_pem.clone(),
            server_key_pem: self.server_key_pem.clone(),
        };
        if let Some(parent) = pki_path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::write(parent.join("ca.pem"), &self.ca_cert_pem);
        }
        fs::write(pki_path, serde_json::to_string_pretty(&store)?)?;

        Ok((cert_pem, key_pem))
    }

    /// Issue a client certificate and private key pair (fallback when agent does not supply a CSR).
    pub fn issue_client_certificate(
        &self,
        hostname: &str,
        agent_id: &str,
    ) -> Result<(String, String, i64)> {
        let client_key_pair =
            KeyPair::generate().map_err(|e| anyhow!("Failed to generate client keypair: {}", e))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .distinguished_name
            .push(DnType::CommonName, format!("hecate-agent-{}", agent_id));
        params.distinguished_name.push(
            DnType::OrganizationName,
            format!("Hecate Agent Node {}", hostname),
        );

        let cert = params
            .signed_by(&client_key_pair, &self.ca_cert, &self.ca_key_pair)
            .map_err(|e| anyhow!("Failed to sign client certificate: {}", e))?;

        let client_cert_pem = cert.pem();
        let client_key_pem = client_key_pair.serialize_pem();
        let expires_at = jiff::Timestamp::now().as_second() + (90 * 86400); // 90 days

        Ok((client_cert_pem, client_key_pem, expires_at))
    }

    /// Sign an agent-generated PEM Certificate Signing Request (CSR) so client private keys never leave the agent.
    pub fn sign_client_csr(&self, csr_pem: &str) -> Result<(String, i64)> {
        let mut csr_params = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| anyhow!("Invalid client CSR PEM: {}", e))?;
        csr_params.params.is_ca = IsCa::NoCa;
        if !csr_params
            .params
            .key_usages
            .contains(&KeyUsagePurpose::DigitalSignature)
        {
            csr_params
                .params
                .key_usages
                .push(KeyUsagePurpose::DigitalSignature);
        }
        if !csr_params
            .params
            .extended_key_usages
            .contains(&ExtendedKeyUsagePurpose::ClientAuth)
        {
            csr_params
                .params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
        }

        let cert = csr_params
            .signed_by(&self.ca_cert, &self.ca_key_pair)
            .map_err(|e| anyhow!("Failed to sign client CSR: {}", e))?;

        let expires_at = jiff::Timestamp::now().as_second() + (90 * 86400);
        Ok((cert.pem(), expires_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_pki_ca_generation_and_client_cert_issuance() -> Result<()> {
        let dir = tempdir()?;
        let pki_path = dir.path().join("pki.json");

        // 1. Generate new CA
        let mut ca = InternalCertificateAuthority::generate_or_load(&pki_path)?;
        assert!(ca.ca_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(dir.path().join("ca.pem").exists());

        // 2. Issue server certificate with custom SAN
        let (srv_cert, srv_key) =
            ca.ensure_server_certificate(&["core.hecate.local".to_string()], &pki_path)?;
        assert!(srv_cert.contains("BEGIN CERTIFICATE"));
        assert!(srv_key.contains("BEGIN PRIVATE KEY"));

        // 3. Issue client certificate
        let (cert_pem, key_pem, expires_at) =
            ca.issue_client_certificate("node-test", "agent-101")?;
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(expires_at > jiff::Timestamp::now().as_second());

        // 4. Sign a client-generated CSR
        let client_key = KeyPair::generate()?;
        let mut csr_params = CertificateParams::new(vec!["node-csr".to_string()])?;
        csr_params
            .distinguished_name
            .push(DnType::CommonName, "hecate-agent-csr");
        let csr = csr_params.serialize_request(&client_key)?;
        let (signed_pem, csr_exp) = ca.sign_client_csr(&csr.pem()?)?;
        assert!(signed_pem.contains("BEGIN CERTIFICATE"));
        assert!(csr_exp > jiff::Timestamp::now().as_second());

        // 5. Load existing CA from disk
        let loaded_ca = InternalCertificateAuthority::generate_or_load(&pki_path)?;
        assert_eq!(ca.ca_cert_pem, loaded_ca.ca_cert_pem);

        Ok(())
    }
}
