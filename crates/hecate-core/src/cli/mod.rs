use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "hecate-core",
    author = "Luciano",
    version,
    about = "Hecate Core — Enterprise Software HSM & Management System"
)]
pub struct Cli {
    #[arg(short, long, global = true)]
    pub data_dir: Option<String>,

    /// Master Key passphrase (also read from HECATE_MASTER_PASSPHRASE)
    #[arg(long, global = true, env = "HECATE_MASTER_PASSPHRASE")]
    pub master_passphrase: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize the Software HSM Master Key and Vault Storage
    Init {
        #[arg(short, long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "1")]
        shares: u8,
        #[arg(long, default_value = "1")]
        threshold: u8,
    },
    /// Start the Core gRPC + mTLS Management Server
    Server {
        #[arg(short, long, default_value = "127.0.0.1:50051")]
        listen: String,
        #[arg(long, default_value = "127.0.0.1:9090")]
        metrics_addr: String,
        /// Enable TLS on the gRPC server using the Internal Root CA
        #[arg(long, default_value_t = false)]
        tls: bool,
        /// Enable mutual TLS (requires valid CA-signed agent client certificates)
        #[arg(long, default_value_t = false)]
        mtls: bool,
        /// Additional DNS/IP Subject Alternative Names for the server TLS certificate
        #[arg(long, value_delimiter = ',')]
        tls_san: Vec<String>,
    },
    /// Key management operations
    Key {
        #[command(subcommand)]
        action: KeyCommands,
    },
    /// Guard point policy operations
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Agent registration and monitoring operations
    Agent {
        #[command(subcommand)]
        action: AgentCommands,
    },
    /// Compliance monitoring dashboard
    Compliance,
    /// Audit ledger verification and log inspection
    Audit {
        /// Filter audit entries by actor
        #[arg(long)]
        actor: Option<String>,
        /// Filter audit entries by action name
        #[arg(long)]
        action: Option<String>,
        /// Output audit ledger report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Disaster Recovery Backup and Restoration
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
    /// Shamir secret sharing disaster recovery quorum ceremony tools
    Recovery {
        #[command(subcommand)]
        action: RecoveryCommands,
    },
    /// Generate shell auto-completions
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Export Prometheus metrics on stdout or start a dedicated metrics listener
    Metrics {
        #[arg(short, long)]
        listen: Option<String>,
    },
    /// Launch the Interactive Terminal User Interface (TUI)
    Tui,
}

#[derive(Subcommand, Debug)]
pub enum KeyCommands {
    /// Generate a new key inside the HSM
    Create {
        #[arg(short, long)]
        alias: String,
        #[arg(short = 't', long, default_value = "aes256gcm")]
        key_type: String,
    },
    /// Rotate an existing key to a new version (retaining prior versions for decrypt/unwrap)
    Rotate {
        #[arg(short, long)]
        id: String,
    },
    /// Inspect detailed metadata and retained versions for a key
    Info {
        #[arg(short, long)]
        id: String,
    },
    /// Transition an Active key to Deactivated (decrypt/unwrap/verify only)
    Deactivate {
        #[arg(short, long)]
        id: String,
    },
    /// Mark a key as Compromised (blocks all cryptographic operations)
    Compromise {
        #[arg(short, long)]
        id: String,
    },
    /// Securely destroy a key and wipe all version material
    Destroy {
        #[arg(short, long)]
        id: String,
    },
    /// List all HSM keys
    List,
}

#[derive(Subcommand, Debug)]
pub enum PolicyCommands {
    /// Add or update a Guard Point policy
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        target_path: String,
        #[arg(long)]
        backing_path: String,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        deny_root: bool,
        #[arg(long, value_delimiter = ',')]
        uids: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        binary_hashes: Vec<String>,
        #[arg(long, default_value = "readwrite")]
        action: String,
    },
    /// Append an access control rule to an existing Guard Point policy
    AddRule {
        #[arg(long)]
        policy_id: String,
        #[arg(long)]
        rule_id: String,
        /// Subject type: uid, gid, user, or binary_hash
        #[arg(long, default_value = "uid")]
        subject_type: String,
        #[arg(long)]
        identifier: String,
        #[arg(long, default_value = "readwrite")]
        action: String,
        /// Deny matching process context instead of allowing
        #[arg(long, default_value_t = false)]
        deny: bool,
    },
    /// Remove a Guard Point policy by ID
    Remove {
        #[arg(short, long)]
        id: String,
    },
    /// List all Guard Point policies
    List,
}

#[derive(Subcommand, Debug)]
pub enum AgentCommands {
    /// Generate a One-Time Enrollment Token (OTET) for a new agent node
    Token {
        #[arg(long)]
        hostname: String,
        #[arg(short, long, default_value_t = 3600)]
        validity_seconds: i64,
    },
    /// List enrolled agents and their current compliance status
    List,
    /// Revoke an agent's access
    Revoke {
        #[arg(short, long)]
        id: String,
        #[arg(short, long)]
        reason: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum BackupCommands {
    /// Create an encrypted Disaster Recovery backup archive (.hct)
    Create {
        #[arg(short, long)]
        out: String,
        /// Backup encryption passphrase (also read from HECATE_BACKUP_PASSPHRASE)
        #[arg(short, long, env = "HECATE_BACKUP_PASSPHRASE")]
        passphrase: Option<String>,
    },
    /// Restore the Core from an encrypted Disaster Recovery backup (.hct)
    Restore {
        #[arg(short, long)]
        file: String,
        /// Backup decryption passphrase (also read from HECATE_BACKUP_PASSPHRASE)
        #[arg(short, long, env = "HECATE_BACKUP_PASSPHRASE")]
        passphrase: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum RecoveryCommands {
    /// Validate syntax and metadata of a single Shamir recovery share token
    VerifyShare {
        #[arg(short, long)]
        share: String,
    },
    /// Reconstruct Master Key from k-of-n Shamir shares, verify HSM unlock, and optionally re-key vault
    Reconstruct {
        /// Comma-separated HCT-SHR-... share tokens
        #[arg(short, long, value_delimiter = ',')]
        shares: Vec<String>,
        /// Optional new Master Key passphrase to re-encrypt the HSM state
        #[arg(long)]
        new_passphrase: Option<String>,
    },
}
