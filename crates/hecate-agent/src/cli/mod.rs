use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "hecate-agent",
    author = "Luciano",
    version,
    about = "Hecate Agent — Endpoint Compliance & Guard Point Path Encryption Daemon"
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub config_dir: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Enroll the Agent with a Hecate Core cluster using a One-Time Enrollment Token
    Enroll {
        #[arg(short, long)]
        core: String,
        #[arg(short, long)]
        token: String,
        /// Optional path to Core Internal Root CA PEM (required for https:// TLS enrollment)
        #[arg(long)]
        ca_cert: Option<String>,
    },
    /// Run the Agent daemon loop (real-time StreamPolicies push sync, heartbeat, compliance scan)
    Run {
        #[arg(long, default_value_t = false)]
        once: bool,
    },
    /// Show local Agent status, active Guard Points, and compliance health
    Status,
    /// Encrypt a file into a Hecate Guarded envelope (V2 passphrase or V3 Core HSM 3-tier DEK wrap)
    Protect {
        #[arg(short, long)]
        source: String,
        #[arg(short, long)]
        dest: String,
        #[arg(short, long)]
        key_id: String,
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Wrap a fresh random per-file DEK via the enrolled Hecate Core HSM (HECATE_GUARD_V3)
        #[arg(long, default_value_t = false)]
        use_core: bool,
    },
    /// Decrypt a Hecate Guarded envelope file (auto-detects V3 Core HSM vs V2 passphrase)
    Unprotect {
        #[arg(short, long)]
        source: String,
        #[arg(short, long)]
        dest: String,
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Explicitly unwrap the V3 DEK via the enrolled Hecate Core HSM
        #[arg(long, default_value_t = false)]
        use_core: bool,
    },
    /// Execute a command within an authorized Guard Point access context
    Exec {
        #[arg(short, long)]
        path: String,
        command: String,
        #[arg(raw = true)]
        args: Vec<String>,
    },
    /// Generate shell auto-completion scripts
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}
