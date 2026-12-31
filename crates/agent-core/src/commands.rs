use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Strict allowlist of read-only diagnostic checks an operator or control plane
/// may request. There is intentionally NO arbitrary "run shell command" variant.
fn default_process_limit() -> usize {
    30
}
fn default_log_lines() -> usize {
    50
}

fn default_recent_hours() -> u64 {
    24
}

fn default_snippet_lines() -> usize {
    80
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum DiagnosticCommand {
    ListProcesses {
        #[serde(default = "default_process_limit")]
        limit: usize,
    },
    InspectProcessDetails {
        pid: u32,
    },
    ListListeningPorts,
    ListOutboundConnections {
        #[serde(default = "default_log_lines")]
        limit: usize,
    },
    TailAuthLog {
        #[serde(default = "default_log_lines")]
        lines: usize,
    },
    TailWebLog {
        path: String,
        #[serde(default = "default_log_lines")]
        lines: usize,
    },
    InspectFileHash {
        path: String,
    },
    InspectFileSnippet {
        path: String,
        #[serde(default = "default_snippet_lines")]
        lines: usize,
    },
    ListRecentFiles {
        dir: String,
        #[serde(default = "default_recent_hours")]
        hours: u64,
    },
    InspectService {
        service_name: String,
    },
    CheckPersistence,
    CheckExposedFiles {
        #[serde(default)]
        web_roots: Vec<String>,
    },
    RunPostureScan,
}

/// Typed, policy-gated response actions corresponding to Response Levels 0-3.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ResponseAction {
    /// Level 0: record and notify only
    Observe { reason: String },
    /// Level 1: temporary IP block (with mandatory expiry)
    BlockIp { ip: String, ttl_secs: u64, reason: String },
    /// Level 2: terminate a specific process by PID (optional expected name guard)
    KillProcess {
        pid: u32,
        expected_name: Option<String>,
        reason: String,
    },
    /// Level 2: move suspected binary/web shell to quarantine dir (chmod 000 / ACL locked)
    QuarantineFile { path: String, reason: String },
    /// Level 3 (human approval required): isolate host except control plane & management IPs
    IsolateHost { reason: String },
    /// Level 3 (human approval required): disable compromised local user account
    DisableUser { username: String, reason: String },
    /// Level 3 (human approval required): stop a named system service
    StopService { service_name: String, reason: String },
    /// Revert a previous reversible action using its undo handle
    Undo { undo_id: String },
}

impl ResponseAction {
    /// Response level defined in the architecture plan (0..=3).
    pub fn level(&self) -> u8 {
        match self {
            ResponseAction::Observe { .. } => 0,
            ResponseAction::BlockIp { .. } => 1,
            ResponseAction::KillProcess { .. } | ResponseAction::QuarantineFile { .. } => 2,
            ResponseAction::IsolateHost { .. }
            | ResponseAction::DisableUser { .. }
            | ResponseAction::StopService { .. } => 3,
            ResponseAction::Undo { .. } => 0,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            ResponseAction::Observe { .. } => "observe",
            ResponseAction::BlockIp { .. } => "block_ip",
            ResponseAction::KillProcess { .. } => "kill_process",
            ResponseAction::QuarantineFile { .. } => "quarantine_file",
            ResponseAction::IsolateHost { .. } => "isolate_host",
            ResponseAction::DisableUser { .. } => "disable_user",
            ResponseAction::StopService { .. } => "stop_service",
            ResponseAction::Undo { .. } => "undo",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignedCommandType {
    Diagnostic(DiagnosticCommand),
    Response(ResponseAction),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCommand {
    pub command_id: String,
    pub agent_id: String,
    pub payload: SignedCommandType,
    pub expires_at: DateTime<Utc>,
    pub issued_by: String,
    #[serde(default)]
    pub human_approved: bool,
    /// Hex-encoded Ed25519 signature over canonical bytes of `signing_message()`.
    pub signature_hex: String,
}

#[derive(Debug, Error)]
pub enum CommandVerifyError {
    #[error("command expired at {0}")]
    Expired(DateTime<Utc>),
    #[error("command targeted agent {expected}, received {actual}")]
    WrongAgent { expected: String, actual: String },
    #[error("invalid verifying key")]
    InvalidKey,
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("cryptographic signature verification failed")]
    SignatureMismatch,
}

impl SignedCommand {
    /// Deterministic byte sequence covered by the Ed25519 signature.
    pub fn signing_message(&self) -> Vec<u8> {
        let payload_json = serde_json::to_string(&self.payload).unwrap_or_default();
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.command_id,
            self.agent_id,
            self.expires_at.timestamp_millis(),
            self.issued_by,
            self.human_approved,
            payload_json
        )
        .into_bytes()
    }

    pub fn verify(
        &self,
        expected_agent_id: &str,
        verifying_key_hex: &str,
        now: DateTime<Utc>,
    ) -> Result<(), CommandVerifyError> {
        if self.agent_id != expected_agent_id {
            return Err(CommandVerifyError::WrongAgent {
                expected: expected_agent_id.to_string(),
                actual: self.agent_id.clone(),
            });
        }
        if now >= self.expires_at {
            return Err(CommandVerifyError::Expired(self.expires_at));
        }
        let key_bytes = hex::decode(verifying_key_hex).map_err(|_| CommandVerifyError::InvalidKey)?;
        let key_arr: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| CommandVerifyError::InvalidKey)?;
        let vk = VerifyingKey::from_bytes(&key_arr).map_err(|_| CommandVerifyError::InvalidKey)?;

        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|_| CommandVerifyError::InvalidSignatureEncoding)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CommandVerifyError::InvalidSignatureEncoding)?;
        let sig = Signature::from_bytes(&sig_arr);

        vk.verify(&self.signing_message(), &sig)
            .map_err(|_| CommandVerifyError::SignatureMismatch)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoHandle {
    pub undo_id: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}
