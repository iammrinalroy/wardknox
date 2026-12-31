use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// Monitor first, enforce later: log & alert only, never mutate firewall/processes.
    AlertOnly,
    /// Automatically execute approved Level 1 actions (expiring IP blocks).
    AutoLevel1,
    /// Automatically execute approved Level 1 and Level 2 actions.
    AutoLevel2,
}

impl Default for ResponseMode {
    fn default() -> Self {
        ResponseMode::AlertOnly
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyRailsConfig {
    /// IPs/CIDRs that must NEVER be blocked (e.g. admin SSH jump box, control plane, localhost).
    pub protected_ips: Vec<String>,
    /// Default firewall block expiry in seconds (1 hour).
    pub default_block_ttl_secs: u64,
    /// Hard cap on automated enforcement actions per hour.
    pub max_actions_per_hour: usize,
    /// Path to a local kill-switch file; if present, all enforcement immediately pauses.
    pub kill_switch_file: PathBuf,
    /// Directory where quarantined files are moved safely.
    pub quarantine_dir: PathBuf,
}

impl Default for SafetyRailsConfig {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        let (kill_switch_file, quarantine_dir) = (
            PathBuf::from(r"C:\ProgramData\Wardknox\KILL_SWITCH"),
            PathBuf::from(r"C:\ProgramData\Wardknox\quarantine"),
        );
        #[cfg(not(target_os = "windows"))]
        let (kill_switch_file, quarantine_dir) = (
            PathBuf::from("/etc/wardknox/KILL_SWITCH"),
            PathBuf::from("/var/lib/wardknox/quarantine"),
        );

        Self {
            protected_ips: vec!["127.0.0.1".into(), "::1".into()],
            default_block_ttl_secs: 3600,
            max_actions_per_hour: 20,
            kill_switch_file,
            quarantine_dir,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub agent_id: String,
    pub control_plane_url: String,
    pub enrollment_token: Option<String>,
    pub command_verify_pubkey_hex: String,
    pub rules_dir: PathBuf,
    pub spool_db_path: PathBuf,
    pub health_interval_secs: u64,
    pub inventory_interval_secs: u64,
    pub posture_interval_secs: u64,
    pub command_poll_interval_secs: u64,
    pub web_roots: Vec<PathBuf>,
    pub watch_paths: Vec<PathBuf>,
    pub log_paths: Vec<PathBuf>,
    pub response_mode: ResponseMode,
    pub safety: SafetyRailsConfig,
}

impl Default for AgentConfig {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        let (spool, web_roots, watch_paths, log_paths) = (
            PathBuf::from(r"C:\ProgramData\Wardknox\spool.db"),
            vec![PathBuf::from(r"C:\inetpub\wwwroot")],
            vec![
                PathBuf::from(r"C:\inetpub\wwwroot"),
                PathBuf::from(r"C:\Windows\System32\drivers\etc"),
            ],
            vec![],
        );
        #[cfg(not(target_os = "windows"))]
        let (spool, web_roots, watch_paths, log_paths) = (
            PathBuf::from("/var/lib/wardknox/spool.db"),
            vec![PathBuf::from("/var/www"), PathBuf::from("/srv/www")],
            vec![
                PathBuf::from("/var/www"),
                PathBuf::from("/etc/cron.d"),
                PathBuf::from("/etc/systemd/system"),
                PathBuf::from("/root/.ssh"),
            ],
            vec![
                PathBuf::from("/var/log/auth.log"),
                PathBuf::from("/var/log/nginx/access.log"),
                PathBuf::from("/var/log/apache2/access.log"),
            ],
        );

        Self {
            agent_id: "unassigned".into(),
            control_plane_url: "http://127.0.0.1:8080".into(),
            enrollment_token: None,
            command_verify_pubkey_hex: String::new(),
            rules_dir: PathBuf::from("rules-content"),
            spool_db_path: spool,
            health_interval_secs: 30,
            inventory_interval_secs: 3600,
            posture_interval_secs: 86_400,
            command_poll_interval_secs: 5,
            web_roots,
            watch_paths,
            log_paths,
            response_mode: ResponseMode::AlertOnly,
            safety: SafetyRailsConfig::default(),
        }
    }
}
