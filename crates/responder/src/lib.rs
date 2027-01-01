use agent_core::{ResponseAction, ResponseMode, SafetyRailsConfig, UndoHandle};
use anyhow::{bail, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub action: String,
    pub level: u8,
    pub status: String, // "executed" | "dry_run" | "blocked_by_safety_rail" | "needs_human_approval" | "failed"
    pub detail: String,
    pub undo: Option<UndoHandle>,
    pub timestamp: DateTime<Utc>,
}

/// Platform-specific enforcement backend (`nftables` on Linux, WFP/`netsh` on Windows).
pub trait FirewallAndHostAdapter: Send + Sync {
    fn block_ip(&self, ip: &str, ttl_secs: u64) -> Result<String>;
    fn unblock_ip(&self, ip: &str) -> Result<String>;
    fn kill_process(&self, pid: u32, expected_name: Option<&str>) -> Result<String>;
    fn quarantine_file(&self, path: &Path, quarantine_dir: &Path) -> Result<(String, String)>;
    fn restore_file(&self, quarantine_path: &Path, original_path: &Path) -> Result<String>;
    fn isolate_host(&self, allowed_ips: &[String]) -> Result<String>;
    fn unisolate_host(&self) -> Result<String> {
        bail!("unisolate_host not implemented for this platform")
    }
    fn disable_user(&self, username: &str) -> Result<String>;
    fn stop_service(&self, service_name: &str) -> Result<String>;
}

const PROTECTED_USERS: &[&str] = &[
    "root",
    "administrator",
    "admin",
    "system",
    "localservice",
    "networkservice",
    "trustedinstaller",
    "postgres",
    "mysql",
    "mysqld",
    "mariadb",
    "mongod",
    "redis",
    "nginx",
    "apache",
    "apache2",
    "www-data",
    "httpd",
    "sshd",
    "nobody",
    "daemon",
    "wardknox",
];

const PROTECTED_SERVICES: &[&str] = &[
    "sshd",
    "ssh",
    "wardknox",
    "wardknox-agent",
    "wardknoxagent",
    "postgresql",
    "postgres",
    "mysql",
    "mysqld",
    "mariadb",
    "mongod",
    "redis",
    "redis-server",
    "docker",
    "containerd",
    "systemd-journald",
    "dbus",
    "nftables",
    "firewalld",
    "ufw",
    "mpssvc",
    "eventlog",
    "rpcss",
    "winmgmt",
    "lsass",
    "csrss",
];

const PROTECTED_PATH_PREFIXES_UNIX: &[&str] = &[
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/var/lib/postgresql",
    "/var/lib/mysql",
    "/var/lib/docker",
    "/var/lib/wardknox",
];

const PROTECTED_PATH_PREFIXES_WIN: &[&str] = &[
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata\\wardknox",
];

fn is_safe_identifier(value: &str, allow_at: bool) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'-'
                || b == b'_'
                || b == b'.'
                || (allow_at && b == b'@')
        })
        && !value.starts_with('-')
}

fn is_protected_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return true;
    }
    if trimmed.contains("..") {
        return true;
    }
    let norm = trimmed.replace('/', "\\").to_ascii_lowercase();
    for prefix in PROTECTED_PATH_PREFIXES_WIN {
        if norm == *prefix || norm.starts_with(&format!("{prefix}\\")) {
            return true;
        }
    }
    let unix_norm = trimmed.trim_end_matches('/');
    if unix_norm.is_empty() {
        return true;
    }
    for prefix in PROTECTED_PATH_PREFIXES_UNIX {
        if unix_norm == *prefix || unix_norm.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    false
}

/// Enforces all safety rails from the build plan:
/// 1. Local kill switch file instantly halts enforcement
/// 2. Never block protected IPs (management, control plane, localhost)
/// 3. Cap automated enforcement actions per hour
/// 4. Enforce Response Levels (0-3) and monitor-first dry-run mode
/// 5. Record reversible undo handles for blocks and quarantines
pub struct Responder<A: FirewallAndHostAdapter> {
    adapter: A,
    mode: ResponseMode,
    safety: SafetyRailsConfig,
    recent_actions: VecDeque<DateTime<Utc>>,
    undo_registry: HashMap<String, UndoHandle>,
}

impl<A: FirewallAndHostAdapter> Responder<A> {
    pub fn new(adapter: A, mode: ResponseMode, safety: SafetyRailsConfig) -> Self {
        Self {
            adapter,
            mode,
            safety,
            recent_actions: VecDeque::new(),
            undo_registry: HashMap::new(),
        }
    }

    pub fn kill_switch_active(&self) -> bool {
        self.safety.kill_switch_file.exists()
    }

    pub fn set_mode(&mut self, mode: ResponseMode) {
        self.mode = mode;
    }

    /// Rehydrates persisted undo handles from disk after an agent restart
    /// so expiring IP blocks and reversible quarantines remain intact.
    pub fn restore_undo_handles(&mut self, handles: Vec<UndoHandle>) {
        for h in handles {
            self.undo_registry.insert(h.undo_id.clone(), h);
        }
    }

    pub fn active_undo_count(&self) -> usize {
        self.undo_registry.len()
    }

    pub fn is_protected_ip(&self, ip: &str) -> bool {
        if self.safety.protected_ips.iter().any(|p| p == ip) {
            return true;
        }
        if let Ok(addr) = ip.parse::<IpAddr>() {
            if addr.is_loopback() {
                return true;
            }
        }
        false
    }

    fn within_hourly_cap(&mut self, now: DateTime<Utc>) -> bool {
        let cutoff = now - Duration::hours(1);
        while let Some(ts) = self.recent_actions.front() {
            if *ts < cutoff {
                self.recent_actions.pop_front();
            } else {
                break;
            }
        }
        self.recent_actions.len() < self.safety.max_actions_per_hour
    }

    pub fn execute(
        &mut self,
        action: &ResponseAction,
        human_approved: bool,
    ) -> ActionOutcome {
        let now = Utc::now();
        let level = action.level();

        if matches!(action, ResponseAction::Observe { .. }) {
            return ActionOutcome {
                action: action.name().into(),
                level: 0,
                status: "executed".into(),
                detail: "observed and recorded alert".into(),
                undo: None,
                timestamp: now,
            };
        }

        if let ResponseAction::Undo { undo_id } = action {
            return self.execute_undo(undo_id, now);
        }

        if self.kill_switch_active() {
            return ActionOutcome {
                action: action.name().into(),
                level,
                status: "blocked_by_safety_rail".into(),
                detail: format!(
                    "local kill switch active at {:?}",
                    self.safety.kill_switch_file
                ),
                undo: None,
                timestamp: now,
            };
        }

        // Level 3 actions always require explicit human approval.
        if level >= 3 && !human_approved {
            return ActionOutcome {
                action: action.name().into(),
                level,
                status: "needs_human_approval".into(),
                detail: "Level 3 disruptive action requires explicit operator approval".into(),
                undo: None,
                timestamp: now,
            };
        }

        // Check automated policy gate when not explicitly human-approved.
        if !human_approved {
            let allowed = match self.mode {
                ResponseMode::AlertOnly => false,
                ResponseMode::AutoLevel1 => level <= 1,
                ResponseMode::AutoLevel2 => level <= 2,
            };
            if !allowed {
                return ActionOutcome {
                    action: action.name().into(),
                    level,
                    status: "dry_run".into(),
                    detail: format!(
                        "would execute {:?} (mode={:?}, level={})",
                        action.name(),
                        self.mode,
                        level
                    ),
                    undo: None,
                    timestamp: now,
                };
            }
            if !self.within_hourly_cap(now) {
                return ActionOutcome {
                    action: action.name().into(),
                    level,
                    status: "blocked_by_safety_rail".into(),
                    detail: format!(
                        "hourly cap of {} automated actions reached",
                        self.safety.max_actions_per_hour
                    ),
                    undo: None,
                    timestamp: now,
                };
            }
        }

        let res = self.dispatch_inner(action, now);
        match res {
            Ok((detail, undo)) => {
                if !human_approved {
                    self.recent_actions.push_back(now);
                }
                if let Some(ref handle) = undo {
                    self.undo_registry.insert(handle.undo_id.clone(), handle.clone());
                }
                ActionOutcome {
                    action: action.name().into(),
                    level,
                    status: "executed".into(),
                    detail,
                    undo,
                    timestamp: now,
                }
            }
            Err(err) => ActionOutcome {
                action: action.name().into(),
                level,
                status: "failed".into(),
                detail: err.to_string(),
                undo: None,
                timestamp: now,
            },
        }
    }

    fn dispatch_inner(
        &self,
        action: &ResponseAction,
        now: DateTime<Utc>,
    ) -> Result<(String, Option<UndoHandle>)> {
        match action {
            ResponseAction::BlockIp { ip, ttl_secs, reason } => {
                let parsed_ip: IpAddr = ip
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid IP address format: {ip}"))?;
                let ip_str = parsed_ip.to_string();
                if self.is_protected_ip(&ip_str) {
                    bail!("refused to block protected/loopback IP {ip_str}");
                }
                let effective_ttl = if *ttl_secs == 0 {
                    self.safety.default_block_ttl_secs
                } else {
                    *ttl_secs
                };
                let detail = self.adapter.block_ip(&ip_str, effective_ttl)?;
                let undo = UndoHandle {
                    undo_id: Uuid::new_v4().to_string(),
                    action: "unblock_ip".into(),
                    target: ip_str,
                    detail: reason.clone(),
                    created_at: now,
                    expires_at: Some(now + Duration::seconds(effective_ttl as i64)),
                };
                Ok((detail, Some(undo)))
            }
            ResponseAction::KillProcess {
                pid,
                expected_name,
                ..
            } => {
                if *pid <= 1 || *pid == std::process::id() {
                    bail!("refused to kill protected PID {pid}");
                }
                let detail = self.adapter.kill_process(*pid, expected_name.as_deref())?;
                Ok((detail, None))
            }
            ResponseAction::QuarantineFile { path, .. } => {
                if is_protected_path(path) {
                    bail!("refused to quarantine protected system or database path: {path}");
                }
                let (detail, qpath) = self
                    .adapter
                    .quarantine_file(Path::new(path), &self.safety.quarantine_dir)?;
                let undo = UndoHandle {
                    undo_id: Uuid::new_v4().to_string(),
                    action: "restore_file".into(),
                    target: path.clone(),
                    detail: qpath,
                    created_at: now,
                    expires_at: None,
                };
                Ok((detail, Some(undo)))
            }
            ResponseAction::IsolateHost { reason } => {
                let detail = self.adapter.isolate_host(&self.safety.protected_ips)?;
                let undo = UndoHandle {
                    undo_id: Uuid::new_v4().to_string(),
                    action: "unisolate_host".into(),
                    target: "host".into(),
                    detail: reason.clone(),
                    created_at: now,
                    expires_at: None,
                };
                Ok((detail, Some(undo)))
            }
            ResponseAction::DisableUser { username, .. } => {
                let u = username.trim();
                if !is_safe_identifier(u, false) {
                    bail!("invalid username format: {username}");
                }
                if PROTECTED_USERS.contains(&u.to_ascii_lowercase().as_str()) {
                    bail!("refused to disable protected system/service account: {u}");
                }
                let detail = self.adapter.disable_user(u)?;
                Ok((detail, None))
            }
            ResponseAction::StopService { service_name, .. } => {
                let svc = service_name.trim();
                if !is_safe_identifier(svc, true) {
                    bail!("invalid service name format: {service_name}");
                }
                let svc_lc = svc.to_ascii_lowercase();
                let svc_base = svc_lc.strip_suffix(".service").unwrap_or(&svc_lc);
                if PROTECTED_SERVICES.contains(&svc_base) {
                    bail!("refused to stop protected database or core system service: {svc}");
                }
                let detail = self.adapter.stop_service(svc)?;
                Ok((detail, None))
            }
            ResponseAction::Observe { .. } | ResponseAction::Undo { .. } => {
                unreachable!("handled earlier")
            }
        }
    }

    fn execute_undo(&mut self, undo_id: &str, now: DateTime<Utc>) -> ActionOutcome {
        let Some(handle) = self.undo_registry.remove(undo_id) else {
            return ActionOutcome {
                action: "undo".into(),
                level: 0,
                status: "failed".into(),
                detail: format!("unknown undo handle {undo_id}"),
                undo: None,
                timestamp: now,
            };
        };
        let result = match handle.action.as_str() {
            "unblock_ip" => self.adapter.unblock_ip(&handle.target),
            "restore_file" => self
                .adapter
                .restore_file(Path::new(&handle.detail), Path::new(&handle.target)),
            "unisolate_host" => self.adapter.unisolate_host(),
            other => Err(anyhow::anyhow!("unsupported undo action {other}")),
        };
        match result {
            Ok(detail) => ActionOutcome {
                action: "undo".into(),
                level: 0,
                status: "executed".into(),
                detail,
                undo: None,
                timestamp: now,
            },
            Err(err) => ActionOutcome {
                action: "undo".into(),
                level: 0,
                status: "failed".into(),
                detail: err.to_string(),
                undo: None,
                timestamp: now,
            },
        }
    }

    /// Automatically removes expired IP blocks and returns `(undo_id, outcome)` pairs
    /// so callers can delete persisted undo handles from disk.
    pub fn expire_due_blocks_with_ids(
        &mut self,
        now: DateTime<Utc>,
    ) -> Vec<(String, ActionOutcome)> {
        let expired_ids: Vec<String> = self
            .undo_registry
            .iter()
            .filter(|(_, h)| {
                h.action == "unblock_ip"
                    && h.expires_at.map(|exp| now >= exp).unwrap_or(false)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut outcomes = Vec::new();
        for id in expired_ids {
            let outcome = self.execute_undo(&id, now);
            outcomes.push((id, outcome));
        }
        outcomes
    }

    /// Automatically removes expired IP blocks (ensures TTL expiry works on Windows
    /// as well as Linux).
    pub fn expire_due_blocks(&mut self, now: DateTime<Utc>) -> Vec<ActionOutcome> {
        self.expire_due_blocks_with_ids(now)
            .into_iter()
            .map(|(_, o)| o)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockAdapter;
    impl FirewallAndHostAdapter for MockAdapter {
        fn block_ip(&self, ip: &str, ttl: u64) -> Result<String> {
            Ok(format!("blocked {ip} for {ttl}s"))
        }
        fn unblock_ip(&self, ip: &str) -> Result<String> {
            Ok(format!("unblocked {ip}"))
        }
        fn kill_process(&self, pid: u32, _: Option<&str>) -> Result<String> {
            Ok(format!("killed {pid}"))
        }
        fn quarantine_file(&self, p: &Path, _: &Path) -> Result<(String, String)> {
            Ok(("quarantined".into(), p.display().to_string()))
        }
        fn restore_file(&self, _: &Path, p: &Path) -> Result<String> {
            Ok(format!("restored {}", p.display()))
        }
        fn isolate_host(&self, _: &[String]) -> Result<String> {
            Ok("isolated".into())
        }
        fn unisolate_host(&self) -> Result<String> {
            Ok("unisolated".into())
        }
        fn disable_user(&self, u: &str) -> Result<String> {
            Ok(format!("disabled {u}"))
        }
        fn stop_service(&self, s: &str) -> Result<String> {
            Ok(format!("stopped {s}"))
        }
    }

    #[test]
    fn alert_only_never_executes_and_protected_ip_is_refused() {
        let mut r = Responder::new(MockAdapter, ResponseMode::AlertOnly, SafetyRailsConfig::default());
        let act = ResponseAction::BlockIp {
            ip: "203.0.113.7".into(),
            ttl_secs: 600,
            reason: "brute force".into(),
        };
        assert_eq!(r.execute(&act, false).status, "dry_run");

        r.set_mode(ResponseMode::AutoLevel1);
        let loopback = ResponseAction::BlockIp {
            ip: "127.0.0.1".into(),
            ttl_secs: 600,
            reason: "test".into(),
        };
        assert_eq!(r.execute(&loopback, false).status, "failed");

        let ok = r.execute(&act, false);
        assert_eq!(ok.status, "executed");
        let undo_id = ok.undo.unwrap().undo_id;
        assert_eq!(r.execute(&ResponseAction::Undo { undo_id }, true).status, "executed");
    }

    #[test]
    fn level3_requires_human_approval() {
        let mut r = Responder::new(MockAdapter, ResponseMode::AutoLevel2, SafetyRailsConfig::default());
        let iso = ResponseAction::IsolateHost { reason: "ransomware".into() };
        assert_eq!(r.execute(&iso, false).status, "needs_human_approval");
        let ok = r.execute(&iso, true);
        assert_eq!(ok.status, "executed");
        let undo_id = ok.undo.unwrap().undo_id;
        assert_eq!(r.execute(&ResponseAction::Undo { undo_id }, true).status, "executed");
    }

    #[test]
    fn expires_due_ip_blocks_automatically() {
        let mut r = Responder::new(MockAdapter, ResponseMode::AutoLevel1, SafetyRailsConfig::default());
        let act = ResponseAction::BlockIp {
            ip: "203.0.113.99".into(),
            ttl_secs: 60,
            reason: "scan".into(),
        };
        assert_eq!(r.execute(&act, false).status, "executed");
        assert!(r.expire_due_blocks(Utc::now()).is_empty());
        let expired = r.expire_due_blocks(Utc::now() + Duration::seconds(120));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].status, "executed");
        assert!(expired[0].detail.contains("unblocked 203.0.113.99"));
    }

    #[test]
    fn protects_critical_services_users_paths_and_invalid_ips() {
        let mut r = Responder::new(MockAdapter, ResponseMode::AutoLevel2, SafetyRailsConfig::default());

        let stop_pg = ResponseAction::StopService {
            service_name: "postgresql.service".into(),
            reason: "injected".into(),
        };
        assert_eq!(r.execute(&stop_pg, true).status, "failed");

        let disable_root = ResponseAction::DisableUser {
            username: "root".into(),
            reason: "injected".into(),
        };
        assert_eq!(r.execute(&disable_root, true).status, "failed");

        let quarantine_db = ResponseAction::QuarantineFile {
            path: "/var/lib/postgresql/16/main/PG_VERSION".into(),
            reason: "injected".into(),
        };
        assert_eq!(r.execute(&quarantine_db, true).status, "failed");

        let quarantine_win = ResponseAction::QuarantineFile {
            path: r"C:\Windows\System32\cmd.exe".into(),
            reason: "injected".into(),
        };
        assert_eq!(r.execute(&quarantine_win, true).status, "failed");

        let bad_ip = ResponseAction::BlockIp {
            ip: "1.2.3.4; rm -rf /".into(),
            ttl_secs: 600,
            reason: "injection".into(),
        };
        assert_eq!(r.execute(&bad_ip, true).status, "failed");
    }
}
