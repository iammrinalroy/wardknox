//! Ubuntu/Linux sensors and `nftables` responder adapter.
//!
//! Covers:
//! - Health (CPU, memory, disk, uptime) via `sysinfo`
//! - SSH / auth.log and Nginx/Apache log parsing (real-time tailing)
//! - File integrity & vibe-coded posture checks (`.env`, `.git`, SSH config, open DB ports)
//! - Read-only diagnostic command execution (strict allowlist, no arbitrary shell)
//! - `nftables` expiring IP block adapter (`inet wardknox` table, matching the PDF blueprint)
//! - Optional eBPF (`aya`) ring-buffer integration via `crates/sensor-linux-ebpf`

pub mod ebpf_sensor;

use agent_core::{
    inspect_file_snippet_from_path, redact_sensitive, DiagnosticCommand, EventCategory,
    HealthSnapshot, SecurityEvent, Severity,
};
use anyhow::{bail, Context, Result};
use regex::Regex;
use responder::FirewallAndHostAdapter;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use sysinfo::{Disks, Pid, System};

const MINING_POOL_PORTS: &[u16] = &[3333, 4444, 5555, 7777, 14433, 14444, 45560, 45700];

/// Scans Linux `/proc/net/tcp` and `/proc/net/tcp6` for established connections
/// targeting common cryptocurrency mining pool (Stratum) ports.
pub fn scan_mining_pool_connections(agent_id: &str) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 || parts[3] != "01" {
                continue; // 01 == TCP_ESTABLISHED
            }
            let Some((_, port_hex)) = parts[2].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            if !MINING_POOL_PORTS.contains(&port) {
                continue;
            }
            let mut fields = BTreeMap::new();
            fields.insert("rule_id".into(), "crypto-miner-network".into());
            fields.insert("dst_port".into(), port.to_string());
            fields.insert("remote_addr_hex".into(), parts[2].to_string());
            fields.insert("source".into(), path.to_string());
            events.push(SecurityEvent::new(
                agent_id,
                "linux",
                EventCategory::Network,
                Severity::High,
                format!("Established outbound connection to suspected mining pool port {port}"),
                fields,
            ));
        }
    }
    events
}

pub fn collect_health(sys: &mut System) -> HealthSnapshot {
    sys.refresh_memory();
    sys.refresh_cpu_usage();
    let total_mem = sys.total_memory() / 1_048_576;
    let used_mem = sys.used_memory() / 1_048_576;
    let mem_pct = if total_mem > 0 {
        (used_mem as f32 / total_mem as f32) * 100.0
    } else {
        0.0
    };
    let disks = Disks::new_with_refreshed_list();
    let disk_pct = disks
        .iter()
        .find(|d| d.mount_point() == Path::new("/"))
        .map(|d| {
            let total = d.total_space() as f64;
            if total > 0.0 {
                ((total - d.available_space() as f64) / total * 100.0) as f32
            } else {
                0.0
            }
        })
        .unwrap_or(0.0);

    HealthSnapshot {
        cpu_percent: sys.global_cpu_usage(),
        memory_used_mb: used_mem,
        memory_total_mb: total_mem,
        memory_percent: mem_pct,
        disk_percent: disk_pct,
        uptime_secs: System::uptime(),
        hostname: System::host_name().unwrap_or_else(|| "unknown".into()),
        os_name: System::name().unwrap_or_else(|| "Linux".into()),
        os_version: System::os_version().unwrap_or_default(),
        arch: std::env::consts::ARCH.into(),
    }
}

/// Parses a single line from `/var/log/auth.log` or `journalctl -u ssh`.
pub fn parse_auth_log_line(agent_id: &str, line: &str) -> Option<SecurityEvent> {
    static FAIL_RE: OnceLock<Regex> = OnceLock::new();
    static OK_RE: OnceLock<Regex> = OnceLock::new();

    let clean = redact_sensitive(line);
    let fail_re = FAIL_RE.get_or_init(|| {
        Regex::new(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([0-9a-fA-F\.:]+)")
            .expect("valid fail regex")
    });
    let ok_re = OK_RE.get_or_init(|| {
        Regex::new(r"Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F\.:]+)")
            .expect("valid ok regex")
    });

    if let Some(caps) = fail_re.captures(&clean) {
        let mut fields = BTreeMap::new();
        fields.insert("outcome".into(), "failure".into());
        fields.insert("user".into(), caps[1].to_string());
        fields.insert("src_ip".into(), caps[2].to_string());
        fields.insert("service".into(), "sshd".into());
        fields.insert("message".into(), clean.clone());
        return Some(SecurityEvent::new(
            agent_id,
            "linux",
            EventCategory::Auth,
            Severity::Medium,
            format!("SSH failed login for {} from {}", &caps[1], &caps[2]),
            fields,
        ));
    }

    if let Some(caps) = ok_re.captures(&clean) {
        let mut fields = BTreeMap::new();
        fields.insert("outcome".into(), "success".into());
        fields.insert("user".into(), caps[1].to_string());
        fields.insert("src_ip".into(), caps[2].to_string());
        fields.insert("service".into(), "sshd".into());
        fields.insert("message".into(), clean.clone());
        return Some(SecurityEvent::new(
            agent_id,
            "linux",
            EventCategory::Auth,
            Severity::Info,
            format!("SSH accepted login for {} from {}", &caps[1], &caps[2]),
            fields,
        ));
    }
    None
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses an Nginx/Apache access log line for web probes (traversal, SQLi, `.env`, `.git`),
/// decoding up to 2 passes of percent-encoding to catch obfuscated payloads.
pub fn parse_web_log_line(agent_id: &str, line: &str) -> Option<SecurityEvent> {
    let decoded_once = percent_decode_once(line);
    let decoded_twice = percent_decode_once(&decoded_once);
    let lower = decoded_twice.to_ascii_lowercase();
    let suspicious = lower.contains("../etc/passwd")
        || lower.contains("..\\windows\\")
        || lower.contains("/.env")
        || lower.contains("/.git/config")
        || lower.contains("union select")
        || lower.contains("union+select");
    if !suspicious {
        return None;
    }
    let src_ip = line.split_whitespace().next().unwrap_or("unknown").to_string();
    let mut fields = BTreeMap::new();
    fields.insert("src_ip".into(), src_ip.clone());
    fields.insert("message".into(), redact_sensitive(line));
    Some(SecurityEvent::new(
        agent_id,
        "linux",
        EventCategory::Log,
        Severity::Medium,
        format!("Suspicious web request from {src_ip}"),
        fields,
    ))
}

/// Vibe-coded web app posture checks: `.env`, `.git`, world-writable roots, weak SSH config.
pub fn run_posture_checks(agent_id: &str, web_roots: &[&Path]) -> Vec<SecurityEvent> {
    let mut findings = Vec::new();
    for root in web_roots {
        if !root.exists() {
            continue;
        }
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(root) {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o002 != 0 {
                let mut fields = BTreeMap::new();
                fields.insert("finding_type".into(), "world_writable_web_root".into());
                fields.insert("path".into(), root.display().to_string());
                findings.push(SecurityEvent::new(
                    agent_id,
                    "linux",
                    EventCategory::Posture,
                    Severity::Medium,
                    format!("Web root {} is world-writable", root.display()),
                    fields,
                ));
            }
        }
        for (rel, ftype) in [(".env", "exposed_env"), (".git/config", "exposed_git")] {
            let candidate = root.join(rel);
            if candidate.exists() {
                let mut fields = BTreeMap::new();
                fields.insert("finding_type".into(), ftype.into());
                fields.insert("path".into(), candidate.display().to_string());
                findings.push(SecurityEvent::new(
                    agent_id,
                    "linux",
                    EventCategory::Posture,
                    Severity::High,
                    format!("Exposed {rel} detected at {}", candidate.display()),
                    fields,
                ));
            }
        }
    }

    if let Ok(sshd) = fs::read_to_string("/etc/ssh/sshd_config") {
        let mut pw_enabled = false;
        let mut root_login = false;
        for l in sshd.lines() {
            let t = l.trim();
            if t.starts_with('#') {
                continue;
            }
            if t.eq_ignore_ascii_case("PasswordAuthentication yes") {
                pw_enabled = true;
            }
            if t.eq_ignore_ascii_case("PermitRootLogin yes") {
                root_login = true;
            }
        }
        if pw_enabled {
            let mut fields = BTreeMap::new();
            fields.insert("finding_type".into(), "ssh_password_auth_enabled".into());
            fields.insert("path".into(), "/etc/ssh/sshd_config".into());
            findings.push(SecurityEvent::new(
                agent_id,
                "linux",
                EventCategory::Posture,
                Severity::Medium,
                "SSH PasswordAuthentication is enabled",
                fields,
            ));
        }
        if root_login {
            let mut fields = BTreeMap::new();
            fields.insert("finding_type".into(), "ssh_permit_root_login".into());
            fields.insert("path".into(), "/etc/ssh/sshd_config".into());
            findings.push(SecurityEvent::new(
                agent_id,
                "linux",
                EventCategory::Posture,
                Severity::High,
                "SSH PermitRootLogin is set to yes",
                fields,
            ));
        }
    }

    findings
}

fn is_sensitive_read_path(path: &str) -> bool {
    let p = path.trim().to_ascii_lowercase();
    if p.is_empty() || p.contains("..") || p.contains('\0') {
        return true;
    }
    p.ends_with("/.env")
        || p == ".env"
        || p.contains(".env.")
        || p.contains("/etc/shadow")
        || p.contains("/etc/gshadow")
        || p.contains("/etc/wardknox")
        || p.contains("/var/lib/wardknox")
        || p.contains("/.ssh/")
        || p.contains("/.aws/")
        || p.contains("/.docker/config.json")
        || p.ends_with("/.npmrc")
        || p.ends_with("/.pypirc")
        || p.ends_with("/wp-config.php")
        || p.ends_with("/appsettings.json")
        || p.contains("/id_rsa")
        || p.contains("/id_ed25519")
        || p.ends_with(".pem")
        || p.ends_with(".key")
        || p.ends_with(".pfx")
        || p.ends_with(".p12")
        || p.ends_with(".kdbx")
        || p.contains(".runtime_llm_config.json")
        || p.contains(".runtime_platform_config.json")
        || p.contains("wardknox-agent.toml")
}

fn is_allowed_snippet_dir(dir: &str) -> bool {
    let d = dir.trim().trim_end_matches('/');
    if d.is_empty() || d.contains("..") || d.contains('\0') {
        return false;
    }
    let allowed = [
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/var/www",
        "/srv/www",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/systemd/system",
        "/etc/init.d",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/opt",
    ];
    allowed.iter().any(|a| d == *a || d.starts_with(&format!("{a}/")))
}

fn is_allowed_recent_dir(dir: &str) -> bool {
    let d = dir.trim().trim_end_matches('/');
    if d.is_empty() || d.contains("..") || d.contains('\0') {
        return false;
    }
    let allowed = [
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/var/www",
        "/srv/www",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/systemd/system",
        "/usr/local/bin",
    ];
    allowed.iter().any(|a| d == *a || d.starts_with(&format!("{a}/")))
}

fn is_safe_service_ident(svc: &str) -> bool {
    !svc.is_empty()
        && svc.len() <= 64
        && !svc.starts_with('-')
        && svc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'@')
}

fn hash_file_capped(path: &Path) -> Option<(String, u64)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 50 * 1024 * 1024 {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > 50 * 1024 * 1024 {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some((hex::encode(hasher.finalize()), total))
}

/// Executes ONLY allowlisted, read-only diagnostic commands.
pub fn run_diagnostic(cmd: &DiagnosticCommand) -> Result<serde_json::Value> {
    match cmd {
        DiagnosticCommand::ListProcesses { limit } => {
            let mut sys = System::new_all();
            sys.refresh_all();
            let mut procs: Vec<_> = sys
                .processes()
                .iter()
                .map(|(pid, p)| {
                    serde_json::json!({
                        "pid": pid.as_u32(),
                        "name": p.name().to_string_lossy(),
                        "cpu_percent": p.cpu_usage(),
                        "memory_kb": p.memory() / 1024,
                        "cmd": redact_sensitive(&p.cmd().iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ")),
                    })
                })
                .collect();
            procs.sort_by(|a, b| {
                let ca = a.get("cpu_percent").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let cb = b.get("cpu_percent").and_then(|v| v.as_f64()).unwrap_or(0.0);
                cb.partial_cmp(&ca).unwrap_or(std::cmp::Ordering::Equal)
            });
            procs.truncate((*limit).min(200));
            Ok(serde_json::json!({ "processes": procs }))
        }
        DiagnosticCommand::InspectProcessDetails { pid } => {
            let mut sys = System::new_all();
            sys.refresh_all();
            let Some(p) = sys.process(Pid::from_u32(*pid)) else {
                bail!("PID {pid} is not running");
            };
            let exe_path = p.exe().map(|x| x.display().to_string()).unwrap_or_default();
            let exe_hash = p
                .exe()
                .and_then(|x| {
                    let s = x.display().to_string();
                    if is_sensitive_read_path(&s) {
                        None
                    } else {
                        hash_file_capped(x)
                    }
                });
            let mut ancestry = Vec::new();
            let mut cur_ppid = p.parent();
            for _ in 0..8 {
                let Some(ppid) = cur_ppid else { break };
                if let Some(parent) = sys.process(ppid) {
                    ancestry.push(serde_json::json!({
                        "pid": ppid.as_u32(),
                        "name": parent.name().to_string_lossy(),
                    }));
                    cur_ppid = parent.parent();
                } else {
                    break;
                }
            }
            let cmdline = redact_sensitive(
                &p.cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            Ok(serde_json::json!({
                "pid": pid,
                "name": p.name().to_string_lossy(),
                "exe_path": exe_path,
                "exe_sha256": exe_hash.as_ref().map(|(h, _)| h.as_str()),
                "exe_size_bytes": exe_hash.as_ref().map(|(_, s)| *s),
                "cwd": p.cwd().map(|c| c.display().to_string()),
                "cmdline": cmdline,
                "cpu_percent": p.cpu_usage(),
                "memory_mb": p.memory() / 1_048_576,
                "run_time_secs": p.run_time(),
                "parent_chain": ancestry,
                "status": format!("{:?}", p.status()),
                "user_id": p.user_id().map(|u| u.to_string()),
                "note": "Environment variables are intentionally omitted to protect secrets."
            }))
        }
        DiagnosticCommand::ListListeningPorts => {
            let out = Command::new("ss").args(["-tulnp"]).output();
            match out {
                Ok(o) => Ok(serde_json::json!({
                    "output": String::from_utf8_lossy(&o.stdout).lines().take(200).collect::<Vec<_>>()
                })),
                Err(e) => Ok(serde_json::json!({ "error": e.to_string() })),
            }
        }
        DiagnosticCommand::ListOutboundConnections { limit } => {
            let out = Command::new("ss")
                .args(["-tnp", "state", "established"])
                .output();
            match out {
                Ok(o) => Ok(serde_json::json!({
                    "connections": String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .take((*limit).min(200))
                        .map(redact_sensitive)
                        .collect::<Vec<_>>()
                })),
                Err(e) => Ok(serde_json::json!({ "error": e.to_string() })),
            }
        }
        DiagnosticCommand::TailAuthLog { lines } => {
            tail_file(Path::new("/var/log/auth.log"), (*lines).min(200))
        }
        DiagnosticCommand::TailWebLog { path, lines } => {
            if !path.starts_with("/var/log/") || is_sensitive_read_path(path) {
                bail!("TailWebLog only permits non-sensitive paths under /var/log/");
            }
            let canonical = fs::canonicalize(Path::new(path))
                .with_context(|| format!("resolving {path}"))?;
            let canonical_str = canonical.to_string_lossy();
            if !canonical_str.starts_with("/var/log/") || is_sensitive_read_path(&canonical_str) {
                bail!("TailWebLog refused symlink or path escaping /var/log/");
            }
            tail_file(&canonical, (*lines).min(200))
        }
        DiagnosticCommand::InspectFileHash { path } => {
            if is_sensitive_read_path(path) {
                bail!("refused to inspect sensitive secret/config path: {path}");
            }
            let canonical = fs::canonicalize(Path::new(path))
                .with_context(|| format!("resolving {path}"))?;
            let canonical_str = canonical.to_string_lossy();
            if is_sensitive_read_path(&canonical_str) {
                bail!("refused to inspect symlink targeting sensitive path: {path}");
            }
            let (hash, bytes) = hash_file_capped(&canonical)
                .ok_or_else(|| anyhow::anyhow!("file is not a regular file or exceeds 50 MiB hash limit"))?;
            Ok(serde_json::json!({ "path": path, "sha256": hash, "bytes": bytes }))
        }
        DiagnosticCommand::InspectFileSnippet { path, lines } => {
            if is_sensitive_read_path(path) {
                bail!("refused to inspect sensitive secret/config path: {path}");
            }
            let canonical = fs::canonicalize(Path::new(path))
                .with_context(|| format!("resolving {path}"))?;
            let canonical_str = canonical.to_string_lossy();
            if is_sensitive_read_path(&canonical_str) || !is_allowed_snippet_dir(&canonical_str) {
                bail!(
                    "InspectFileSnippet only permits non-sensitive files under approved directories (e.g. /tmp, /var/tmp, /dev/shm, /var/www, /etc/cron.d, /etc/systemd/system, /usr/local/bin, /opt)"
                );
            }
            inspect_file_snippet_from_path(path, &canonical, *lines)
        }
        DiagnosticCommand::ListRecentFiles { dir, hours } => {
            if !is_allowed_recent_dir(dir) {
                bail!("ListRecentFiles only permits safe high-signal directories (e.g. /tmp, /var/tmp, /dev/shm, /var/www, /etc/cron.d, /etc/systemd/system)");
            }
            let canonical_dir = fs::canonicalize(Path::new(dir))
                .with_context(|| format!("resolving {dir}"))?;
            let canonical_dir_str = canonical_dir.to_string_lossy();
            if !is_allowed_recent_dir(&canonical_dir_str) {
                bail!("ListRecentFiles refused symlink escaping allowed directories");
            }
            let cutoff = std::time::SystemTime::now()
                - std::time::Duration::from_secs((*hours).clamp(1, 168) * 3600);
            let mut items = Vec::new();
            if let Ok(entries) = fs::read_dir(&canonical_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let name = p.to_string_lossy().to_string();
                    if is_sensitive_read_path(&name) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else { continue };
                    if ft.is_symlink() {
                        continue;
                    }
                    let Ok(meta) = entry.metadata() else { continue };
                    let Ok(modified) = meta.modified() else { continue };
                    if modified >= cutoff {
                        let age_secs = std::time::SystemTime::now()
                            .duration_since(modified)
                            .unwrap_or_default()
                            .as_secs();
                        items.push(serde_json::json!({
                            "path": name,
                            "is_file": meta.is_file(),
                            "bytes": meta.len(),
                            "modified_secs_ago": age_secs,
                        }));
                    }
                    if items.len() >= 100 {
                        break;
                    }
                }
            }
            Ok(serde_json::json!({ "dir": dir, "hours": hours, "files": items }))
        }
        DiagnosticCommand::InspectService { service_name } => {
            let svc = service_name.trim();
            if !is_safe_service_ident(svc) {
                bail!("invalid service name: {service_name}");
            }
            let out = Command::new("systemctl")
                .args(["status", "--no-pager", "-n", "15", svc])
                .output();
            match out {
                Ok(o) => {
                    let txt = format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    Ok(serde_json::json!({
                        "service": svc,
                        "output": redact_sensitive(&txt.lines().take(60).collect::<Vec<_>>().join("\n"))
                    }))
                }
                Err(e) => Ok(serde_json::json!({ "error": e.to_string() })),
            }
        }
        DiagnosticCommand::CheckPersistence => {
            let cron = fs::read_dir("/etc/cron.d")
                .map(|it| it.filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned())).collect::<Vec<_>>())
                .unwrap_or_default();
            let systemd = fs::read_dir("/etc/systemd/system")
                .map(|it| it.filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned())).collect::<Vec<_>>())
                .unwrap_or_default();
            let root_crontab = Command::new("crontab").args(["-l"]).output().ok().map(|o| {
                redact_sensitive(&String::from_utf8_lossy(&o.stdout).lines().take(40).collect::<Vec<_>>().join("\n"))
            });
            Ok(serde_json::json!({ "cron_d": cron, "systemd_system": systemd, "root_crontab": root_crontab }))
        }
        DiagnosticCommand::CheckExposedFiles { web_roots } => {
            let refs: Vec<&Path> = web_roots.iter().map(Path::new).collect();
            let found = run_posture_checks("diag", &refs);
            Ok(serde_json::json!({ "findings": found }))
        }
        DiagnosticCommand::RunPostureScan => {
            let found = run_posture_checks("diag", &[Path::new("/var/www"), Path::new("/srv/www")]);
            Ok(serde_json::json!({ "findings": found }))
        }
    }
}

/// Reads the tail of a log file by seeking near EOF (capped at 256 KiB)
/// so multi-GB logs never spike agent RAM.
fn tail_file(path: &Path, lines: usize) -> Result<serde_json::Value> {
    const MAX_TAIL_BYTES: u64 = 256 * 1024;
    let mut file = File::open(path).with_context(|| format!("reading {:?}", path))?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start_pos = len.saturating_sub(MAX_TAIL_BYTES);
    file.seek(SeekFrom::Start(start_pos))?;
    let mut buf = Vec::with_capacity((len - start_pos) as usize);
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut raw_lines: Vec<&str> = text.lines().collect();
    // If we seeked mid-file, drop the likely-truncated first line.
    if start_pos > 0 && !raw_lines.is_empty() {
        raw_lines.remove(0);
    }
    let start = raw_lines.len().saturating_sub(lines);
    let clean: Vec<String> = raw_lines[start..].iter().map(|l| redact_sensitive(l)).collect();
    Ok(serde_json::json!({ "path": path.display().to_string(), "lines": clean }))
}

/// Minimal `nftables` adapter matching the PDF blueprint, supporting both IPv4 & IPv6
/// with idempotent rule creation (no duplicate drop rules on repeated blocks).
pub struct NftablesAdapter;

impl NftablesAdapter {
    fn ensure_base_ruleset() -> Result<()> {
        let _ = Command::new("nft").args(["add", "table", "inet", "wardknox"]).status();
        let _ = Command::new("nft")
            .args([
                "add", "set", "inet", "wardknox", "blocked",
                "{ type ipv4_addr; flags timeout; }",
            ])
            .status();
        let _ = Command::new("nft")
            .args([
                "add", "set", "inet", "wardknox", "blocked6",
                "{ type ipv6_addr; flags timeout; }",
            ])
            .status();
        let _ = Command::new("nft")
            .args([
                "add", "chain", "inet", "wardknox", "input",
                "{ type filter hook input priority -10; policy accept; }",
            ])
            .status();
        let existing = Command::new("nft")
            .args(["list", "chain", "inet", "wardknox", "input"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        if !existing.contains("@blocked") {
            let _ = Command::new("nft")
                .args([
                    "add", "rule", "inet", "wardknox", "input",
                    "ip", "saddr", "@blocked", "drop",
                ])
                .status();
        }
        if !existing.contains("@blocked6") {
            let _ = Command::new("nft")
                .args([
                    "add", "rule", "inet", "wardknox", "input",
                    "ip6", "saddr", "@blocked6", "drop",
                ])
                .status();
        }
        Ok(())
    }
}

impl FirewallAndHostAdapter for NftablesAdapter {
    fn block_ip(&self, ip: &str, ttl_secs: u64) -> Result<String> {
        let parsed: IpAddr = ip
            .trim()
            .parse()
            .with_context(|| format!("invalid IP address {ip}"))?;
        let ip_str = parsed.to_string();
        let set_name = if parsed.is_ipv4() { "blocked" } else { "blocked6" };
        Self::ensure_base_ruleset()?;

        let elem = format!("{{ {ip_str} timeout {ttl_secs}s }}");
        let status = Command::new("nft")
            .args(["add", "element", "inet", "wardknox", set_name, &elem])
            .status()
            .context("executing nft add element")?;
        if !status.success() {
            bail!("nftables failed to block {ip_str}");
        }
        Ok(format!("nftables blocked {ip_str} in @{set_name} with timeout {ttl_secs}s"))
    }

    fn unblock_ip(&self, ip: &str) -> Result<String> {
        let parsed: IpAddr = ip
            .trim()
            .parse()
            .with_context(|| format!("invalid IP address {ip}"))?;
        let ip_str = parsed.to_string();
        let set_name = if parsed.is_ipv4() { "blocked" } else { "blocked6" };
        let elem = format!("{{ {ip_str} }}");
        let status = Command::new("nft")
            .args(["delete", "element", "inet", "wardknox", set_name, &elem])
            .status()
            .context("executing nft delete element")?;
        if !status.success() {
            bail!("nftables failed to unblock {ip_str}");
        }
        Ok(format!("nftables unblocked {ip_str} from @{set_name}"))
    }

    fn kill_process(&self, pid: u32, expected_name: Option<&str>) -> Result<String> {
        if let Some(expected) = expected_name.map(str::trim).filter(|s| !s.is_empty()) {
            let mut sys = System::new_all();
            sys.refresh_all();
            let Some(proc_info) = sys.process(Pid::from_u32(pid)) else {
                bail!("PID {pid} is no longer running");
            };
            let actual = proc_info.name().to_string_lossy();
            if !actual.eq_ignore_ascii_case(expected) {
                bail!(
                    "refused to kill PID {pid}: expected process '{expected}', found '{actual}' (PID reuse protection)"
                );
            }
        }
        let status = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .context("executing kill -9")?;
        if !status.success() {
            bail!("failed to terminate PID {pid}");
        }
        Ok(format!("terminated PID {pid} via SIGKILL"))
    }

    fn quarantine_file(&self, path: &Path, quarantine_dir: &Path) -> Result<(String, String)> {
        fs::create_dir_all(quarantine_dir)?;
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "quarantined.bin".into());
        let dest = quarantine_dir.join(format!("{}-{fname}", chrono::Utc::now().timestamp()));
        fs::rename(path, &dest).or_else(|_| {
            fs::copy(path, &dest)?;
            fs::remove_file(path)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o000));
        }
        Ok((
            format!("quarantined {} -> {}", path.display(), dest.display()),
            dest.display().to_string(),
        ))
    }

    fn restore_file(&self, quarantine_path: &Path, original_path: &Path) -> Result<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(quarantine_path, fs::Permissions::from_mode(0o644));
        }
        fs::rename(quarantine_path, original_path)?;
        Ok(format!(
            "restored {} -> {}",
            quarantine_path.display(),
            original_path.display()
        ))
    }

    fn isolate_host(&self, allowed_ips: &[String]) -> Result<String> {
        let valid_non_loopback: Vec<IpAddr> = allowed_ips
            .iter()
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_loopback())
            .collect();
        if valid_non_loopback.is_empty() {
            bail!(
                "refused to isolate host: no non-loopback management/control-plane IP configured in safety.protected_ips"
            );
        }

        // Dedicated table keeps isolation cleanly reversible via `nft delete table inet wardknox_isolation`.
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "wardknox_isolation"])
            .status();
        let status = Command::new("nft")
            .args(["add", "table", "inet", "wardknox_isolation"])
            .status()
            .context("creating nftables isolation table")?;
        if !status.success() {
            bail!("failed to create nftables isolation table");
        }
        let _ = Command::new("nft")
            .args([
                "add", "chain", "inet", "wardknox_isolation", "input",
                "{ type filter hook input priority -5; policy drop; }",
            ])
            .status();
        let _ = Command::new("nft")
            .args([
                "add", "chain", "inet", "wardknox_isolation", "output",
                "{ type filter hook output priority -5; policy drop; }",
            ])
            .status();
        for (chain, iface_flag) in [("input", "iif"), ("output", "oif")] {
            let _ = Command::new("nft")
                .args(["add", "rule", "inet", "wardknox_isolation", chain, iface_flag, "lo", "accept"])
                .status();
            let _ = Command::new("nft")
                .args([
                    "add", "rule", "inet", "wardknox_isolation", chain,
                    "ct", "state", "established,related", "accept",
                ])
                .status();
        }
        for ip in &valid_non_loopback {
            let family = if ip.is_ipv4() { "ip" } else { "ip6" };
            let ip_s = ip.to_string();
            let _ = Command::new("nft")
                .args([
                    "add", "rule", "inet", "wardknox_isolation", "input",
                    family, "saddr", &ip_s, "accept",
                ])
                .status();
            let _ = Command::new("nft")
                .args([
                    "add", "rule", "inet", "wardknox_isolation", "output",
                    family, "daddr", &ip_s, "accept",
                ])
                .status();
        }
        tracing::warn!(
            "host isolated via nftables table inet wardknox_isolation (allowing {} management IPs)",
            valid_non_loopback.len()
        );
        Ok(format!(
            "nftables host isolated (allowing {} management/control-plane IPs; reversible via undo)",
            valid_non_loopback.len()
        ))
    }

    fn unisolate_host(&self) -> Result<String> {
        let status = Command::new("nft")
            .args(["delete", "table", "inet", "wardknox_isolation"])
            .status()
            .context("removing nftables isolation table")?;
        if !status.success() {
            bail!("failed to delete nftables isolation table");
        }
        Ok("removed nftables host isolation table".into())
    }

    fn disable_user(&self, username: &str) -> Result<String> {
        let status = Command::new("usermod").args(["-L", username]).status()?;
        if !status.success() {
            bail!("usermod -L failed for {username}");
        }
        Ok(format!("locked local Linux user {username}"))
    }

    fn stop_service(&self, service_name: &str) -> Result<String> {
        let status = Command::new("systemctl")
            .args(["stop", service_name])
            .status()?;
        if !status.success() {
            bail!("systemctl stop failed for {service_name}");
        }
        Ok(format!("stopped systemd service {service_name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_auth_and_double_encoded_web_logs() {
        let fail = parse_auth_log_line(
            "a1",
            "Jan 1 12:00:00 host sshd[123]: Failed password for invalid user root from 203.0.113.42 port 55221 ssh2",
        )
        .unwrap();
        assert_eq!(fail.field("outcome"), Some("failure"));
        assert_eq!(fail.field("src_ip"), Some("203.0.113.42"));

        let web = parse_web_log_line(
            "a1",
            "198.51.100.7 - - \"GET /%252e%252e%252fetc/passwd HTTP/1.1\" 400",
        )
        .unwrap();
        assert_eq!(web.field("src_ip"), Some("198.51.100.7"));

        assert!(parse_web_log_line("a1", "10.0.0.1 - - \"GET /index.html HTTP/1.1\" 200").is_none());
    }

    #[test]
    fn tail_file_and_hash_stream_correctly() {
        let dir = std::env::temp_dir().join(format!("wk_sensor_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("sample.log");
        let mut f = File::create(&path).unwrap();
        for i in 0..300 {
            writeln!(f, "line-{i}").unwrap();
        }
        drop(f);

        let tailed = tail_file(&path, 3).unwrap();
        let lines = tailed["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2].as_str(), Some("line-299"));

        let (hash, bytes) = hash_file_capped(&path).unwrap();
        assert_eq!(hash.len(), 64);
        assert!(bytes > 1000);
        let _ = fs::remove_dir_all(&dir);
    }
}
