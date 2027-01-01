//! Windows Server / Desktop sensors and firewall responder adapter.
//!
//! Covers (no kernel driver in v1—matches the PDF build plan):
//! - Health (CPU, memory, disk, uptime) via `sysinfo`
//! - Windows Event Log monitoring via `wevtutil` / XML parsing for Event IDs:
//!   - `4624` (Logon success), `4625` (Logon failure / brute force)
//!   - `7045` (New service installed / persistence)
//!   - `4720` (User account created / persistence)
//!   - `4104` (PowerShell script block logging)
//! - Extension point for `ferrisetw` ETW consumer (process, network, DNS)
//! - Vibe-coded posture checks (exposed `.env`, `.git` in `inetpub\wwwroot` or app dirs)
//! - Read-only diagnostic command execution (strict allowlist, no arbitrary shell)
//! - Firewall adapter using Windows Firewall rules (`Wardknox-Block-<ip>`) for reactive blocking
//!   (upgradeable to native WFP API calls via the `windows` crate).

use agent_core::{
    inspect_file_snippet_from_path, redact_sensitive, DiagnosticCommand, EventCategory,
    HealthSnapshot, SecurityEvent, Severity,
};
use anyhow::{bail, Context, Result};
use responder::FirewallAndHostAdapter;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use sysinfo::{Disks, Pid, System};

pub const TRACKED_EVENT_IDS: &[u32] = &[4624, 4625, 7045, 4720, 4104];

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
        .find(|d| d.mount_point().to_string_lossy().starts_with('C'))
        .or_else(|| disks.iter().next())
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
        hostname: System::host_name().unwrap_or_else(|| "unknown-win".into()),
        os_name: System::name().unwrap_or_else(|| "Windows".into()),
        os_version: System::os_version().unwrap_or_default(),
        arch: std::env::consts::ARCH.into(),
    }
}

/// Converts a Windows Event Log record (4624, 4625, 7045, 4720, 4104) into a normalized event.
pub fn normalize_event_record(
    agent_id: &str,
    event_id: u32,
    src_ip: Option<&str>,
    account: Option<&str>,
    raw_message: &str,
) -> SecurityEvent {
    let clean = redact_sensitive(raw_message);
    let mut fields = BTreeMap::new();
    fields.insert("event_id".into(), event_id.to_string());
    if let Some(ip) = src_ip {
        fields.insert("src_ip".into(), ip.into());
    }
    if let Some(user) = account {
        fields.insert("user".into(), user.into());
    }
    fields.insert("message".into(), clean);

    let (category, severity, summary) = match event_id {
        4625 => {
            fields.insert("outcome".into(), "failure".into());
            fields.insert("service".into(), "rdp/smb".into());
            (
                EventCategory::Auth,
                Severity::Medium,
                format!(
                    "Windows failed logon (4625) for {} from {}",
                    account.unwrap_or("unknown"),
                    src_ip.unwrap_or("local")
                ),
            )
        }
        4624 => {
            fields.insert("outcome".into(), "success".into());
            (
                EventCategory::Auth,
                Severity::Info,
                format!(
                    "Windows logon success (4624) for {}",
                    account.unwrap_or("unknown")
                ),
            )
        }
        7045 => (
            EventCategory::Fim,
            Severity::High,
            "New Windows service installed (Event ID 7045)".into(),
        ),
        4720 => (
            EventCategory::Fim,
            Severity::High,
            format!(
                "New Windows user account created (4720): {}",
                account.unwrap_or("unknown")
            ),
        ),
        4104 => (
            EventCategory::Log,
            Severity::Low,
            "PowerShell script block logged (Event ID 4104)".into(),
        ),
        _ => (
            EventCategory::Log,
            Severity::Info,
            format!("Windows Event ID {event_id}"),
        ),
    };

    SecurityEvent::new(agent_id, "windows", category, severity, summary, fields)
}

/// Vibe-coded web app posture checks on Windows (`.env`, `.git/config`).
pub fn run_posture_checks(agent_id: &str, web_roots: &[&Path]) -> Vec<SecurityEvent> {
    let mut findings = Vec::new();
    for root in web_roots {
        if !root.exists() {
            continue;
        }
        for (rel, ftype) in [(".env", "exposed_env"), (".git\\config", "exposed_git")] {
            let candidate = root.join(rel);
            if candidate.exists() {
                let mut fields = BTreeMap::new();
                fields.insert("finding_type".into(), ftype.into());
                fields.insert("path".into(), candidate.display().to_string());
                findings.push(SecurityEvent::new(
                    agent_id,
                    "windows",
                    EventCategory::Posture,
                    Severity::High,
                    format!("Exposed {rel} detected at {}", candidate.display()),
                    fields,
                ));
            }
        }
    }
    findings
}

fn is_sensitive_read_path(path: &str) -> bool {
    let p = path.trim().replace('/', "\\").to_ascii_lowercase();
    if p.is_empty() || p.contains("..") || p.contains('\0') {
        return true;
    }
    p.ends_with("\\.env")
        || p == ".env"
        || p.contains(".env.")
        || p.contains("\\.ssh\\")
        || p.contains("\\.aws\\")
        || p.contains("\\.docker\\config.json")
        || p.contains("\\programdata\\wardknox")
        || p.ends_with("\\.npmrc")
        || p.ends_with("\\.pypirc")
        || p.ends_with("\\wp-config.php")
        || p.ends_with("\\appsettings.json")
        || p.ends_with(".pem")
        || p.ends_with(".key")
        || p.ends_with(".pfx")
        || p.ends_with(".p12")
        || p.ends_with(".kdbx")
        || p.contains("id_rsa")
        || p.contains("id_ed25519")
        || p.contains(".runtime_llm_config.json")
        || p.contains(".runtime_platform_config.json")
        || p.contains("wardknox-agent.toml")
}

fn strip_windows_extended_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn is_allowed_recent_dir(dir: &str) -> bool {
    let d = dir.trim().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
    if d.is_empty() || d.contains("..") || d.contains('\0') {
        return false;
    }
    let allowed = [
        "c:\\windows\\temp",
        "c:\\temp",
        "c:\\inetpub\\wwwroot",
        "c:\\users\\public",
        "c:\\programdata",
    ];
    allowed.iter().any(|a| d == *a || d.starts_with(&format!("{a}\\")))
}

fn is_safe_service_ident(svc: &str) -> bool {
    !svc.is_empty()
        && svc.len() <= 64
        && !svc.starts_with('-')
        && svc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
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

fn tail_file_win(path: &Path, lines: usize) -> Result<Vec<String>> {
    const MAX_TAIL_BYTES: u64 = 256 * 1024;
    let mut file = File::open(path).with_context(|| format!("reading {:?}", path))?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start_pos = len.saturating_sub(MAX_TAIL_BYTES);
    file.seek(SeekFrom::Start(start_pos))?;
    let mut buf = Vec::with_capacity((len - start_pos) as usize);
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut raw_lines: Vec<&str> = text.lines().collect();
    if start_pos > 0 && !raw_lines.is_empty() {
        raw_lines.remove(0);
    }
    let start = raw_lines.len().saturating_sub(lines);
    Ok(raw_lines[start..].iter().map(|l| redact_sensitive(l)).collect())
}

/// Executes ONLY allowlisted, read-only diagnostic commands on Windows.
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
            let exe_hash = p.exe().and_then(|x| {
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
                "note": "Environment variables are intentionally omitted to protect secrets."
            }))
        }
        DiagnosticCommand::ListListeningPorts => {
            let out = Command::new("netstat").args(["-ano"]).output();
            match out {
                Ok(o) => Ok(serde_json::json!({
                    "output": String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .filter(|l| l.contains("LISTENING"))
                        .take(200)
                        .collect::<Vec<_>>()
                })),
                Err(e) => Ok(serde_json::json!({ "error": e.to_string() })),
            }
        }
        DiagnosticCommand::ListOutboundConnections { limit } => {
            let out = Command::new("netstat").args(["-ano"]).output();
            match out {
                Ok(o) => Ok(serde_json::json!({
                    "connections": String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .filter(|l| l.contains("ESTABLISHED"))
                        .take((*limit).min(200))
                        .map(redact_sensitive)
                        .collect::<Vec<_>>()
                })),
                Err(e) => Ok(serde_json::json!({ "error": e.to_string() })),
            }
        }
        DiagnosticCommand::TailAuthLog { lines } => {
            let out = Command::new("wevtutil")
                .args([
                    "qe",
                    "Security",
                    "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4720)]]",
                    &format!("/c:{}", (*lines).min(100)),
                    "/rd:true",
                    "/f:text",
                ])
                .output();
            match out {
                Ok(o) => Ok(serde_json::json!({
                    "output": redact_sensitive(&String::from_utf8_lossy(&o.stdout))
                })),
                Err(e) => Ok(serde_json::json!({ "error": e.to_string() })),
            }
        }
        DiagnosticCommand::TailWebLog { path, lines } => {
            if is_sensitive_read_path(path) || !path.to_ascii_lowercase().ends_with(".log") {
                bail!("TailWebLog only permits non-sensitive .log files");
            }
            let canonical = fs::canonicalize(Path::new(path))
                .with_context(|| format!("resolving {path}"))?;
            let raw_canonical = canonical.to_string_lossy();
            let normalized = strip_windows_extended_prefix(&raw_canonical);
            if is_sensitive_read_path(normalized) || !normalized.to_ascii_lowercase().ends_with(".log") {
                bail!("TailWebLog refused symlink targeting sensitive or non-.log path");
            }
            let clean_lines = tail_file_win(&canonical, (*lines).min(200))?;
            Ok(serde_json::json!({ "path": path, "lines": clean_lines }))
        }
        DiagnosticCommand::InspectFileHash { path } => {
            if is_sensitive_read_path(path) {
                bail!("refused to inspect sensitive secret/config path: {path}");
            }
            let canonical = fs::canonicalize(Path::new(path))
                .with_context(|| format!("resolving {path}"))?;
            let raw_canonical = canonical.to_string_lossy();
            let normalized = strip_windows_extended_prefix(&raw_canonical);
            if is_sensitive_read_path(normalized) {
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
            let raw_canonical = canonical.to_string_lossy();
            let normalized = strip_windows_extended_prefix(&raw_canonical);
            if is_sensitive_read_path(normalized) || !is_allowed_recent_dir(normalized) {
                bail!(
                    "InspectFileSnippet only permits non-sensitive files under approved directories (e.g. C:\\Windows\\Temp, C:\\Temp, C:\\inetpub\\wwwroot, C:\\Users\\Public, C:\\ProgramData)"
                );
            }
            inspect_file_snippet_from_path(path, &canonical, *lines)
        }
        DiagnosticCommand::ListRecentFiles { dir, hours } => {
            if !is_allowed_recent_dir(dir) {
                bail!("ListRecentFiles only permits safe high-signal directories (e.g. C:\\Windows\\Temp, C:\\Temp, C:\\inetpub\\wwwroot, C:\\Users\\Public)");
            }
            let canonical_dir = fs::canonicalize(Path::new(dir))
                .with_context(|| format!("resolving {dir}"))?;
            let raw_dir = canonical_dir.to_string_lossy();
            let norm_dir = strip_windows_extended_prefix(&raw_dir);
            if !is_allowed_recent_dir(norm_dir) {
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
            let q = Command::new("sc").args(["query", svc]).output();
            let qc = Command::new("sc").args(["qc", svc]).output();
            Ok(serde_json::json!({
                "service": svc,
                "status": q.ok().map(|o| redact_sensitive(&String::from_utf8_lossy(&o.stdout))),
                "config": qc.ok().map(|o| redact_sensitive(&String::from_utf8_lossy(&o.stdout))),
            }))
        }
        DiagnosticCommand::CheckPersistence => {
            let tasks = Command::new("schtasks").args(["/query", "/fo", "LIST"]).output();
            let services = Command::new("sc").args(["query", "type=", "service"]).output();
            Ok(serde_json::json!({
                "scheduled_tasks_preview": tasks.ok().map(|o| String::from_utf8_lossy(&o.stdout).lines().take(60).map(str::to_string).collect::<Vec<_>>()),
                "services_preview": services.ok().map(|o| String::from_utf8_lossy(&o.stdout).lines().take(60).map(str::to_string).collect::<Vec<_>>()),
            }))
        }
        DiagnosticCommand::CheckExposedFiles { web_roots } => {
            let refs: Vec<&Path> = web_roots.iter().map(Path::new).collect();
            Ok(serde_json::json!({ "findings": run_posture_checks("diag", &refs) }))
        }
        DiagnosticCommand::RunPostureScan => {
            Ok(serde_json::json!({
                "findings": run_posture_checks("diag", &[Path::new(r"C:\inetpub\wwwroot")])
            }))
        }
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim().to_string())
}

fn extract_xml_data_field(xml: &str, name: &str) -> Option<String> {
    let needle = format!("Name='{name}'>");
    let needle_dq = format!("Name=\"{name}\">");
    let (idx, len) = xml
        .find(&needle)
        .map(|i| (i, needle.len()))
        .or_else(|| xml.find(&needle_dq).map(|i| (i, needle_dq.len())))?;
    let start = idx + len;
    let end = start + xml[start..].find("</Data>")?;
    let val = xml[start..end].trim();
    if val.is_empty() || val == "-" {
        None
    } else {
        Some(val.to_string())
    }
}

/// Polls recent Windows Event Log entries (Security 4624/4625/4720 and System 7045)
/// via `wevtutil`, deduplicating by EventRecordID.
pub fn poll_windows_security_events(
    agent_id: &str,
    seen_record_ids: &mut HashSet<String>,
) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let queries = [
        (
            "Security",
            "*[System[(EventID=4625 or EventID=4720 or EventID=4624)]]",
        ),
        ("System", "*[System[(EventID=7045)]]"),
    ];
    let first_run = seen_record_ids.is_empty();

    for (channel, xpath) in queries {
        let Ok(out) = Command::new("wevtutil")
            .args(["qe", channel, &format!("/q:{xpath}"), "/c:25", "/rd:true", "/f:xml"])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let xml = String::from_utf8_lossy(&out.stdout);
        for chunk in xml.split("<Event ").skip(1) {
            let Some(rec_id) = extract_xml_tag(chunk, "EventRecordID") else {
                continue;
            };
            let key = format!("{channel}:{rec_id}");
            if !seen_record_ids.insert(key) {
                continue;
            }
            // Seed baseline on first poll so historical logs aren't replayed as fresh alerts.
            if first_run {
                continue;
            }
            let Some(eid_str) = extract_xml_tag(chunk, "EventID") else {
                continue;
            };
            let Ok(event_id) = eid_str.parse::<u32>() else {
                continue;
            };
            let src_ip = extract_xml_data_field(chunk, "IpAddress");
            let account = extract_xml_data_field(chunk, "TargetUserName");
            let summary_msg = extract_xml_data_field(chunk, "ServiceName")
                .map(|s| format!("Service installed: {s}"))
                .unwrap_or_else(|| format!("Windows Event {event_id} in {channel} log"));
            events.push(normalize_event_record(
                agent_id,
                event_id,
                src_ip.as_deref(),
                account.as_deref(),
                &summary_msg,
            ));
        }
    }

    if seen_record_ids.len() > 4096 {
        let keep: HashSet<String> = seen_record_ids.iter().take(2048).cloned().collect();
        *seen_record_ids = keep;
    }
    events
}

/// User-mode Windows Firewall adapter (reactive blocking; no kernel driver in v1).
pub struct WindowsFirewallAdapter;

impl FirewallAndHostAdapter for WindowsFirewallAdapter {
    fn block_ip(&self, ip: &str, ttl_secs: u64) -> Result<String> {
        let parsed: IpAddr = ip
            .trim()
            .parse()
            .with_context(|| format!("invalid IP address {ip}"))?;
        let ip_str = parsed.to_string();
        let rule_name = format!("Wardknox-Block-{ip_str}");
        let status = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=in",
                "action=block",
                &format!("remoteip={ip_str}"),
            ])
            .status()
            .context("executing netsh advfirewall add rule")?;
        if !status.success() {
            bail!("Windows Firewall failed to block {ip_str}");
        }
        Ok(format!(
            "Windows Firewall rule {rule_name} added (auto-expiry scheduled in {ttl_secs}s)"
        ))
    }

    fn unblock_ip(&self, ip: &str) -> Result<String> {
        let parsed: IpAddr = ip
            .trim()
            .parse()
            .with_context(|| format!("invalid IP address {ip}"))?;
        let ip_str = parsed.to_string();
        let rule_name = format!("Wardknox-Block-{ip_str}");
        let status = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .status()
            .context("executing netsh advfirewall delete rule")?;
        if !status.success() {
            bail!("Windows Firewall failed to unblock {ip_str}");
        }
        Ok(format!("removed Windows Firewall rule {rule_name}"))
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
        let status = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status()
            .context("executing taskkill")?;
        if !status.success() {
            bail!("taskkill failed for PID {pid}");
        }
        Ok(format!("terminated PID {pid} via taskkill"))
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
        Ok((
            format!("quarantined {} -> {}", path.display(), dest.display()),
            dest.display().to_string(),
        ))
    }

    fn restore_file(&self, quarantine_path: &Path, original_path: &Path) -> Result<String> {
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
                "refused to isolate Windows host: no non-loopback management/control-plane IP configured in safety.protected_ips"
            );
        }
        for ip in &valid_non_loopback {
            let ip_s = ip.to_string();
            for (dir, label) in [("in", "In"), ("out", "Out")] {
                let name = format!("Wardknox-Isolate-Allow-{label}-{ip_s}");
                let status = Command::new("netsh")
                    .args([
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        &format!("name={name}"),
                        &format!("dir={dir}"),
                        "action=allow",
                        &format!("remoteip={ip_s}"),
                    ])
                    .status()
                    .context("adding Windows isolation allow rule")?;
                if !status.success() {
                    bail!("failed to add Windows isolation allow rule for {ip_s} ({dir})");
                }
            }
        }
        let status = Command::new("netsh")
            .args([
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,blockoutbound",
            ])
            .status()
            .context("enabling Windows isolation policy")?;
        if !status.success() {
            bail!("failed to apply Windows Firewall isolation policy");
        }
        tracing::warn!(
            "Windows host isolated (allowing {} management IPs)",
            valid_non_loopback.len()
        );
        Ok(format!(
            "Windows Firewall host isolated (allowing {} management/control-plane IPs; reversible via undo)",
            valid_non_loopback.len()
        ))
    }

    fn unisolate_host(&self) -> Result<String> {
        let status = Command::new("netsh")
            .args([
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,allowoutbound",
            ])
            .status()
            .context("restoring Windows Firewall default policy")?;
        if !status.success() {
            bail!("failed to restore Windows Firewall policy");
        }
        // Best-effort cleanup of allow rules created during isolation.
        if let Ok(out) = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(rest) = line.strip_prefix("Rule Name:") {
                    let rule = rest.trim();
                    if rule.starts_with("Wardknox-Isolate-Allow-") {
                        let _ = Command::new("netsh")
                            .args([
                                "advfirewall",
                                "firewall",
                                "delete",
                                "rule",
                                &format!("name={rule}"),
                            ])
                            .status();
                    }
                }
            }
        }
        Ok("restored Windows Firewall policy and removed isolation allow rules".into())
    }

    fn disable_user(&self, username: &str) -> Result<String> {
        let status = Command::new("net")
            .args(["user", username, "/active:no"])
            .status()?;
        if !status.success() {
            bail!("failed to disable Windows user {username}");
        }
        Ok(format!("disabled Windows account {username}"))
    }

    fn stop_service(&self, service_name: &str) -> Result<String> {
        let status = Command::new("sc").args(["stop", service_name]).status()?;
        if !status.success() {
            bail!("sc stop failed for {service_name}");
        }
        Ok(format!("stopped Windows service {service_name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn tail_and_hash_stream_on_windows() {
        let dir = std::env::temp_dir().join(format!("wk_win_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("app.log");
        let mut f = File::create(&path).unwrap();
        for i in 0..250 {
            writeln!(f, "entry-{i}").unwrap();
        }
        drop(f);

        let tailed = tail_file_win(&path, 2).unwrap();
        assert_eq!(tailed, vec!["entry-248", "entry-249"]);

        let (hash, bytes) = hash_file_capped(&path).unwrap();
        assert_eq!(hash.len(), 64);
        assert!(bytes > 1000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_sensitive_and_traversal_paths() {
        assert!(is_sensitive_read_path(r"C:\app\.env"));
        assert!(is_sensitive_read_path(r"C:\inetpub\wwwroot\..\..\Windows\win.ini"));
        assert!(!is_sensitive_read_path(r"C:\inetpub\wwwroot\logs\access.log"));
    }
}
