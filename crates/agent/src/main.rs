//! Cross-platform Wardknox Server Security Agent (Ubuntu/Linux + Windows).
//!
//! Operates outbound-only: never listens on any inbound port.
//! Enforces deterministic rules locally in milliseconds, verifies Ed25519
//! signatures on every server-issued diagnostic/response command, and spools
//! events locally in SQLite whenever the control plane is unreachable.

use agent_core::{
    redact_sensitive, AgentConfig, EventCategory, SecurityEvent, Severity,
    SignedCommandType,
};
use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use responder::Responder;
use rules::RuleEngine;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
#[cfg(not(target_os = "windows"))]
use std::fs::File;
#[cfg(not(target_os = "windows"))]
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::sync::{mpsc, watch};
use transport::{CommandAck, ControlPlaneClient, EnrollRequest, EventSpool};

#[derive(Parser)]
#[command(name = "wardknox-agent", about = "Lightweight Rust security agent (Ubuntu & Windows)")]
struct Cli {
    #[arg(long, default_value = "wardknox-agent.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Register this server using a one-time enrollment token from the dashboard
    Enroll {
        #[arg(long)]
        server: String,
        #[arg(long)]
        token: String,
    },
    /// Run the agent daemon loop (health, posture, rule engine, spool sync, signed commands)
    Run,
    /// Run local posture checks immediately (useful for CI/testing)
    Posture,
    /// Activate or clear the local emergency kill switch
    KillSwitch {
        #[arg(long)]
        enable: bool,
    },
}

#[cfg(target_os = "windows")]
fn platform_adapter() -> sensor_windows::WindowsFirewallAdapter {
    sensor_windows::WindowsFirewallAdapter
}

#[cfg(not(target_os = "windows"))]
fn platform_adapter() -> sensor_linux::NftablesAdapter {
    sensor_linux::NftablesAdapter
}

#[cfg(target_os = "windows")]
fn platform_health(sys: &mut System) -> agent_core::HealthSnapshot {
    sensor_windows::collect_health(sys)
}

#[cfg(not(target_os = "windows"))]
fn platform_health(sys: &mut System) -> agent_core::HealthSnapshot {
    sensor_linux::collect_health(sys)
}

#[cfg(target_os = "windows")]
fn platform_posture(agent_id: &str, web_roots: &[&Path]) -> Vec<SecurityEvent> {
    sensor_windows::run_posture_checks(agent_id, web_roots)
}

#[cfg(not(target_os = "windows"))]
fn platform_posture(agent_id: &str, web_roots: &[&Path]) -> Vec<SecurityEvent> {
    sensor_linux::run_posture_checks(agent_id, web_roots)
}

#[cfg(target_os = "windows")]
fn platform_diagnostic(cmd: &agent_core::DiagnosticCommand) -> Result<serde_json::Value> {
    sensor_windows::run_diagnostic(cmd)
}

#[cfg(not(target_os = "windows"))]
fn platform_diagnostic(cmd: &agent_core::DiagnosticCommand) -> Result<serde_json::Value> {
    sensor_linux::run_diagnostic(cmd)
}

fn sanitize_event_for_egress(mut event: SecurityEvent) -> SecurityEvent {
    event.summary = redact_sensitive(&event.summary);
    for (k, v) in event.fields.iter_mut() {
        if !matches!(k.as_str(), "rule_id" | "matched_event_id" | "pid") {
            *v = redact_sensitive(v);
        }
    }
    event
}

fn load_config(path: &Path) -> Result<AgentConfig> {
    if !path.exists() {
        tracing::info!("config {:?} not found, using defaults", path);
        return Ok(AgentConfig::default());
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {:?}", path))?;
    Ok(toml::from_str(&raw)?)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = load_config(&cli.config)?;

    match cli.command {
        Commands::Enroll { server, token } => {
            let mut sys = System::new_all();
            let health = platform_health(&mut sys);
            let client = ControlPlaneClient::new(&server, None)?;
            let resp = client
                .enroll(&EnrollRequest {
                    enrollment_token: token,
                    hostname: health.hostname,
                    os: std::env::consts::OS.into(),
                    os_version: health.os_version,
                    arch: health.arch,
                    agent_version: env!("CARGO_PKG_VERSION").into(),
                })
                .await?;
            cfg.agent_id = resp.agent_id.clone();
            cfg.control_plane_url = server;
            cfg.command_verify_pubkey_hex = resp.command_verify_pubkey_hex;
            cfg.enrollment_token = Some(resp.agent_api_token);
            fs::write(&cli.config, toml::to_string_pretty(&cfg)?)?;
            tracing::info!("enrolled successfully as agent_id={}", resp.agent_id);
        }
        Commands::Posture => {
            let refs: Vec<&Path> = cfg.web_roots.iter().map(|p| p.as_path()).collect();
            let findings = platform_posture(&cfg.agent_id, &refs);
            println!("{}", serde_json::to_string_pretty(&findings)?);
        }
        Commands::KillSwitch { enable } => {
            if enable {
                if let Some(parent) = cfg.safety.kill_switch_file.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(&cfg.safety.kill_switch_file, Utc::now().to_rfc3339())?;
                tracing::warn!("KILL SWITCH ENABLED at {:?}", cfg.safety.kill_switch_file);
            } else if cfg.safety.kill_switch_file.exists() {
                fs::remove_file(&cfg.safety.kill_switch_file)?;
                tracing::info!("kill switch cleared");
            }
        }
        Commands::Run => {
            run_daemon(cfg).await?;
        }
    }
    Ok(())
}

struct ResourceAnomalyMonitor {
    high_cpu_streak: u32,
    high_mem_streak: u32,
    proc_cpu_streaks: HashMap<u32, u32>,
    last_alert_at: Option<chrono::DateTime<Utc>>,
    #[cfg(not(target_os = "windows"))]
    last_mining_net_alert: HashMap<String, chrono::DateTime<Utc>>,
}

impl ResourceAnomalyMonitor {
    fn new() -> Self {
        Self {
            high_cpu_streak: 0,
            high_mem_streak: 0,
            proc_cpu_streaks: HashMap::new(),
            last_alert_at: None,
            #[cfg(not(target_os = "windows"))]
            last_mining_net_alert: HashMap::new(),
        }
    }

    fn evaluate_system(
        &mut self,
        agent_id: &str,
        sys: &System,
    ) -> Option<SecurityEvent> {
        let cpu = sys.global_cpu_usage();
        let total_mem = sys.total_memory();
        let used_mem = sys.used_memory();
        let mem_pct = if total_mem > 0 {
            (used_mem as f64 / total_mem as f64 * 100.0) as f32
        } else {
            0.0
        };

        if cpu >= 90.0 {
            self.high_cpu_streak = self.high_cpu_streak.saturating_add(1);
        } else {
            self.high_cpu_streak = 0;
        }
        if mem_pct >= 92.0 {
            self.high_mem_streak = self.high_mem_streak.saturating_add(1);
        } else {
            self.high_mem_streak = 0;
        }

        let mut active_pids = HashSet::new();
        let mut runaway_proc: Option<(u32, String, f32, u64, String)> = None;
        let mut top_procs: Vec<(u32, String, f32, u64, String)> = Vec::new();

        for (pid, p) in sys.processes() {
            let pid_u32 = pid.as_u32();
            let name = p.name().to_string_lossy().to_string();
            let name_lc = name.to_ascii_lowercase();
            if name_lc.contains("idle") || name_lc == "system idle process" {
                continue;
            }
            active_pids.insert(pid_u32);
            let p_cpu = p.cpu_usage();
            let mem_mb = p.memory() / 1_048_576;
            let cmd = redact_sensitive(
                &p.cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            let entry = self.proc_cpu_streaks.entry(pid_u32).or_insert(0);
            if p_cpu >= 85.0 {
                *entry = entry.saturating_add(1);
                if *entry >= 3 && runaway_proc.as_ref().map(|r| p_cpu > r.2).unwrap_or(true) {
                    runaway_proc = Some((pid_u32, name.clone(), p_cpu, mem_mb, cmd.clone()));
                }
            } else {
                *entry = 0;
            }
            top_procs.push((pid_u32, name, p_cpu, mem_mb, cmd));
        }
        self.proc_cpu_streaks.retain(|pid, _| active_pids.contains(pid));

        let triggered = self.high_cpu_streak >= 3 || self.high_mem_streak >= 3 || runaway_proc.is_some();
        if !triggered {
            return None;
        }

        let now = Utc::now();
        if let Some(prev) = self.last_alert_at {
            if (now - prev).num_seconds() < 600 {
                return None; // 10-minute cooldown to avoid alert storms
            }
        }
        self.last_alert_at = Some(now);

        top_procs.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        let top_summary = top_procs
            .iter()
            .take(3)
            .map(|(pid, n, c, m, _)| format!("{n}(pid={pid}, cpu={c:.1}%, mem={m}MB)"))
            .collect::<Vec<_>>()
            .join(", ");

        let reason = if let Some((pid, name, pcpu, mem_mb, _)) = &runaway_proc {
            format!("Runaway process '{name}' (PID {pid}) sustained {pcpu:.1}% CPU ({mem_mb} MB)")
        } else if self.high_cpu_streak >= 3 {
            format!("Sustained high system CPU ({cpu:.1}%) for {} consecutive checks", self.high_cpu_streak)
        } else {
            format!("Sustained high system memory ({mem_pct:.1}%) for {} consecutive checks", self.high_mem_streak)
        };

        let mut fields = BTreeMap::new();
        fields.insert("rule_id".into(), "resource-exhaustion-anomaly".into());
        fields.insert("title".into(), reason.clone());
        fields.insert("system_cpu_percent".into(), format!("{cpu:.1}"));
        fields.insert("system_mem_percent".into(), format!("{mem_pct:.1}"));
        fields.insert("top_processes".into(), top_summary.clone());
        if let Some((pid, name, pcpu, mem_mb, cmd)) = runaway_proc {
            fields.insert("pid".into(), pid.to_string());
            fields.insert("process_name".into(), name);
            fields.insert("cpu_percent".into(), format!("{pcpu:.1}"));
            fields.insert("memory_mb".into(), mem_mb.to_string());
            fields.insert("cmdline".into(), cmd.chars().take(300).collect());
        }

        Some(SecurityEvent::new(
            agent_id,
            std::env::consts::OS,
            EventCategory::RuleMatch,
            Severity::High,
            format!("{reason} — possible cryptominer or DoS over-usage. Top: {top_summary}"),
            fields,
        ))
    }

    #[cfg(not(target_os = "windows"))]
    fn should_emit_mining_net(&mut self, key: &str) -> bool {
        let now = Utc::now();
        if let Some(prev) = self.last_mining_net_alert.get(key) {
            if (now - *prev).num_seconds() < 600 {
                return false;
            }
        }
        self.last_mining_net_alert.insert(key.to_string(), now);
        true
    }
}

fn enqueue_rule_matches(
    spool: &EventSpool,
    agent_id: &str,
    matches: Vec<rules::RuleMatch>,
) {
    for m in matches {
        let mut f = BTreeMap::new();
        f.insert("rule_id".into(), m.rule_id);
        f.insert("title".into(), redact_sensitive(&m.title));
        f.insert("matched_event_id".into(), m.matched_event_id);
        if let Some(gk) = m.group_key {
            f.insert("group_key".into(), redact_sensitive(&gk));
        }
        let alert = SecurityEvent::new(
            agent_id,
            std::env::consts::OS,
            EventCategory::RuleMatch,
            m.severity,
            redact_sensitive(&m.title),
            f,
        );
        let _ = spool.enqueue(&alert);
    }
}

#[cfg(not(target_os = "windows"))]
fn tail_configured_logs(
    agent_id: &str,
    log_paths: &[PathBuf],
    offsets: &mut HashMap<PathBuf, u64>,
    engine: &mut RuleEngine,
    spool: &EventSpool,
) {
    for path in log_paths {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let len = meta.len();
        let entry = offsets.entry(path.clone()).or_insert(len); // Start at EOF on first boot
        if len < *entry {
            *entry = 0; // Handle log rotation/truncation
        }
        if len == *entry {
            continue;
        }
        let Ok(mut file) = File::open(path) else {
            continue;
        };
        if file.seek(SeekFrom::Start(*entry)).is_err() {
            continue;
        }
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut lines_read = 0usize;
        let is_auth = path.to_string_lossy().to_ascii_lowercase().contains("auth");
        while lines_read < 250 {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) => {
                    *entry = entry.saturating_add(n as u64);
                    lines_read += 1;
                    let evt_opt = if is_auth {
                        sensor_linux::parse_auth_log_line(agent_id, line.trim_end())
                    } else {
                        sensor_linux::parse_web_log_line(agent_id, line.trim_end())
                    };
                    if let Some(evt) = evt_opt {
                        let matches = engine.evaluate(&evt);
                        if !matches.is_empty() {
                            let _ = spool.enqueue(&sanitize_event_for_egress(evt));
                            enqueue_rule_matches(spool, agent_id, matches);
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn tail_configured_logs(
    agent_id: &str,
    _log_paths: &[PathBuf],
    _offsets: &mut HashMap<PathBuf, u64>,
    seen_win_records: &mut HashSet<String>,
    engine: &mut RuleEngine,
    spool: &EventSpool,
) -> bool {
    let mut alert_fired = false;
    for evt in sensor_windows::poll_windows_security_events(agent_id, seen_win_records) {
        let matches = engine.evaluate(&evt);
        if !matches.is_empty() {
            let _ = spool.enqueue(&sanitize_event_for_egress(evt));
            enqueue_rule_matches(spool, agent_id, matches);
            alert_fired = true;
        } else {
            let _ = spool.enqueue(&sanitize_event_for_egress(evt));
        }
    }
    alert_fired
}

async fn flush_spool_once(client: &ControlPlaneClient, agent_id: &str, spool: &EventSpool) {
    // Drain up to 10 batches (500 events) per flush so outages catch up quickly.
    for _ in 0..10 {
        let Ok(batch) = spool.peek_batch(50) else {
            break;
        };
        if batch.is_empty() {
            break;
        }
        let batch_len = batch.len();
        let ids: Vec<i64> = batch.iter().map(|(id, _)| *id).collect();
        let events: Vec<SecurityEvent> = batch.into_iter().map(|(_, e)| e).collect();
        if client.send_events(agent_id, &events).await.is_ok() {
            let _ = spool.delete_ids(&ids);
            if batch_len < 50 {
                break;
            }
        } else {
            break;
        }
    }
}

fn start_fim_watcher(
    agent_id: String,
    watch_paths: &[PathBuf],
    tx: mpsc::Sender<SecurityEvent>,
) -> Option<RecommendedWatcher> {
    let existing: Vec<PathBuf> = watch_paths.iter().filter(|p| p.exists()).cloned().collect();
    if existing.is_empty() {
        return None;
    }
    let platform = std::env::consts::OS.to_string();
    let mut watcher = match notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(ev) = res else { return };
        let change = match ev.kind {
            EventKind::Create(_) => "created",
            EventKind::Modify(_) => "modified",
            EventKind::Remove(_) => "removed",
            _ => return,
        };
        for path in ev.paths {
            let path_str = path.to_string_lossy().to_string();
            let mut fields = BTreeMap::new();
            fields.insert("path".into(), path_str.clone());
            fields.insert("change".into(), change.into());
            fields.insert("source".into(), "fim_notify".into());
            let evt = SecurityEvent::new(
                &agent_id,
                &platform,
                EventCategory::Fim,
                Severity::Info,
                format!("FIM {change}: {path_str}"),
                fields,
            );
            let _ = tx.try_send(evt);
        }
    }) {
        Ok(w) => w,
        Err(err) => {
            tracing::warn!("failed to start FIM watcher: {err}");
            return None;
        }
    };

    let mut watched_count = 0usize;
    for path in &existing {
        if watcher.watch(path, RecursiveMode::Recursive).is_ok() {
            watched_count += 1;
        } else {
            tracing::debug!("FIM could not watch {:?}", path);
        }
    }
    if watched_count == 0 {
        return None;
    }
    tracing::info!("FIM watcher active on {watched_count} path(s)");
    Some(watcher)
}

async fn run_daemon(cfg: AgentConfig) -> Result<()> {
    let mut engine = RuleEngine::load_from_dir(&cfg.rules_dir)?;
    let mut responder = Responder::new(platform_adapter(), cfg.response_mode, cfg.safety.clone());
    let spool = EventSpool::open(&cfg.spool_db_path)?;
    // Rehydrate persisted undo handles so TTL expiries & reversible quarantines survive restarts.
    if let Ok(saved_handles) = spool.load_undo_handles() {
        if !saved_handles.is_empty() {
            tracing::info!("restored {} persisted undo handle(s) from spool DB", saved_handles.len());
            responder.restore_undo_handles(saved_handles);
        }
    }
    let client = ControlPlaneClient::new(&cfg.control_plane_url, cfg.enrollment_token.clone())?;
    let mut sys = System::new_all();
    let mut anomaly_mon = ResourceAnomalyMonitor::new();
    let mut seen_pids: HashSet<(u32, String)> = HashSet::new();
    let mut log_offsets: HashMap<PathBuf, u64> = HashMap::new();
    #[cfg(target_os = "windows")]
    let mut seen_win_records: HashSet<String> = HashSet::new();

    // Start cross-platform FIM watcher for configured `watch_paths`.
    let (fim_tx, mut fim_rx) = mpsc::channel::<SecurityEvent>(1024);
    let _fim_watcher = start_fim_watcher(cfg.agent_id.clone(), &cfg.watch_paths, fim_tx);
    let fim_active = _fim_watcher.is_some();

    // Mirror local KILL_SWITCH file state into the kernel eBPF KILL_SWITCH map.
    let (ks_tx, ks_rx) = watch::channel(responder.kill_switch_active());

    // Start optional Aya eBPF tracepoint sensor on Linux (falls back cleanly to polling).
    let (ebpf_tx, mut ebpf_rx) = mpsc::channel::<SecurityEvent>(4096);
    #[cfg(not(target_os = "windows"))]
    let _ebpf_handle = match sensor_linux::ebpf_sensor::start_ebpf_sensor(
        cfg.agent_id.clone(),
        ebpf_tx,
        ks_rx,
    ) {
        Ok(h) => h,
        Err(err) => {
            tracing::warn!("eBPF sensor unavailable ({err}); falling back to polling sensors");
            None
        }
    };
    #[cfg(target_os = "windows")]
    let _ebpf_handle: Option<()> = {
        drop(ebpf_tx);
        drop(ks_rx);
        None
    };
    let ebpf_active = _ebpf_handle.is_some();
    let mut last_urgent_flush: Option<std::time::Instant> = None;

    tracing::info!(
        "wardknox-agent started (os={}, agent_id={}, rules={}, mode={:?}, fim={}, ebpf={})",
        std::env::consts::OS,
        cfg.agent_id,
        engine.rule_count(),
        cfg.response_mode,
        fim_active,
        ebpf_active,
    );

    let mut health_tick = tokio::time::interval(Duration::from_secs(cfg.health_interval_secs.max(5)));
    let mut process_tick = tokio::time::interval(Duration::from_secs(15));
    let mut log_tick = tokio::time::interval(Duration::from_secs(10));
    let mut cmd_tick = tokio::time::interval(Duration::from_secs(cfg.command_poll_interval_secs.max(3)));
    let mut posture_tick = tokio::time::interval(Duration::from_secs(cfg.posture_interval_secs.max(60)));
    let mut current_rules_version: Option<String> = None;

    loop {
        tokio::select! {
            maybe_ebpf = ebpf_rx.recv(), if ebpf_active => {
                if let Some(evt) = maybe_ebpf {
                    let matches = engine.evaluate(&evt);
                    let high_direct = matches!(evt.severity, Severity::High | Severity::Critical);
                    if !matches.is_empty() || high_direct {
                        let _ = spool.enqueue(&sanitize_event_for_egress(evt));
                        enqueue_rule_matches(&spool, &cfg.agent_id, matches);
                        let should_flush = last_urgent_flush
                            .map(|t| t.elapsed() >= Duration::from_secs(2))
                            .unwrap_or(true);
                        if should_flush {
                            last_urgent_flush = Some(std::time::Instant::now());
                            flush_spool_once(&client, &cfg.agent_id, &spool).await;
                        }
                    }
                }
            }
            maybe_fim = fim_rx.recv(), if fim_active => {
                if let Some(evt) = maybe_fim {
                    let matches = engine.evaluate(&evt);
                    if !matches.is_empty() {
                        let _ = spool.enqueue(&sanitize_event_for_egress(evt));
                        enqueue_rule_matches(&spool, &cfg.agent_id, matches);
                        let should_flush = last_urgent_flush
                            .map(|t| t.elapsed() >= Duration::from_secs(2))
                            .unwrap_or(true);
                        if should_flush {
                            last_urgent_flush = Some(std::time::Instant::now());
                            flush_spool_once(&client, &cfg.agent_id, &spool).await;
                        }
                    }
                }
            }
            _ = process_tick.tick() => {
                let _ = ks_tx.send_if_modified(|v| {
                    let cur = responder.kill_switch_active();
                    if *v != cur { *v = cur; true } else { false }
                });
                sys.refresh_memory();
                sys.refresh_cpu_usage();
                // remove_dead_processes = true so exited processes (e.g. finished builds)
                // are immediately purged and never trigger phantom CPU-spike alerts!
                sys.refresh_processes_specifics(
                    ProcessesToUpdate::All,
                    true,
                    ProcessRefreshKind::everything(),
                );
                let mut urgent_flush = false;
                // Evaluate unseen running processes against deterministic rules
                // (crypto-miner, reverse-shell, web-shell-rce, ransomware-behavior).
                let mut current_seen = HashSet::new();
                let proc_names: HashMap<u32, String> = sys
                    .processes()
                    .iter()
                    .map(|(pid, p)| (pid.as_u32(), p.name().to_string_lossy().to_string()))
                    .collect();

                for (pid, p) in sys.processes() {
                    let pid_u32 = pid.as_u32();
                    let name = p.name().to_string_lossy().to_string();
                    let key = (pid_u32, name.clone());
                    current_seen.insert(key.clone());
                    if seen_pids.contains(&key) {
                        continue;
                    }
                    let parent_name = p
                        .parent()
                        .and_then(|pp| proc_names.get(&pp.as_u32()))
                        .cloned()
                        .unwrap_or_default();
                    let cmdline = p
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let mut fields = BTreeMap::new();
                    fields.insert("pid".into(), pid_u32.to_string());
                    fields.insert("process_name".into(), name.clone());
                    fields.insert("parent_name".into(), parent_name);
                    fields.insert("cmdline".into(), redact_sensitive(&cmdline));
                    fields.insert("cpu_percent".into(), format!("{:.1}", p.cpu_usage()));
                    fields.insert("memory_mb".into(), (p.memory() / 1_048_576).to_string());
                    let evt = SecurityEvent::new(
                        &cfg.agent_id,
                        std::env::consts::OS,
                        EventCategory::Process,
                        Severity::Info,
                        format!("Process observed: {name} (pid={pid_u32})"),
                        fields,
                    );
                    let matches = engine.evaluate(&evt);
                    if !matches.is_empty() {
                        let _ = spool.enqueue(&sanitize_event_for_egress(evt));
                        enqueue_rule_matches(&spool, &cfg.agent_id, matches);
                        urgent_flush = true;
                    }
                }
                seen_pids = current_seen;

                // Sustained high CPU / memory / runaway process anomaly detection (catches renamed miners)
                if let Some(anomaly_evt) = anomaly_mon.evaluate_system(&cfg.agent_id, &sys) {
                    tracing::warn!("{}", anomaly_evt.summary);
                    let _ = spool.enqueue(&anomaly_evt);
                    urgent_flush = true;
                }

                // Linux outbound Stratum mining pool port detection
                #[cfg(not(target_os = "windows"))]
                for net_evt in sensor_linux::scan_mining_pool_connections(&cfg.agent_id) {
                    let dedup_key = net_evt.field("remote_addr_hex").unwrap_or("pool").to_string();
                    if anomaly_mon.should_emit_mining_net(&dedup_key) {
                        let _ = spool.enqueue(&net_evt);
                        urgent_flush = true;
                    }
                }

                if urgent_flush {
                    flush_spool_once(&client, &cfg.agent_id, &spool).await;
                }
            }
            _ = log_tick.tick() => {
                #[cfg(not(target_os = "windows"))]
                {
                    tail_configured_logs(&cfg.agent_id, &cfg.log_paths, &mut log_offsets, &mut engine, &spool);
                }
                #[cfg(target_os = "windows")]
                {
                    if tail_configured_logs(&cfg.agent_id, &cfg.log_paths, &mut log_offsets, &mut seen_win_records, &mut engine, &spool) {
                        flush_spool_once(&client, &cfg.agent_id, &spool).await;
                    }
                }
            }
            _ = health_tick.tick() => {
                let ks_now = responder.kill_switch_active();
                let _ = ks_tx.send_if_modified(|v| {
                    if *v != ks_now { *v = ks_now; true } else { false }
                });
                let health = platform_health(&mut sys);
                match client.heartbeat(&cfg.agent_id, &health, ks_now).await {
                    Ok(Some(remote_ver)) if current_rules_version.as_deref() != Some(remote_ver.as_str()) => {
                        match client.fetch_rules(&cfg.agent_id).await {
                            Ok((ver, raw_rules)) => {
                                let mut parsed = Vec::new();
                                let mut keep_files = std::collections::HashSet::new();
                                let _ = fs::create_dir_all(&cfg.rules_dir);
                                for (rule_id, yaml) in raw_rules {
                                    if let Ok(rule) = RuleEngine::parse_yaml_rule(&yaml) {
                                        let safe_name = format!("{rule_id}.yaml");
                                        if !rule_id.contains('/') && !rule_id.contains('\\') && !rule_id.contains("..") {
                                            let _ = fs::write(cfg.rules_dir.join(&safe_name), &yaml);
                                            keep_files.insert(safe_name);
                                        }
                                        parsed.push(rule);
                                    } else {
                                        tracing::warn!("skipped invalid synced rule '{rule_id}'");
                                    }
                                }
                                // Remove deleted rule YAMLs locally
                                if let Ok(entries) = fs::read_dir(&cfg.rules_dir) {
                                    for entry in entries.flatten() {
                                        let name = entry.file_name().to_string_lossy().to_string();
                                        if (name.ends_with(".yaml") || name.ends_with(".yml")) && !keep_files.contains(&name) {
                                            let _ = fs::remove_file(entry.path());
                                        }
                                    }
                                }
                                let count = parsed.len();
                                engine.replace_rules(parsed);
                                current_rules_version = Some(ver.clone());
                                tracing::info!("hot-reloaded {count} rules from control plane (version={})", &ver[..ver.len().min(12)]);
                            }
                            Err(err) => {
                                tracing::warn!("rule sync failed (keeping local rules): {err}");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!("heartbeat failed (will keep protecting locally): {err}");
                    }
                }
                // Automatically expire temporary firewall IP blocks (enforces TTL on Windows & Linux).
                for (undo_id, expired) in responder.expire_due_blocks_with_ids(Utc::now()) {
                    if expired.status == "executed" {
                        let _ = spool.delete_undo_handle(&undo_id);
                    }
                    tracing::info!("auto-expired block: {} ({})", expired.detail, expired.status);
                }
                // Flush spooled events if control plane is reachable.
                flush_spool_once(&client, &cfg.agent_id, &spool).await;
            }
            _ = posture_tick.tick() => {
                let refs: Vec<&Path> = cfg.web_roots.iter().map(|p| p.as_path()).collect();
                for finding in platform_posture(&cfg.agent_id, &refs) {
                    let matches = engine.evaluate(&finding);
                    // Keep the raw posture event at Info when a rule already matches it
                    // so we never create both a `sensor_alert` and a `RuleMatch` incident.
                    let mut raw = sanitize_event_for_egress(finding);
                    if !matches.is_empty() {
                        raw.severity = Severity::Info;
                    }
                    let _ = spool.enqueue(&raw);
                    for m in matches {
                        let mut f = BTreeMap::new();
                        f.insert("rule_id".into(), m.rule_id);
                        f.insert("title".into(), redact_sensitive(&m.title));
                        f.insert("matched_event_id".into(), m.matched_event_id);
                        let alert = SecurityEvent::new(
                            &cfg.agent_id,
                            std::env::consts::OS,
                            EventCategory::RuleMatch,
                            m.severity,
                            redact_sensitive(&m.title),
                            f,
                        );
                        let _ = spool.enqueue(&alert);
                    }
                }
            }
            _ = cmd_tick.tick() => {
                let ks_now = responder.kill_switch_active();
                let _ = ks_tx.send_if_modified(|v| {
                    if *v != ks_now { *v = ks_now; true } else { false }
                });
                let Ok(commands) = client.fetch_commands(&cfg.agent_id).await else {
                    continue;
                };
                for cmd in commands {
                    if let Err(err) = cmd.verify(&cfg.agent_id, &cfg.command_verify_pubkey_hex, Utc::now()) {
                        tracing::warn!("rejected command {}: {err}", cmd.command_id);
                        let _ = client.ack_command(&CommandAck {
                            agent_id: cfg.agent_id.clone(),
                            command_id: cmd.command_id,
                            status: "rejected".into(),
                            result: serde_json::json!({ "error": err.to_string() }),
                        }).await;
                        continue;
                    }

                    let (status, result) = match cmd.payload {
                        SignedCommandType::Diagnostic(ref diag) => match platform_diagnostic(diag) {
                            Ok(val) => ("completed".to_string(), val),
                            Err(err) => ("failed".to_string(), serde_json::json!({ "error": err.to_string() })),
                        },
                        SignedCommandType::Response(ref action) => {
                            let outcome = responder.execute(action, cmd.human_approved);
                            if let Some(ref handle) = outcome.undo {
                                let _ = spool.save_undo_handle(handle);
                            }
                            if let agent_core::ResponseAction::Undo { undo_id } = action {
                                if outcome.status == "executed" {
                                    let _ = spool.delete_undo_handle(undo_id);
                                }
                            }
                            (outcome.status.clone(), serde_json::to_value(outcome).unwrap_or_default())
                        }
                    };

                    let _ = client.ack_command(&CommandAck {
                        agent_id: cfg.agent_id.clone(),
                        command_id: cmd.command_id,
                        status,
                        result,
                    }).await;
                }
            }
        }
    }
}
