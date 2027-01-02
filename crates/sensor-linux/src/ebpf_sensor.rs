//! Userspace loader and event mapper for Wardknox's Aya eBPF sensor.
//!
//! - When compiled on Linux with `--features ebpf`, loads `/usr/lib/wardknox/sensor-linux-ebpf`
//!   (or `WARDKNOX_EBPF_OBJECT`), attaches `sys_enter_execve`, `sys_enter_connect`, and
//!   `sys_enter_setuid`, reads the shared `RingBuf` asynchronously via `tokio::io::unix::AsyncFd`,
//!   and emits redacted `SecurityEvent`s onto a bounded `mpsc` channel.
//! - Mirrors the local `KILL_SWITCH` file state into the kernel `KILL_SWITCH` array map via a
//!   `tokio::sync::watch::Receiver<bool>` so enabling the kill switch pauses optional BPF LSM
//!   enforcement without stopping tracepoint detection/observability.
//! - On non-eBPF builds, older kernels (<5.8), or hosts without `CAP_BPF`, `start_ebpf_sensor`
//!   returns `Ok(None)` so `wardknox-agent` transparently falls back to `sysinfo` + `/proc/net/tcp`.

use agent_core::{redact_sensitive, EventCategory, SecurityEvent, Severity};
use sensor_linux_ebpf_common::{
    c_bytes_to_str, ConnectEvent, EbpfEvent, EbpfEventKind, ExecEvent, SetuidEvent,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::sync::{mpsc, watch};

pub const DEFAULT_EBPF_OBJECT_PATH: &str = "/usr/lib/wardknox/sensor-linux-ebpf";
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Best-effort Linux `/proc` enrichment for `ppid` and `parent_name` on `execve` events
/// so rules like `web-shell-rce` (`parent_name in [nginx, apache2, node, php-fpm]`) match.
#[cfg(target_os = "linux")]
fn lookup_parent_info(pid: u32) -> (u32, String) {
    let stat_path = format!("/proc/{pid}/stat");
    let Ok(stat) = std::fs::read_to_string(stat_path) else {
        return (0, String::new());
    };
    // Format: "pid (comm) state ppid ..." — comm may contain spaces/parens, so split on last ')'.
    let Some(idx) = stat.rfind(')') else {
        return (0, String::new());
    };
    let Some(ppid_str) = stat[idx + 1..].split_whitespace().nth(1) else {
        return (0, String::new());
    };
    let Ok(ppid) = ppid_str.parse::<u32>() else {
        return (0, String::new());
    };
    let parent_name = std::fs::read_to_string(format!("/proc/{ppid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    (ppid, parent_name)
}

#[cfg(not(target_os = "linux"))]
fn lookup_parent_info(_pid: u32) -> (u32, String) {
    (0, String::new())
}

/// Joins the 4 fixed 64-byte NUL-terminated argv slots populated by the eBPF `execve` tracepoint.
fn join_arg_slots(buf: &[u8]) -> String {
    buf.chunks(64)
        .map(c_bytes_to_str)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Converts a raw kernel `EbpfEvent` into a normalized, redacted `SecurityEvent`
/// matching the exact field schema expected by `crates/rules`.
pub fn ebpf_event_to_security_event(agent_id: &str, raw: &EbpfEvent) -> Option<SecurityEvent> {
    if raw.kind == EbpfEventKind::Exec as u32 {
        let ev: ExecEvent = unsafe { raw.payload.exec };
        let caller_comm = c_bytes_to_str(&ev.comm).trim().to_string();
        let filename = c_bytes_to_str(&ev.filename).trim().to_string();
        let args = join_arg_slots(&ev.args);

        // `sys_enter_execve` fires BEFORE the kernel replaces the process image, so `ev.comm`
        // holds the pre-exec caller/parent name (e.g. `nginx`), NOT the executed binary (`sh`).
        // Always derive `process_name` from `filename`'s basename first, falling back to `argv[0]`
        // basename, and only using `ev.comm` when neither path is available.
        fn basename(p: &str) -> &str {
            p.rsplit('/').next().unwrap_or(p).trim()
        }
        let proc_name = if !filename.is_empty() {
            basename(&filename).to_string()
        } else if let Some(argv0) = args.split_whitespace().next() {
            basename(argv0).to_string()
        } else if !caller_comm.is_empty() {
            caller_comm.clone()
        } else {
            "unknown".to_string()
        };

        let (ppid, mut parent_name) = if ev.ppid != 0 {
            (ev.ppid, String::new())
        } else {
            lookup_parent_info(ev.tgid)
        };
        if parent_name.is_empty() && !caller_comm.is_empty() && caller_comm != proc_name {
            // Preserve the pre-exec caller name when `/proc` parent lookup is unavailable
            // (e.g., short-lived fork+exec where the parent exited before userspace read /proc).
            parent_name = caller_comm.clone();
        }

        let mut fields = BTreeMap::new();
        fields.insert("pid".into(), ev.tgid.to_string());
        fields.insert("tid".into(), ev.pid.to_string());
        fields.insert("ppid".into(), ppid.to_string());
        if !parent_name.is_empty() {
            fields.insert("parent_name".into(), parent_name);
        }
        if !caller_comm.is_empty() {
            fields.insert("caller_comm".into(), caller_comm);
        }
        fields.insert("uid".into(), ev.uid.to_string());
        fields.insert("process_name".into(), proc_name.clone());
        fields.insert("exe_path".into(), filename);
        fields.insert("cmdline".into(), redact_sensitive(&args));
        fields.insert("source".into(), "ebpf".into());
        return Some(SecurityEvent::new(
            agent_id,
            "linux",
            EventCategory::Process,
            Severity::Info,
            format!("eBPF exec: {proc_name} (pid={})", ev.tgid),
            fields,
        ));
    }

    if raw.kind == EbpfEventKind::Connect as u32 {
        let ev: ConnectEvent = unsafe { raw.payload.connect };
        let comm = c_bytes_to_str(&ev.comm).to_string();
        let dst_ip = match ev.family {
            AF_INET => Ipv4Addr::new(
                ev.dst_addr[0],
                ev.dst_addr[1],
                ev.dst_addr[2],
                ev.dst_addr[3],
            )
            .to_string(),
            AF_INET6 => Ipv6Addr::from(ev.dst_addr).to_string(),
            _ => return None,
        };
        let mining_port = crate::MINING_POOL_PORTS.contains(&ev.dst_port);
        let mut fields = BTreeMap::new();
        fields.insert("pid".into(), ev.tgid.to_string());
        fields.insert("uid".into(), ev.uid.to_string());
        fields.insert("process_name".into(), comm.clone());
        fields.insert("dst_ip".into(), dst_ip.clone());
        fields.insert("dst_port".into(), ev.dst_port.to_string());
        fields.insert("source".into(), "ebpf".into());
        if mining_port {
            fields.insert("rule_id".into(), "crypto-miner-network".into());
        }
        // Keep raw eBPF events at Info so `RuleEngine` (`crypto-miner-network.yaml`) is the
        // single source of truth — avoids double-reporting raw `sensor_alert` + `RuleMatch`.
        let summary = if mining_port {
            format!(
                "eBPF outbound connection to suspected mining pool {dst_ip}:{} by {comm}",
                ev.dst_port
            )
        } else {
            format!("eBPF outbound connect {dst_ip}:{} by {comm}", ev.dst_port)
        };
        return Some(SecurityEvent::new(
            agent_id,
            "linux",
            EventCategory::Network,
            Severity::Info,
            summary,
            fields,
        ));
    }

    if raw.kind == EbpfEventKind::Setuid as u32 {
        let ev: SetuidEvent = unsafe { raw.payload.setuid };
        let comm = c_bytes_to_str(&ev.comm).to_string();
        let mut fields = BTreeMap::new();
        fields.insert("pid".into(), ev.tgid.to_string());
        fields.insert("process_name".into(), comm.clone());
        fields.insert("current_uid".into(), ev.current_uid.to_string());
        fields.insert("target_uid".into(), ev.target_uid.to_string());
        fields.insert("source".into(), "ebpf".into());
        // Keep raw eBPF setuid events at Info so `ebpf-privesc-setuid.yaml` (with its allowlist)
        // is the single source of truth — eliminates duplicate `sensor_alert` incidents & token burn.
        return Some(SecurityEvent::new(
            agent_id,
            "linux",
            EventCategory::Auth,
            Severity::Info,
            format!(
                "eBPF privilege escalation attempt: {comm} (pid={}) setuid {} -> {}",
                ev.tgid, ev.current_uid, ev.target_uid
            ),
            fields,
        ));
    }

    None
}

/// Handle keeping the attached eBPF programs and background RingBuf reader alive.
pub struct EbpfSensorHandle {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    _task: tokio::task::JoinHandle<()>,
}

/// Starts the Aya eBPF tracepoint sensor when compiled with `--features ebpf` on Linux.
/// Returns `Ok(None)` when unavailable (missing feature flag, older kernel, or missing `CAP_BPF`).
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub fn start_ebpf_sensor(
    agent_id: String,
    tx: mpsc::Sender<SecurityEvent>,
    mut kill_switch_rx: watch::Receiver<bool>,
) -> anyhow::Result<Option<EbpfSensorHandle>> {
    use aya::{
        maps::{Array, RingBuf},
        programs::TracePoint,
        Ebpf,
    };
    use std::path::PathBuf;
    use tokio::io::unix::AsyncFd;

    let obj_path = std::env::var("WARDKNOX_EBPF_OBJECT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_EBPF_OBJECT_PATH));
    if !obj_path.exists() {
        tracing::info!(
            "eBPF object {:?} not found; using polling sensors",
            obj_path
        );
        return Ok(None);
    }

    let mut bpf = Ebpf::load_file(&obj_path)?;
    for (prog_name, category, name) in [
        ("wardknox_execve", "syscalls", "sys_enter_execve"),
        ("wardknox_connect", "syscalls", "sys_enter_connect"),
        ("wardknox_setuid", "syscalls", "sys_enter_setuid"),
    ] {
        let program: &mut TracePoint = bpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("missing eBPF program {prog_name}"))?
            .try_into()?;
        program.load()?;
        program.attach(category, name)?;
    }

    let mut kill_switch_map: Option<Array<_, u32>> = bpf
        .take_map("KILL_SWITCH")
        .and_then(|m| Array::try_from(m).ok());
    if let Some(ref mut map) = kill_switch_map {
        let initial = u32::from(*kill_switch_rx.borrow());
        let _ = map.set(0, initial, 0);
    }

    let ring = RingBuf::try_from(
        bpf.take_map("EVENTS")
            .ok_or_else(|| anyhow::anyhow!("missing EVENTS ring buffer map"))?,
    )?;
    let async_fd = AsyncFd::new(ring)?;

    let task = tokio::spawn(async move {
        // Keep `bpf` alive for the lifetime of the reader task so tracepoints stay attached.
        let _bpf_guard = bpf;
        let mut async_fd = async_fd;
        let mut kill_switch_map = kill_switch_map;
        loop {
            tokio::select! {
                res = async_fd.readable_mut() => {
                    let Ok(mut guard) = res else { break };
                    let ring = guard.get_inner_mut();
                    while let Some(item) = ring.next() {
                        if item.len() >= core::mem::size_of::<EbpfEvent>() {
                            let raw = unsafe {
                                core::ptr::read_unaligned(item.as_ptr() as *const EbpfEvent)
                            };
                            if let Some(evt) = ebpf_event_to_security_event(&agent_id, &raw) {
                                // Drop on backpressure rather than stalling the ring buffer or OOMing.
                                let _ = tx.try_send(evt);
                            }
                        }
                    }
                    guard.clear_ready();
                }
                changed = kill_switch_rx.changed() => {
                    if changed.is_err() {
                        continue;
                    }
                    let active = *kill_switch_rx.borrow();
                    if let Some(ref mut map) = kill_switch_map {
                        if map.set(0, u32::from(active), 0).is_ok() {
                            tracing::info!("synced eBPF KILL_SWITCH map -> {}", u32::from(active));
                        }
                    }
                }
            }
        }
    });

    tracing::info!(
        "Aya eBPF telemetry attached (execve, connect, setuid; kill_switch applies to LSM enforcement only) from {:?}",
        obj_path
    );
    Ok(Some(EbpfSensorHandle { _task: task }))
}

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
pub fn start_ebpf_sensor(
    _agent_id: String,
    _tx: mpsc::Sender<SecurityEvent>,
    _kill_switch_rx: watch::Receiver<bool>,
) -> anyhow::Result<Option<EbpfSensorHandle>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sensor_linux_ebpf_common::{ARGS_LEN, COMM_LEN, PATH_LEN};

    #[test]
    fn joins_four_fixed_argv_slots() {
        let mut args = [0u8; ARGS_LEN];
        args[0..4].copy_from_slice(b"curl");
        args[64..67].copy_from_slice(b"-fs");
        args[128..145].copy_from_slice(b"http://bad.test/x");
        assert_eq!(join_arg_slots(&args), "curl -fs http://bad.test/x");
    }

    #[test]
    fn uses_filename_basename_not_pre_exec_caller_comm() {
        // Simulates `nginx` calling execve("/bin/sh", ...) where `sys_enter_execve` still has comm="nginx".
        let mut comm = [0u8; COMM_LEN];
        comm[..5].copy_from_slice(b"nginx");
        let mut filename = [0u8; PATH_LEN];
        filename[..7].copy_from_slice(b"/bin/sh");
        let mut args = [0u8; ARGS_LEN];
        args[0..2].copy_from_slice(b"sh");
        args[64..66].copy_from_slice(b"-c");
        args[128..130].copy_from_slice(b"id");

        let exec_ev = EbpfEvent::from_exec(ExecEvent {
            pid: 500,
            tgid: 500,
            ppid: 123,
            uid: 33,
            gid: 33,
            _pad: 0,
            ts_ns: 42,
            comm,
            filename,
            args,
        });
        let mapped = ebpf_event_to_security_event("agent-1", &exec_ev).unwrap();
        assert_eq!(mapped.field("process_name"), Some("sh"));
        assert_eq!(mapped.field("parent_name"), Some("nginx"));
        assert_eq!(mapped.field("caller_comm"), Some("nginx"));
        assert_eq!(mapped.field("cmdline"), Some("sh -c id"));
    }

    #[test]
    fn maps_exec_connect_and_setuid_events() {
        let mut comm = [0u8; COMM_LEN];
        comm[..2].copy_from_slice(b"sh");
        let mut filename = [0u8; PATH_LEN];
        filename[..7].copy_from_slice(b"/bin/sh");
        let mut args = [0u8; ARGS_LEN];
        let cmd = b"sh -c curl http://x?token=secret123";
        args[..cmd.len()].copy_from_slice(cmd);

        let exec_ev = EbpfEvent::from_exec(ExecEvent {
            pid: 99,
            tgid: 99,
            ppid: 10,
            uid: 33,
            gid: 33,
            _pad: 0,
            ts_ns: 1,
            comm,
            filename,
            args,
        });
        let mapped = ebpf_event_to_security_event("agent-1", &exec_ev).unwrap();
        assert_eq!(mapped.category, EventCategory::Process);
        assert_eq!(mapped.field("source"), Some("ebpf"));
        assert_eq!(mapped.field("pid"), Some("99"));
        assert!(mapped.field("cmdline").unwrap().contains("[REDACTED]"));

        let mut dst_addr = [0u8; 16];
        dst_addr[..4].copy_from_slice(&[203, 0, 113, 5]);
        let conn_ev = EbpfEvent::from_connect(ConnectEvent {
            pid: 101,
            tgid: 101,
            uid: 1000,
            family: AF_INET,
            dst_port: 3333,
            ts_ns: 2,
            comm,
            dst_addr,
        });
        let mapped_conn = ebpf_event_to_security_event("agent-1", &conn_ev).unwrap();
        assert_eq!(mapped_conn.category, EventCategory::Network);
        assert_eq!(mapped_conn.severity, Severity::Info);
        assert_eq!(mapped_conn.field("rule_id"), Some("crypto-miner-network"));
        assert_eq!(mapped_conn.field("dst_ip"), Some("203.0.113.5"));

        let setuid_ev = EbpfEvent::from_setuid(SetuidEvent {
            pid: 102,
            tgid: 102,
            current_uid: 1000,
            target_uid: 0,
            ts_ns: 3,
            comm,
        });
        let mapped_uid = ebpf_event_to_security_event("agent-1", &setuid_ev).unwrap();
        assert_eq!(mapped_uid.category, EventCategory::Auth);
        assert_eq!(mapped_uid.severity, Severity::Info);
    }
}
