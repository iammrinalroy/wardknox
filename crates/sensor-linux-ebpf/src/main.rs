//! Wardknox Linux eBPF telemetry programs (Aya, kernel 5.8+).
//!
//! Hooks:
//! - `tracepoint/syscalls/sys_enter_execve`: real-time process executions & argv preview
//! - `tracepoint/syscalls/sys_enter_connect`: outbound IPv4/IPv6 connects (skips loopback)
//! - `tracepoint/syscalls/sys_enter_setuid`: privilege escalation transitions to UID 0
//! - Optional `lsm/bprm_check_security` (behind `lsm` feature): kill-switch-gated inline block
//!
//! Uses a `PerCpuArray<ExecEvent>` scratch map and direct `RingBuf` writes so every
//! function stays well under the Linux kernel's 512-byte eBPF stack limit.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{Array, PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use core::ptr::{addr_of_mut, copy_nonoverlapping, write};
use sensor_linux_ebpf_common::{
    ConnectEvent, EbpfEvent, EbpfEventKind, ExecEvent, SetuidEvent, COMM_LEN,
};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Shared 256 KiB ring buffer streaming normalized fixed-size structs to userspace.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Per-CPU scratch space for `ExecEvent` so we stay far below the 512-byte BPF stack limit.
#[map]
static SCRATCH_EXEC: PerCpuArray<ExecEvent> = PerCpuArray::with_max_entries(1, 0);

/// Local kill-switch flag controlled by userspace (`0` = enforce, `1` = paused).
/// Applies ONLY to inline BPF LSM enforcement hooks — never stops observability/detection tracepoints.
#[map]
static KILL_SWITCH: Array<u32> = Array::with_max_entries(1, 0);

#[cfg_attr(not(feature = "lsm"), allow(dead_code))]
#[inline(always)]
fn kill_switch_active() -> bool {
    matches!(KILL_SWITCH.get(0), Some(1))
}

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    _zero: [u8; 8],
}

#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

/// Tracepoint layout for `syscalls/sys_enter_execve`:
/// offset 0..16: common header + __syscall_nr
/// offset 16: const char *filename
/// offset 24: const char *const *argv
#[tracepoint(category = "syscalls", name = "sys_enter_execve")]
pub fn wardknox_execve(ctx: TracePointContext) -> u32 {
    // Always observe — KILL_SWITCH only pauses enforcement, never detection.
    match try_execve(&ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_execve(ctx: &TracePointContext) -> Result<u32, i64> {
    let ev_ptr = match SCRATCH_EXEC.get_ptr_mut(0) {
        Some(p) => p,
        None => return Ok(0),
    };
    let ev = unsafe { &mut *ev_ptr };

    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; COMM_LEN]);

    ev.pid = pid_tgid as u32;
    ev.tgid = (pid_tgid >> 32) as u32;
    ev.ppid = 0; // Enriched in userspace from cached proc map / fork tracepoint
    ev.uid = uid_gid as u32;
    ev.gid = (uid_gid >> 32) as u32;
    ev._pad = 0;
    ev.ts_ns = unsafe { bpf_ktime_get_ns() };
    ev.comm = comm;
    ev.filename[0] = 0;

    let filename_ptr: *const u8 = unsafe { ctx.read_at(16)? };
    let argv_ptr: *const *const u8 = unsafe { ctx.read_at(24)? };

    if !filename_ptr.is_null() {
        let _ = unsafe { bpf_probe_read_user_str_bytes(filename_ptr, &mut ev.filename) };
    }

    // Capture first 4 argv entries into 4 fixed 64-byte slots inside `ev.args` (256B total).
    // Zero nested loops and zero stack copy buffers -> verifies in a few hundred insns on all kernels.
    ev.args[0] = 0;
    ev.args[64] = 0;
    ev.args[128] = 0;
    ev.args[192] = 0;
    if !argv_ptr.is_null() {
        let mut i: usize = 0;
        while i < 4 {
            let arg_ptr: *const u8 = match unsafe { bpf_probe_read_user(argv_ptr.add(i)) } {
                Ok(p) => p,
                Err(_) => break,
            };
            if arg_ptr.is_null() {
                break;
            }
            let dst = match i {
                0 => &mut ev.args[0..64],
                1 => &mut ev.args[64..128],
                2 => &mut ev.args[128..192],
                _ => &mut ev.args[192..256],
            };
            let _ = unsafe { bpf_probe_read_user_str_bytes(arg_ptr, dst) };
            i += 1;
        }
    }

    if let Some(mut entry) = EVENTS.reserve::<EbpfEvent>(0) {
        let dst = entry.as_mut_ptr();
        unsafe {
            write(addr_of_mut!((*dst).kind), EbpfEventKind::Exec as u32);
            write(addr_of_mut!((*dst)._reserved), 0u32);
            copy_nonoverlapping(
                ev_ptr as *const u8,
                addr_of_mut!((*dst).payload.exec) as *mut u8,
                core::mem::size_of::<ExecEvent>(),
            );
        }
        entry.submit(0);
    }
    Ok(0)
}

/// Tracepoint layout for `syscalls/sys_enter_connect`:
/// offset 16: int fd
/// offset 24: struct sockaddr *uservaddr
/// offset 32: int addrlen
#[tracepoint(category = "syscalls", name = "sys_enter_connect")]
pub fn wardknox_connect(ctx: TracePointContext) -> u32 {
    // Always observe — KILL_SWITCH only pauses enforcement, never detection.
    match try_connect(&ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_connect(ctx: &TracePointContext) -> Result<u32, i64> {
    let sockaddr_ptr: *const u16 = unsafe { ctx.read_at(24)? };
    if sockaddr_ptr.is_null() {
        return Ok(0);
    }
    let family: u16 = unsafe { bpf_probe_read_user(sockaddr_ptr)? };
    let mut dst_addr = [0u8; 16];
    let dst_port: u16;

    if family == AF_INET {
        let sa: SockAddrIn = unsafe { bpf_probe_read_user(sockaddr_ptr as *const SockAddrIn)? };
        // Skip IPv4 loopback (127.0.0.0/8) inside the kernel to cut ring-buffer noise.
        if sa.sin_addr[0] == 127 {
            return Ok(0);
        }
        dst_addr[0] = sa.sin_addr[0];
        dst_addr[1] = sa.sin_addr[1];
        dst_addr[2] = sa.sin_addr[2];
        dst_addr[3] = sa.sin_addr[3];
        dst_port = u16::from_be(sa.sin_port);
    } else if family == AF_INET6 {
        let sa6: SockAddrIn6 = unsafe { bpf_probe_read_user(sockaddr_ptr as *const SockAddrIn6)? };
        // Skip IPv6 loopback (::1) using a verifier-friendly bounded loop.
        let mut is_loopback = sa6.sin6_addr[15] == 1;
        let mut i = 0;
        while i < 15 {
            if sa6.sin6_addr[i] != 0 {
                is_loopback = false;
                break;
            }
            i += 1;
        }
        if is_loopback {
            return Ok(0);
        }
        dst_addr = sa6.sin6_addr;
        dst_port = u16::from_be(sa6.sin6_port);
    } else {
        return Ok(0);
    }

    if dst_port == 0 {
        return Ok(0);
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; COMM_LEN]);

    let ev = ConnectEvent {
        pid: pid_tgid as u32,
        tgid: (pid_tgid >> 32) as u32,
        uid: uid_gid as u32,
        family,
        dst_port,
        ts_ns: unsafe { bpf_ktime_get_ns() },
        comm,
        dst_addr,
    };

    if let Some(mut entry) = EVENTS.reserve::<EbpfEvent>(0) {
        let dst = entry.as_mut_ptr();
        unsafe {
            write(addr_of_mut!((*dst).kind), EbpfEventKind::Connect as u32);
            write(addr_of_mut!((*dst)._reserved), 0u32);
            write(addr_of_mut!((*dst).payload.connect), ev);
        }
        entry.submit(0);
    }
    Ok(0)
}

/// Tracepoint layout for `syscalls/sys_enter_setuid`:
/// offset 16: uid_t uid
#[tracepoint(category = "syscalls", name = "sys_enter_setuid")]
pub fn wardknox_setuid(ctx: TracePointContext) -> u32 {
    // Always observe — KILL_SWITCH only pauses enforcement, never detection.
    match try_setuid(&ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_setuid(ctx: &TracePointContext) -> Result<u32, i64> {
    let target_uid: u32 = unsafe { ctx.read_at::<u64>(16)? as u32 };
    let uid_gid = bpf_get_current_uid_gid();
    let current_uid = uid_gid as u32;

    // Only emit transitions where a non-root process attempts to become root (UID 0).
    if current_uid == 0 || target_uid != 0 {
        return Ok(0);
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; COMM_LEN]);

    let ev = SetuidEvent {
        pid: pid_tgid as u32,
        tgid: (pid_tgid >> 32) as u32,
        current_uid,
        target_uid,
        ts_ns: unsafe { bpf_ktime_get_ns() },
        comm,
    };

    if let Some(mut entry) = EVENTS.reserve::<EbpfEvent>(0) {
        let dst = entry.as_mut_ptr();
        unsafe {
            write(addr_of_mut!((*dst).kind), EbpfEventKind::Setuid as u32);
            write(addr_of_mut!((*dst)._reserved), 0u32);
            write(addr_of_mut!((*dst).payload.setuid), ev);
        }
        entry.submit(0);
    }
    Ok(0)
}

// Phase 2 optional BPF LSM hook (enable with `--features lsm` on kernels booted with `lsm=...,bpf`).
// Kept opt-in so observability-only deployments work everywhere without enforcing kernel denials.
#[cfg(feature = "lsm")]
#[aya_ebpf::macros::lsm(hook = "bprm_check_security")]
pub fn wardknox_bprm_check(_ctx: aya_ebpf::programs::LsmContext) -> i32 {
    if kill_switch_active() {
        return 0;
    }
    // Policy map lookup (blocked inode/hash list) plugs in here once validated in alert_only mode.
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
