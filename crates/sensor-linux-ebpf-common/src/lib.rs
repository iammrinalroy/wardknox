//! Shared `#[repr(C)]` event types between the kernel-space Aya eBPF crate
//! (`crates/sensor-linux-ebpf`) and the userspace loader (`crates/sensor-linux`).
//!
//! Strictly `#![no_std]` with zero external dependencies so it compiles cleanly
//! on `bpfel-unknown-none`, Linux, macOS, and Windows.
#![no_std]

pub const COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 128;
pub const ARGS_LEN: usize = 256;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EbpfEventKind {
    Exec = 1,
    Connect = 2,
    Setuid = 3,
}

/// Event emitted from `tracepoint/syscalls/sys_enter_execve`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub _pad: u32,
    pub ts_ns: u64,
    pub comm: [u8; COMM_LEN],
    pub filename: [u8; PATH_LEN],
    pub args: [u8; ARGS_LEN],
}

/// Event emitted from `tracepoint/syscalls/sys_enter_connect`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub family: u16,
    pub dst_port: u16,
    pub ts_ns: u64,
    pub comm: [u8; COMM_LEN],
    /// IPv4 address in network byte order (when `family == AF_INET` = 2)
    /// or full 128-bit IPv6 address (when `family == AF_INET6` = 10).
    pub dst_addr: [u8; 16],
}

/// Event emitted from `tracepoint/syscalls/sys_enter_setuid`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SetuidEvent {
    pub pid: u32,
    pub tgid: u32,
    pub current_uid: u32,
    pub target_uid: u32,
    pub ts_ns: u64,
    pub comm: [u8; COMM_LEN],
}

/// Tagged envelope pushed into the kernel `RingBuf` (`EVENTS`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EbpfEvent {
    pub kind: u32,
    pub _reserved: u32,
    pub payload: EbpfEventPayload,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union EbpfEventPayload {
    pub exec: ExecEvent,
    pub connect: ConnectEvent,
    pub setuid: SetuidEvent,
}

impl EbpfEvent {
    pub fn from_exec(ev: ExecEvent) -> Self {
        Self {
            kind: EbpfEventKind::Exec as u32,
            _reserved: 0,
            payload: EbpfEventPayload { exec: ev },
        }
    }

    pub fn from_connect(ev: ConnectEvent) -> Self {
        Self {
            kind: EbpfEventKind::Connect as u32,
            _reserved: 0,
            payload: EbpfEventPayload { connect: ev },
        }
    }

    pub fn from_setuid(ev: SetuidEvent) -> Self {
        Self {
            kind: EbpfEventKind::Setuid as u32,
            _reserved: 0,
            payload: EbpfEventPayload { setuid: ev },
        }
    }
}

/// Reads a NUL-terminated UTF-8 (lossy ASCII-safe) slice from a fixed C byte array.
pub fn c_bytes_to_str(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_envelope_roundtrip_and_c_str() {
        let mut comm = [0u8; COMM_LEN];
        comm[..4].copy_from_slice(b"curl");
        let ev = SetuidEvent {
            pid: 42,
            tgid: 42,
            current_uid: 1000,
            target_uid: 0,
            ts_ns: 123,
            comm,
        };
        let env = EbpfEvent::from_setuid(ev);
        assert_eq!(env.kind, EbpfEventKind::Setuid as u32);
        let decoded = unsafe { env.payload.setuid };
        assert_eq!(decoded.target_uid, 0);
        assert_eq!(c_bytes_to_str(&decoded.comm), "curl");
    }
}
