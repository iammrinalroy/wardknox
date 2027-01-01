# sensor-linux-ebpf (Aya eBPF Programs, Kernel 5.8+)

Pure-Rust **Aya** eBPF programs streaming real-time kernel telemetry into a single
256 KiB `RingBuf` (`EVENTS`), with a kernel-side `KILL_SWITCH` array map (`0` = enforce, `1` = paused)
that gates **only** inline BPF LSM enforcement—tracepoint detection always continues:

- `tracepoint/syscalls/sys_enter_execve` — real-time process executions & bounded `argv` preview (catches short-lived processes missed by polling)
- `tracepoint/syscalls/sys_enter_connect` — outbound IPv4/IPv6 connects (loopback filtered inside eBPF)
- `tracepoint/syscalls/sys_enter_setuid` — non-root → UID 0 privilege escalation attempts
- Optional `lsm/bprm_check_security` (`--features lsm`) — opt-in Phase 2 inline enforcement stub

Shared `#[repr(C)]` event structs live in [`../sensor-linux-ebpf-common`](../sensor-linux-ebpf-common).
The userspace loader lives in [`../sensor-linux/src/ebpf_sensor.rs`](../sensor-linux/src/ebpf_sensor.rs)
behind the optional Cargo feature `--features ebpf`. Older kernels, containers without `CAP_BPF`,
and non-eBPF builds automatically fall back to `sysinfo` + `/proc/net/tcp` + log tailing + `notify` FIM.

## Build Prerequisites (Ubuntu 22.04 / 24.04)
```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
```

## Build eBPF Bytecode + Agent
```bash
# 1. Compile the eBPF ELF object
cd crates/sensor-linux-ebpf
cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core

# 2. Install bytecode where the userspace loader looks by default
sudo install -D -m 0644 target/bpfel-unknown-none/release/sensor-linux-ebpf \
  /usr/lib/wardknox/sensor-linux-ebpf

# 3. Build the agent with the eBPF loader enabled
cd ../..
cargo build --release -p wardknox-agent --features sensor-linux/ebpf
```

## Optional: Phase 2 BPF LSM Verification
Check whether your kernel supports BPF LSM:
```bash
cat /sys/kernel/security/lsm
# Should contain "bpf". If not, add `bpf` to GRUB_CMDLINE_LINUX `lsm=...` and reboot.
```
Build with `--features lsm` only after validating tracepoint detections in `alert_only` mode.
