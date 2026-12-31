# sensor-linux-ebpf (Aya eBPF Skeleton)

Per the build plan, Linux kernel 5.8+ hosts use **Aya** eBPF programs with ring buffers for:
- `tracepoint/syscalls/sys_enter_execve` — real-time process starts & parent ancestry
- `tracepoint/syscalls/sys_enter_connect` — outbound TCP connects (reverse shells, crypto pools, C2)
- `tracepoint/syscalls/sys_enter_setuid` — privilege escalation events
- Optional **BPF LSM** hook (`bprm_check_security` / `file_open`) to deny actions inline where enabled

Older kernels automatically fall back to `auditd` + `/proc` scanning in `crates/sensor-linux`.

## Build Prerequisites (Ubuntu 22.04 / 24.04)
```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
```

## Build
```bash
cargo build --release --target bpfel-unknown-none -Z build-std=core
```
