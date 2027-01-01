# Contributing to Wardknox

Thanks for helping improve Wardknox! Contributions for detections, sensors, alert channels, docs, and security fixes are welcome.

## Local Development Setup

### Prerequisites
- Rust (stable, `https://rustup.rs`)
- Node.js 20+ & npm
- Python 3.12+
- PostgreSQL 16+ (or Docker Desktop)
- **Optional (Linux eBPF development, kernel 5.8+)**:
  - `rustup toolchain install nightly --component rust-src`
  - Prebuilt `bpf-linker` binary from [GitHub Releases](https://github.com/aya-rs/bpf-linker/releases/latest) (recommended over `cargo install bpf-linker`, which requires matching system `llvm-config`) or `cargo binstall bpf-linker`

### Run Checks Before Opening a PR

```bash
# 1. Rust workspace tests (validates all rules-content/*.yaml, sensors, spool, auth, eBPF mapper)
cargo test --workspace

# 2. Optional: Linux eBPF bytecode + agent loader build
cd crates/sensor-linux-ebpf
cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core
cd ../..
cargo build --release -p wardknox-agent --features sensor-linux/ebpf

# 3. Web dashboard typecheck & production build
cd web
npm ci
npm run typecheck
npm run build

# 4. LLM triage security tests
cd ../llm
pip install -r requirements.txt
python -m pytest -v
```

### Adding Detection Rules

You can add/edit rules directly from the **Rules & Safety Rails** UI (`/rules`) — Wardknox validates the rule and generates valid Sigma-subset YAML automatically. Supported categories include `auth`, `process`, `network`, `fim`, `log`, `posture`, and `rule_match`.

Supported condition operators:
- String: `equals`, `contains`, `starts_with`, `ends_with`, `regex`, `in`
- Numeric: `gt`, `gte`, `lt`, `lte`
- Negation: `not: true`

For built-in rules submitted via PR, add a YAML file in `rules-content/` and verify `cargo test -p rules` passes (the test suite loads and validates every YAML file under `rules-content/`).

### Contributing to Linux eBPF (`crates/sensor-linux-ebpf`)

The eBPF crate is intentionally excluded from the root Cargo workspace (standalone `[workspace]` table in `crates/sensor-linux-ebpf/Cargo.toml`) so `cargo test --workspace` stays green on Windows/macOS and hosts without `bpf-linker`.

Shared kernel/userspace `#[repr(C)]` event types live in `crates/sensor-linux-ebpf-common` (`#![no_std]`, zero external dependencies). The userspace Aya loader lives in `crates/sensor-linux/src/ebpf_sensor.rs` behind the optional `ebpf` feature and must fall back cleanly to `sysinfo` + `/proc/net/tcp` if eBPF is unavailable.

Keep new eBPF hooks verifier-friendly on kernels 5.8+:
- Stay well under the **512-byte BPF stack limit**: stage large structs in a `PerCpuArray` scratch map and write directly into `RingBufEntry::as_mut_ptr()`.
- Avoid nested variable-length byte-copy loops (which can exceed the **1,000,000 instruction** verifier limit); prefer fixed-size slots (e.g., `ev.args` uses four 64-byte slots joined in userspace).
- Use bounded `while` loops rather than iterators for fixed-array checks, and keep `KILL_SWITCH` strictly on inline BPF LSM enforcement hooks (never silence detection/observability tracepoints).
- In `sys_enter_execve`, `bpf_get_current_comm()` is the pre-exec caller name; derive `process_name` in userspace from `filename`'s basename first (preserving `caller_comm` separately).
- See [crates/sensor-linux-ebpf/README.md](crates/sensor-linux-ebpf/README.md) for build and BPF LSM notes.

### Pull Request Guidelines

- Keep PRs focused and small.
- Never commit `.env`, `.runtime_*.json`, API keys, certificates, or private keys.
- Run all checks above and include test output for behavior changes.
- Preserve monitor-first defaults (`alert_only`) and explicit human approval for Level 3 disruptive actions.
- In endpoint sensors, canonicalize file paths before allow/deny checks (`fs::canonicalize`), use streaming/seek-from-EOF I/O for logs and hashing, and cache regexes with `OnceLock`.
- For security bugs, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
