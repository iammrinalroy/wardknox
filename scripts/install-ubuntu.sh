#!/usr/bin/env bash
# One-command Ubuntu/Debian installer for Wardknox Security Agent
# Usage: sudo ./install-ubuntu.sh --server https://control.example.com --token sent_enr_xxx
set -euo pipefail

SERVER_URL=""
ENROLL_TOKEN=""
CONFIG_DIR="/etc/wardknox"
DATA_DIR="/var/lib/wardknox"
BIN_PATH="/usr/local/bin/wardknox-agent"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_URL="$2"; shift 2 ;;
    --token) ENROLL_TOKEN="$2"; shift 2 ;;
    *) echo "Unknown flag: $1"; exit 1 ;;
  esac
done

if [[ -z "$SERVER_URL" || -z "$ENROLL_TOKEN" ]]; then
  echo "Usage: sudo $0 --server <URL> --token <ENROLLMENT_TOKEN>"
  exit 1
fi

mkdir -p "$CONFIG_DIR" "$DATA_DIR/rules" "$DATA_DIR/quarantine"

if [[ -f "./target/release/wardknox-agent" ]]; then
  install -m 0755 ./target/release/wardknox-agent "$BIN_PATH"
elif [[ ! -x "$BIN_PATH" ]]; then
  echo "Error: wardknox-agent binary not found at $BIN_PATH or ./target/release/wardknox-agent"
  echo "Build it first with: cargo build --release -p wardknox-agent"
  exit 1
fi

cp -r ./rules-content/*.yaml "$DATA_DIR/rules/" 2>/dev/null || true

# Install compiled eBPF bytecode when present (agent falls back cleanly to polling if absent).
if [[ -f "./crates/sensor-linux-ebpf/target/bpfel-unknown-none/release/sensor-linux-ebpf" ]]; then
  install -D -m 0644 "./crates/sensor-linux-ebpf/target/bpfel-unknown-none/release/sensor-linux-ebpf" \
    /usr/lib/wardknox/sensor-linux-ebpf
elif [[ -f "./sensor-linux-ebpf" ]]; then
  install -D -m 0644 "./sensor-linux-ebpf" /usr/lib/wardknox/sensor-linux-ebpf
fi

"$BIN_PATH" --config "$CONFIG_DIR/wardknox-agent.toml" enroll \
  --server "$SERVER_URL" \
  --token "$ENROLL_TOKEN"
chmod 600 "$CONFIG_DIR/wardknox-agent.toml"
chmod 700 "$DATA_DIR/quarantine"

cat >/etc/systemd/system/wardknox-agent.service <<EOF
[Unit]
Description=Wardknox AI Security Platform Agent (Outbound-Only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_PATH --config $CONFIG_DIR/wardknox-agent.toml run
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=read-only
MemoryMax=128M
CPUQuota=10%
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_NET_ADMIN CAP_KILL CAP_DAC_OVERRIDE CAP_READ_SEARCH CAP_CHOWN CAP_FOWNER
AmbientCapabilities=CAP_BPF CAP_PERFMON

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wardknox-agent
echo "Wardknox agent installed and running in ALERT-ONLY (dry-run) mode by default."
echo "Emergency kill switch: touch $CONFIG_DIR/KILL_SWITCH"
