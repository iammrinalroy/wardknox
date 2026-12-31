# Self-Hosting & Deploying Wardknox on Ubuntu Server

This guide is for open-source users and operators who want to deploy the complete **Wardknox AI Security Platform** on their own infrastructure (**Ubuntu 22.04 / 24.04 LTS**).

The production stack runs behind **Caddy** with automatic Let's Encrypt HTTPS. **Only ports `80` and `443` are exposed publicly**; PostgreSQL, ClickHouse, NATS, the LLM service, and the Rust control plane stay on a private Docker bridge network.

---

## Architecture Overview

```text
Remote Servers (Ubuntu / Windows)            Browser (Admins / Analysts / POCs)
  wardknox-agent (outbound-only)                      HTTPS (443)
          │                                                │
          └──────────────────────┬─────────────────────────┘
                                 ▼
                       Caddy Reverse Proxy (80/443)
                    ┌────────────┴────────────┐
                    ▼                         ▼
         wardknox-server (:8080)         web (:3000)
          Rust control plane             Next.js dashboard
          Ed25519 command signer         (/setup, /login, /incidents,
          ClickHouse ingest              /agents, /rules, /settings)
          AI investigation loop               │
          Alert dispatcher                    │
       ┌────┬────┬────┐                       │
       ▼    ▼    ▼    ▼                       ▼
   Postgres CH  NATS  llm (:8090) ◄───────────┘
   (state) (logs)     FastAPI triage & /investigate
                      (Ollama/vLLM local OR OpenAI/Gemini)
```

---

## 1. Prerequisites & Server Sizing

| Deployment Mode | OS | Minimum Specs | Recommended Specs |
| :--- | :--- | :--- | :--- |
| Cloud LLM (OpenAI / Gemini) | Ubuntu 22.04 / 24.04 LTS | 2 vCPU, 4 GB RAM, 30 GB SSD | 4 vCPU, 8 GB RAM, 60 GB SSD |
| On-Prem / Air-Gapped Ollama | Ubuntu 22.04 / 24.04 LTS | 4 vCPU, 8 GB RAM, 50 GB SSD | 8 vCPU, 16 GB RAM (or GPU), 100 GB SSD |

You also need:
- A domain or subdomain with a DNS `A` record pointing to your server's public IP (e.g., `wardknox.yourdomain.com`) for automatic TLS certificates.
- SSH access with `sudo` privileges.
- Outbound HTTPS from the server to pull Docker images (and to call OpenAI/Gemini if using a cloud LLM).

---

## 2. Install Docker & Configure Firewall

```bash
# Update packages and install Docker Engine + Compose v2
sudo apt-get update && sudo apt-get install -y ca-certificates curl git openssl ufw
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
```

Log out and reconnect via SSH so the `docker` group takes effect, then verify:

```bash
docker --version
docker compose version
```

Lock down inbound ports with UFW (only SSH, HTTP, and HTTPS):

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

---

## 3. Clone Repository & Generate Secrets

```bash
sudo mkdir -p /opt/wardknox
sudo chown "$USER":"$USER" /opt/wardknox
git clone https://github.com/iammrinalroy/wardknox.git /opt/wardknox
cd /opt/wardknox
cp .env.example .env
```

Generate fresh, cryptographically random secrets (replace `wardknox.yourdomain.com` with your actual domain):

```bash
DOMAIN="wardknox.yourdomain.com"

cat > .env <<EOF
WARDKNOX_ENV=production
WARDKNOX_DOMAIN=${DOMAIN}
WARDKNOX_PUBLIC_URL=https://${DOMAIN}
WARDKNOX_CORS_ORIGIN=https://${DOMAIN}
NEXT_PUBLIC_API_URL=https://${DOMAIN}

# Strong random secrets — generated uniquely for this host
POSTGRES_PASSWORD=$(openssl rand -hex 24)
WARDKNOX_ADMIN_API_KEY=$(openssl rand -hex 32)
WARDKNOX_DASHBOARD_PASSWORD=$(openssl rand -base64 24)
WARDKNOX_SESSION_SECRET=$(openssl rand -hex 32)
WARDKNOX_SIGNING_KEY_HEX=$(openssl rand -hex 32)
WARDKNOX_MASTER_KEY=$(openssl rand -hex 32)
LLM_INTERNAL_API_KEY=$(openssl rand -hex 24)
WEBHOOK_SIGNING_SECRET=$(openssl rand -hex 24)

# Compliance & Data Residency
DATA_RESIDENCY_REGION=IN
DATA_RETENTION_SECURITY_LOGS_DAYS=365
PERSONAL_DATA_RETENTION_DAYS=90
GRIEVANCE_SLA_DAYS=30
ALLOW_CROSS_BORDER_LLM=false
ALLOW_PRIVATE_WEBHOOKS=false
ALERT_REDACT_PII=true

# LLM Defaults (can be changed live inside Admin Settings)
LLM_PROVIDER=ollama
LLM_MODEL=qwen2.5:7b-instruct
LLM_BASE_URL=http://ollama:11434/v1
LLM_MAX_TOKENS=1024
LLM_REASONING_EFFORT=low
LLM_REDACT_PII=true
LLM_MASK_IPS=true

# Autonomous Read-Only AI Investigation (no hard token-cost cap)
AUTO_INVESTIGATE_ENABLED=true
AUTO_INVESTIGATE_MIN_SEVERITY=high
MAX_INVESTIGATION_ROUNDS=12
EOF

chmod 600 .env
```

> [!IMPORTANT]
> Back up `WARDKNOX_MASTER_KEY` and `WARDKNOX_SIGNING_KEY_HEX` in a secure password manager / vault. Losing `WARDKNOX_MASTER_KEY` means saved UI secrets (SMTP, Telegram, WhatsApp, Slack) must be re-entered; changing `WARDKNOX_SIGNING_KEY_HEX` requires re-enrolling agents.

---

## 4. Launch the Production Stack

### Option A — Cloud LLM (OpenAI / Gemini) or External vLLM Endpoint

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

*(You can paste your OpenAI/Gemini API key and enable cross-border transfer directly in the Admin UI after first login — no `.env` edits required.)*

### Option B — 100% On-Prem / Air-Gapped Local Ollama

```bash
docker compose -f docker-compose.prod.yml --profile local-llm up -d --build

# Pull a local instruct model (choose size based on RAM/CPU)
docker compose -f docker-compose.prod.yml exec ollama ollama pull qwen2.5:7b-instruct
# Lighter alternative for 4–8 GB RAM servers:
# docker compose -f docker-compose.prod.yml exec ollama ollama pull phi3:mini
```

Verify all containers are healthy:

```bash
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs -f --tail=50 server caddy
```

---

## 5. First-Run Admin Setup (`/setup`)

1. Open **`https://wardknox.yourdomain.com`** — you will be redirected to **`/setup`**.
2. Create the initial **Admin** account (full name, email, strong password ≥ 8 chars).
   - Optionally scan the QR code to enable **TOTP 2FA** (Google Authenticator, Authy, 1Password, etc.).
   - Once the first admin exists, `/setup` permanently locks itself (`409 Conflict`).
3. Sign in at **`/login`**.
4. Invite additional team members under **Users & 2FA** (`/users`) with `admin`, `analyst`, or `viewer` roles.

---

## 6. Configure Integrations in Admin Settings (`/settings`)

All runtime settings are editable from the dashboard with **no backend code changes** and encrypted at rest using `WARDKNOX_MASTER_KEY` (**AES-256-GCM**):

1. **LLM Provider tab**:
   - Select **OpenAI**, **Google Gemini**, **Ollama**, or **vLLM**.
   - Enter model name, base URL (for OpenAI-compatible/local), and API key (if cloud).
   - For cloud providers, explicitly enable **Allow Cross-Border Cloud LLM** (and keep **Redact PII & Secrets** and **Mask IPs** on).
   - Click **Test Connection** (shows latency and token count) → **Save Settings**.
2. **Token Usage tab**:
   - Tracks prompt, completion, reasoning, total tokens, and estimated USD cost for every triage and automated investigation call (per-model breakdown + 14-day trend + recent call ledger).
3. **Database & Infra tab**:
   - Confirm PostgreSQL, ClickHouse (`http://clickhouse:8123`), NATS, and LLM service URLs.
   - Verify staged agent binaries and SHA-256 checksums.
4. **Alert Channels tab**:
   - Configure **Email (SMTP)**, **WhatsApp** (Meta Cloud API or Twilio), **Telegram**, **Slack**, and/or **HMAC Webhook**.
5. **Backend & Overrides tab**:
   - Tune **Autonomous Read-Only AI Investigation**:
     - **Enable Auto-Investigation** (default: on)
     - **Minimum Severity** (default: `high`)
     - **Max Safety Rounds** (default: `12`, up to `50` — no hard token-cost cap cuts off deep threat analysis)
6. **Contacts & Alerts (`/alerts`)**:
   - Add POC responder contacts, check **DPDP Sec. 6 consent**, save, and click **Send Test Alert to Consented Contacts**.
7. **Rules & Safety Rails (`/rules`)**:
   - The 8 built-in rules auto-seed in safe **`alert_only`** mode (`crypto-miner`, `brute-force-ssh-rdp`, `bot-web-attack`, `web-shell-rce`, `reverse-shell`, `ransomware-behavior`, `persistence-change`, `vibe-coded-exposure`).

---

## 7. Build & Stage Agent Binaries (For One-Line Installs)

Either download release binaries from GitHub Releases or compile locally:

```bash
# On Ubuntu/Linux (build Linux agent)
sudo apt-get update && sudo apt-get install -y build-essential pkg-config libssl-dev
command -v cargo >/dev/null || curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
cargo build --release --locked -p wardknox-agent
cp target/release/wardknox-agent ./wardknox-agent-linux-amd64
```

Copy binaries into the `agent_releases` volume inside the running `server` container:

```bash
SERVER_CID=$(docker compose -f docker-compose.prod.yml ps -q server)

docker cp wardknox-agent-linux-amd64      "$SERVER_CID:/data/releases/"
# If you also have arm64 / Windows builds:
# docker cp wardknox-agent-linux-arm64    "$SERVER_CID:/data/releases/"
# docker cp wardknox-agent-windows-amd64.exe "$SERVER_CID:/data/releases/"
```

Refresh **Admin Settings → Database & Infra** to confirm each binary appears with its SHA-256 hash.

---

## 8. Enroll Ubuntu & Windows Servers

1. Open **Servers & Diagnostics** (`/agents`).
2. Confirm **Control Plane URL** is `https://wardknox.yourdomain.com`, enter a server label (e.g., `prod-web-01`), and click **Generate Enrollment Token**.
3. Run the generated one-liner on the target host:
   - **Ubuntu / Debian**:
     ```bash
     curl -fsSL https://wardknox.yourdomain.com/install/ubuntu.sh | \
       sudo bash -s -- --server https://wardknox.yourdomain.com --token sent_enr_xxx
     ```
   - **Windows Server (PowerShell as Administrator)**:
     ```powershell
     & ([scriptblock]::Create((irm 'https://wardknox.yourdomain.com/install/windows.ps1'))) `
       -Server 'https://wardknox.yourdomain.com' -Token 'sent_enr_xxx'
     ```

### Important: Configure Protected Management IPs on Each Agent
Before ever using **Host Isolation** (`isolate_host`), add your SSH/VPN/admin IP and control-plane IP to `safety.protected_ips` in the agent config (`/etc/wardknox/wardknox-agent.toml` or `C:\ProgramData\Wardknox\wardknox-agent.toml`) and restart the agent:

```toml
[safety]
protected_ips = ["127.0.0.1", "::1", "YOUR_CONTROL_PLANE_IP", "YOUR_OFFICE_OR_VPN_IP"]
default_block_ttl_secs = 3600
max_actions_per_hour = 20
```

*(The agent refuses to isolate a host unless at least one non-loopback protected IP is present, preventing accidental lockout.)*

### Emergency Local Kill Switch
On any monitored host, immediately halt all agent enforcement actions without uninstalling:
- **Linux**: `sudo touch /etc/wardknox/KILL_SWITCH`
- **Windows**: `New-Item C:\ProgramData\Wardknox\KILL_SWITCH -ItemType File`

---

## 9. Post-Deploy Verification Checklist

1. **Agent online**: Confirm your enrolled server shows `online` with live CPU / RAM / Disk metrics on `/agents`.
2. **Read-only diagnostics**: On `/agents`, run **List Processes**, **Open Ports**, and **Run Posture Scan** — verify Ed25519-signed results return in a few seconds.
3. **End-to-end alert + AI investigation test**:
   - On a test host, create a harmless marker file: `echo "FAKE_KEY=1" | sudo tee /var/www/html/.env` (or `C:\inetpub\wwwroot\.env`).
   - Confirm an incident appears on `/incidents` with:
     - Initial alert sent to consented POC contacts.
     - Automated multi-round **AI Investigation** timeline and **POC Threat & Action Report**.
     - Follow-up **AI INVESTIGATION REPORT** alert delivered.
   - Verify token counts recorded under **Admin Settings → Token Usage**.
   - Remove the test `.env` file and click **Mark Resolved** (confirm **`RESOLVED`** follow-up alert).
4. **Audit chain integrity**: Open **Audit & Integrity** (`/audit`) → click **Verify Hash-Chain Integrity**.

---

## 10. Operations: Backups, Upgrades & Troubleshooting

### Database Backup & Restore
```bash
# Backup PostgreSQL
docker compose -f docker-compose.prod.yml exec -T postgres \
  pg_dump -U wardknox wardknox | gzip > "wardknox-pg-$(date +%F).sql.gz"

# Restore PostgreSQL
gunzip -c wardknox-pg-YYYY-MM-DD.sql.gz | \
  docker compose -f docker-compose.prod.yml exec -T postgres psql -U wardknox wardknox
```

### Safe Upgrades
```bash
cd /opt/wardknox
git pull
docker compose -f docker-compose.prod.yml up -d --build
```
Named Docker volumes (`pg_data`, `ch_data`, `runtime_config`, `llm_runtime_config`, `agent_releases`, `rules_data`) preserve all users, settings, rules, incidents, and token usage across upgrades.

### Common Troubleshooting

| Symptom | Check / Fix |
| :--- | :--- |
| HTTPS certificate fails | Verify DNS `A` record points to this server and ports `80`/`443` are open in both `ufw` and your cloud security group. Check `docker compose -f docker-compose.prod.yml logs caddy`. |
| `/setup` or `/login` says control plane unreachable | Check `docker compose -f docker-compose.prod.yml logs server postgres`. Confirm `WARDKNOX_ADMIN_API_KEY` (≥16 chars) and `WARDKNOX_SIGNING_KEY_HEX` (64 hex chars, non-default) are set. |
| AI triage falls back to deterministic | Verify **Admin Settings → LLM Provider → Test Connection**. If using OpenAI/Gemini, confirm **Allow Cross-Border Cloud LLM** is enabled. If using Ollama, confirm model is pulled (`ollama list`). |
| Agent installer says binary not staged | Copy `wardknox-agent-linux-amd64` into `/data/releases/` inside the `server` container (Step 7). |
| Agent stops sending events | Inspect service status: `sudo systemctl status wardknox-agent && sudo journalctl -u wardknox-agent -n 50` (Linux) or `Get-Service WardknoxAgent` (Windows). |
| ClickHouse ingestion warning in logs | Ensure the `clickhouse` container is running (`docker compose -f docker-compose.prod.yml ps clickhouse`). Alerting still continues via PostgreSQL if ClickHouse restarts. |

---

## Security Notes for Public Deployments

- Never commit `.env`, `.runtime_platform_config.json`, or `llm/.runtime_llm_config.json`.
- Always enable **TOTP 2FA** for admin accounts.
- Keep `ALLOW_PRIVATE_WEBHOOKS=false` and `ALLOW_PRIVATE_LLM_URL=false` in production.
- Start with detection rules in **`alert_only`** mode and tune before enabling automated enforcement.
- See [SECURITY.md](../SECURITY.md) to report vulnerabilities and [COMPLIANCE.md](COMPLIANCE.md) for DPDP / CERT-In / GDPR guidance.
