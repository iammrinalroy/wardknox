# Wardknox — AI Server Security Platform (Rust + LLM)

An **open-source (Apache-2.0)**, self-hostable server security platform for **Ubuntu/Linux** and **Windows Server**:

- **Deterministic Rust agents** (outbound-only, offline SQLite spool, `<2%` CPU / `<100 MB` RAM target)
- **LLM never in the blocking path** — rules block locally in milliseconds; the LLM analyst explains, maps to MITRE ATT&CK, and recommends allowlisted fixes afterwards
- **Monitor-first default** — every rule ships in `alert_only` mode with expiring blocks (`1h`), `20/hr` auto-action cap, protected IPs, undo handles, and a local `KILL_SWITCH`
- **No arbitrary remote shell** — remote checks use a strict allowlist of **Ed25519-signed, 120s-expiring read-only diagnostic commands** and typed response actions
- **Full Admin UI (No YAML or Backend Edits Required)** — manage **LLM API keys** (OpenAI `gpt-6-luna`, Gemini, Ollama, vLLM), **PostgreSQL/Infra**, **Alert Channels**, **DPDP/GDPR controls**, and **Create/Edit/Delete Detection Rules** directly from `/settings` and `/rules` with live hot-reload
- **Real-Time Threat + Resolution Alerts** — consented contact routing to **Email (SMTP)**, **WhatsApp (Meta Cloud API / Twilio)**, **Telegram (HTML-escaped)**, **Slack**, and **HMAC-signed webhooks** with automatic **`CONTAINED` / `RESOLVED`** follow-up notifications
- **Security Hardened** — first-run PBKDF2 + TOTP 2FA user management (`/setup`, `/users`, RBAC), rate limiting, 2 MiB body limits, CSP headers, internal LLM bearer auth, **AES-256-GCM** secret encryption at rest, **DNS-aware SSRF guard** (no redirects), concurrency-safe **SHA-256 audit hash chain**, signed `human_approved` enforcement flag, protected service/user/path safety rails, and non-root containers
- **Autonomous Read-Only AI Investigation & Token Visibility** — multi-round automated forensic checks (process details, outbound connections, recent files, persistence, logs) with **no hard token-cost cutoff**, full POC threat & action reports, live timeline in `/incidents`, and per-model token/cost tracking in `/settings` → **Token Usage**
- **India DPDP Act 2023 & Global Compliance** — consent ledger, DSR/portability, 90-day grievance SLA, dual CERT-In (6h) + DPBI/GDPR (72h) breach tracker, >=365-day log retention, PII/secret/IP redaction, cross-border LLM residency guard, and RoPA ([docs/COMPLIANCE.md](docs/COMPLIANCE.md))

## Documentation

- [Technical Whitepaper (Architecture, AI Investigation, Security Model & Roadmap)](docs/WHITEPAPER.md)
- [Ubuntu Production & On-Prem Deployment Guide](docs/DEPLOY_UBUNTU.md) (`docker-compose.prod.yml` + Caddy auto-HTTPS + optional local Ollama)
- [Compliance Guide (DPDP / CERT-In / GDPR)](docs/COMPLIANCE.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [License (Apache-2.0)](LICENSE)

## Quick Start

### Production / On-Prem (Ubuntu Server)
```bash
cp .env.example .env
# Fill in WARDKNOX_DOMAIN and strong random secrets (see docs/DEPLOY_UBUNTU.md)
docker compose -f docker-compose.prod.yml up -d --build
```
For 100% air-gapped local AI triage with Ollama:
```bash
docker compose -f docker-compose.prod.yml --profile local-llm up -d --build
```

### One-Line Agent Install (After Deploying Server)
- **Ubuntu / Debian:**
  ```bash
  curl -fsSL https://YOUR_SERVER/install/ubuntu.sh | sudo bash -s -- --server https://YOUR_SERVER --token sent_enr_xxx
  ```
- **Windows Server (PowerShell as Administrator):**
  ```powershell
  & ([scriptblock]::Create((irm 'https://YOUR_SERVER/install/windows.ps1'))) -Server 'https://YOUR_SERVER' -Token 'sent_enr_xxx'
  ```

### Local Development & Tests
```bash
# Rust workspace (agent + control plane)
cargo test --workspace
cargo build --release -p wardknox-agent

# LLM triage service
cd llm
pip install -r requirements.txt
python -m pytest -v
uvicorn app.main:app --port 8090

# Web dashboard
cd ../web
npm install
npm run typecheck
npm run dev
```

## Repository Layout

```text
.
├── Cargo.toml                 # Rust workspace (agent + control plane)
├── docker-compose.yml         # Local dev stack (databases/LLM bound to 127.0.0.1)
├── docker-compose.prod.yml    # Hardened Ubuntu/on-prem prod stack (Caddy HTTPS)
├── Caddyfile                  # Automatic TLS reverse proxy
├── .github/workflows/         # CI tests + multi-arch agent release workflow
├── proto/wardknox.proto       # gRPC/mTLS contract
├── rules-content/             # 8 built-in Sigma-subset YAML rules (auto-seeded & UI-synced)
├── crates/                    # agent-core, rules, responder, sensor-linux/windows, transport, agent
├── server/                    # Rust axum control plane + AES-256-GCM config + alerts (Email/WhatsApp/Telegram/Slack)
├── llm/                       # FastAPI LLM triage service (OpenAI/Gemini/Ollama/vLLM)
├── docs/                      # DEPLOY_UBUNTU.md, COMPLIANCE.md
└── web/                       # Next.js + TypeScript + Tailwind dashboard (live-only, zero mock data)
```
