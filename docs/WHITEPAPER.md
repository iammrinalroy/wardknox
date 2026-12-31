# Wardknox Technical Whitepaper

**Version:** 0.1.0 (Open-Source Release)
**License:** Apache-2.0
**Target Platforms:** Ubuntu/Debian Linux (amd64, arm64) & Windows Server (amd64)

---

## Abstract

Modern self-hosted servers face continuous automated attacks — SSH/RDP brute force, web-shell exploitation, cryptominers, ransomware staging, and misconfigured "vibe-coded" web applications exposing `.env` or `.git` files. Meanwhile, teams increasingly want AI-assisted security analysis without handing an LLM a shell, leaking sensitive logs to third-party APIs, or suffering alert fatigue.

**Wardknox** is an open-source, self-hostable server security platform combining:

1. **Deterministic, outbound-only Rust endpoint agents** that detect threats and enforce safety-railed controls locally in milliseconds.
2. **An out-of-band, provider-agnostic LLM Analyst & Automated Tier-2 Investigator** that performs bounded, multi-round **read-only forensic investigations** using typed Ed25519-signed checks — with **zero arbitrary remote shell access**.
3. **A unified Control Plane & Next.js Admin Dashboard** featuring RBAC + TOTP 2FA, smart alert grouping, real-time multi-channel notifications, complete **token/cost visibility**, a tamper-evident SHA-256 audit hash chain, and built-in alignment with **India DPDP Act 2023 / Rules 2025**, **CERT-In Directions 2022**, **GDPR**, **ISO/IEC 27001**, and **SOC 2**.

---

## 1. Design Philosophy

Every architectural decision in Wardknox enforces five non-negotiable invariants:

1. **LLM Outside the Blocking Path**
   Detection and containment never depend on LLM latency, uptime, or API quotas. Deterministic Rust rules run locally in microseconds; the LLM explains, correlates, investigates, and recommends actions *after* detection.
2. **Monitor-First, Safe by Default**
   All built-in detection rules ship in `alert_only` mode. Even when enforcement is enabled, every action passes through a local kill switch, protected target denylists, expiring firewall TTLs, reversible undo handles, and an hourly action cap.
3. **Zero Arbitrary Remote Shell**
   Neither the control plane nor the LLM can send arbitrary shell commands to a monitored server. Every remote operation maps to a strict compiled Rust enum (`DiagnosticCommand` or `ResponseAction`) signed with **Ed25519** and expiring in **90–120 seconds**.
4. **Thorough Security Investigation Without Blind Token Cutoffs**
   When initial telemetry (e.g., PID + CPU%) is ambiguous, the automated investigator does not stop early to save tokens. Instead, it runs multi-round read-only checks (bounded by configurable safety rounds and duplicate-check detection) while recording exact prompt, completion, reasoning, total tokens, and estimated USD cost for full transparency.
5. **Privacy & Data Residency First**
   Secrets and PII (Aadhaar, PAN, GSTIN, UPI, cards, emails, phones, JWTs, bearer tokens, private keys) are redacted **before** leaving the host, **before** entering the database/alerts, and **before** prompting any LLM. Cloud LLM providers (OpenAI, Gemini) are blocked by default unless cross-border transfer is explicitly enabled.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph Hosts["Monitored Servers (Outbound-Only)"]
        A1["Linux Agent (wardknox-agent)<br/>Process, Log, Posture, /proc/net"]
        A2["Windows Agent (wardknox-agent.exe)<br/>Process, Event Log, Posture, Netstat"]
    end

    subgraph Edge["Reverse Proxy (TLS 1.2/1.3)"]
        P["Caddy (docker-compose.prod.yml)<br/>or existing Nginx + Certbot"]
    end

    subgraph CP["Wardknox Control Plane (Private Network)"]
        S["wardknox-server (Rust / Axum)<br/>Auth, Ed25519 Signer, Alert Dedup,<br/>AI Investigator Orchestrator, Alerts"]
        W["web (Next.js / TypeScript)<br/>Dashboard, /setup 2FA, /incidents,<br/>/agents, /rules, /settings"]
        L["llm (Python / FastAPI)<br/>Redactor, Residency Guard,<br/>/triage & /investigate"]
        PG["PostgreSQL 16<br/>Incidents, Users, Rules, Audit Chain,<br/>LLM Usage Events, DPDP Records"]
        CH["ClickHouse 24.8<br/>High-Volume Telemetry (365d TTL)"]
        N["NATS JetStream<br/>Reserved Event Bus"]
    end

    subgraph External["Configured Integrations"]
        M["LLM Provider<br/>Ollama / vLLM (Local) or<br/>OpenAI / Gemini (Opt-In)"]
        C["Alert Channels<br/>Email SMTP, WhatsApp, Telegram,<br/>Slack, HMAC Webhook"]
    end

    A1 & A2 -- "HTTPS Outbound Only<br/>(Bearer Token + Ed25519 Verify)" --> P
    P -- "/api/v1/*, /install/*, /health" --> S
    P -- "Dashboard & /api/wardknox/*" --> W
    W -- "Session + RBAC Proxy" --> S
    W -- "Admin Config Proxy" --> L
    S --> PG
    S -- "HTTP JSONEachRow" --> CH
    S -- "Internal Bearer Auth" --> L
    L --> M
    S --> C
```

### Component Responsibilities

| Component | Path | Language / Stack | Responsibility |
| :--- | :--- | :--- | :--- |
| **Endpoint Agent** | `crates/agent`, `crates/agent-core`, `crates/rules`, `crates/responder`, `crates/sensor-linux`, `crates/sensor-windows`, `crates/transport` | Rust | Outbound-only daemon; local rule evaluation; SQLite offline spool; live process, CPU/RAM anomaly, mining-pool port, log, and posture sensors; Ed25519 verification; safe OS enforcement adapters. |
| **Control Plane** | `server/` | Rust (`axum`, `sqlx`, `ed25519-dalek`, `ring`, `lettre`) | REST API, agent enrollment & heartbeat, rule sync, smart alert grouping & deduplication, async triage/investigation orchestration, ClickHouse ingest, AES-256-GCM config store, hash-chained audit log, multi-channel alert dispatch. |
| **LLM Service** | `llm/` | Python (`FastAPI`, `httpx`, `Pydantic`) | Provider-agnostic adapter (Ollama, vLLM, OpenAI incl. GPT-5/o-series reasoning models, Gemini), PII/secret/IP redaction, DPDP/GDPR residency guard, hardened prompts, `/triage`, `/investigate`, evidence verification, token/cost extraction. |
| **Admin Dashboard** | `web/` | Next.js, React, TypeScript, Tailwind | Live-only operational UI (zero mock data): `/setup` first-run wizard, `/login`, `/incidents` table + `/incidents/[id]` detail view, `/agents`, `/alerts`, `/rules`, `/compliance`, `/audit`, `/users`, `/settings` (incl. **Token Usage**). |

---

## 3. End-to-End Threat Detection & Automated Investigation Lifecycle

```mermaid
sequenceDiagram
    participant Agent as Rust Agent
    participant Server as wardknox-server
    participant CH as ClickHouse
    participant PG as PostgreSQL
    participant LLM as LLM Service
    participant POC as Human POC

    Agent->>Agent: Live scan (10s logs / 15s procs+CPU / 24h posture)
    Agent->>Agent: Local RuleEngine match & redact_sensitive()
    Agent->>Server: POST /api/v1/agents/:id/events (immediate flush)
    Server->>CH: Persist all redacted events (365d retention)
    Server->>PG: Deduplicate exact event_id & group open alerts (occurrence_count++)
    Server-->>Agent: HTTP 200 OK (non-blocking, prevents retry storms)

    Note over Server,LLM: Background tokio::spawn task
    Server->>LLM: POST /triage (initial explanation + token_usage)
    LLM-->>Server: Hardened JSON summary, MITRE IDs, actions, token_usage

    alt Auto-Investigation enabled & severity >= min_severity
        loop Up to max_investigation_rounds (default 12, no token cap)
            Server->>LLM: POST /investigate (events + evidence_history)
            LLM-->>Server: needs_evidence + typed DiagnosticCommand[]
            Server->>Server: Allowlist check + duplicate-check breaker
            Server->>PG: Queue Ed25519-signed read-only command (human_approved=false)
            Agent->>Server: Poll & verify Ed25519 signature -> run check -> redact output
            Agent->>Server: ACK structured JSON output
            Server->>PG: Record round tokens (llm_usage_events) & live timeline
        end
        LLM-->>Server: Complete POC Threat & Action Report
        Server->>PG: Save verdict, report, timeline, total tokens & audit entry
        Server->>POC: Dispatch 1 complete AI Investigation Report (Email/WA/TG/Slack)
    else Single-shot triage mode
        Server->>POC: Dispatch 1 Alert notification
    end

    POC->>Server: Review /incidents/[id], verify target, check approval box
    Server->>PG: Sign ResponseAction (human_approved=true) + audit log
    Agent->>Agent: Verify signature + protected denylists -> execute -> undo handle
    POC->>Server: Mark Resolved
    Server->>POC: Dispatch Resolved confirmation email
```

### Smart Alert Grouping & Anti-Spam Lifecycle
To prevent inbox flooding and duplicate LLM calls:
1. **Retry deduplication**: Exact `event_id` matches against existing incidents are silently ignored.
2. **Open-issue grouping**: Repeat alerts for an already `open` or `investigating` incident increment `occurrence_count`, refresh `last_seen_at`, and append up to 25 evidence IDs — **no** duplicate incident card, **no** extra LLM call, **no** extra email.
   - For `resource-exhaustion-anomaly` (where titles include fluctuating CPU%/MB values), grouping matches by `(agent_id, rule_id, process_name)` rather than exact title string.
3. **Clean 2-email lifecycle**:
   - **1 opening email** (the finished **AI Investigation Report** when auto-investigate runs, or the standard **Alert** otherwise).
   - **1 closing email** when the incident is marked **Resolved** (or a **Contained** notification on executed response actions).
   - Manual **Re-run AI Investigation** updates the dashboard report silently without re-emailing contacts.
4. **Ghost-process elimination**: `wardknox-agent` calls `sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ...)` (`remove_dead_processes = true`) so exited processes (e.g., completed builds) are purged immediately and never generate phantom CPU alerts.

---

## 4. Endpoint Agent Deep Dive (`crates/`)

### Active Sensor Loops (`crates/agent/src/main.rs`)

| Loop | Interval | Behavior |
| :--- | :--- | :--- |
| **Log Tailer** | `10s` | Linux: tails `auth.log`, `nginx/access.log`, `apache2/access.log` with byte-offset tracking (handles rotation, starts at EOF). Windows: polls Security Event IDs `4624`, `4625`, `4720` and System `7045` via `wevtutil` XML deduplicated by `EventRecordID`. |
| **Process, Anomaly & Network Scan** | `15s` | Purges exited PIDs; evaluates new processes against deterministic YAML rules (`crypto-miner`, `reverse-shell`, `web-shell-rce`, `ransomware-behavior`). Tracks sustained high system CPU (≥90%), memory (≥92%), or single-process CPU (≥85%) for 3 consecutive scans (~45s) with a 10-minute cooldown. On Linux, scans `/proc/net/tcp{,6}` for established connections to Stratum mining-pool ports (`3333, 4444, 5555, 7777, 14433, 14444, 45560, 45700`). Flushes immediately when an alert fires. |
| **Health, Rule Sync & TTL Expiry** | `30s` | Sends CPU/RAM/disk/uptime heartbeat; hot-reloads updated rules when `rules_version` SHA-256 changes; expires due temporary firewall blocks (`Responder::expire_due_blocks`); flushes offline SQLite spool. |
| **Command Poller** | `5s` | Polls pending commands, verifies Ed25519 signature + `agent_id` + expiry, executes allowlisted diagnostic or policy-gated response, and sends replay-protected ACK. |
| **Posture Scan** | `24h` (configurable) | Checks web roots (`/var/www`, `/srv/www`, `C:\inetpub\wwwroot`) for exposed `.env` and `.git/config`, and Linux `/etc/ssh/sshd_config` for `PasswordAuthentication yes`. |

### Read-Only Diagnostic Allowlist (`DiagnosticCommand`)

Every check below is strictly read-only and returns redacted JSON:

| Check | Parameters | Purpose |
| :--- | :--- | :--- |
| `list_processes` | `limit` (1–200) | Top running processes sorted by CPU% descending. |
| `inspect_process_details` | `pid` | Executable path, SHA-256 (≤50 MiB), parent ancestry (up to 8 levels), cwd, runtime, CPU/RAM, redacted cmdline *(env vars intentionally omitted)*. |
| `list_listening_ports` | — | Open listening TCP/UDP sockets (`ss -tulnp` / `netstat -ano`). |
| `list_outbound_connections` | `limit` (1–200) | Established outbound remote IP:port connections (detects pools, C2, reverse shells). |
| `tail_auth_log` | `lines` (1–200) | Recent SSH/Windows auth log entries. |
| `tail_web_log` | `path`, `lines` | Tail of permitted non-sensitive web access logs (`/var/log/` on Linux, `.log` on Windows). |
| `inspect_file_hash` | `path` | SHA-256 & byte size (≤50 MiB). **Blocks** sensitive files (`.env`, `/etc/shadow`, private keys, `.runtime_*_config.json`, `wardknox-agent.toml`). |
| `list_recent_files` | `dir`, `hours` (1–168) | Recently modified files inside approved high-signal directories (`/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`, `/etc/cron.d`, `/etc/systemd/system`, `C:\Temp`, `C:\Windows\Temp`, `C:\inetpub\wwwroot`, etc.). |
| `inspect_service` | `service_name` | Read-only service status/config (`systemctl status` / `sc query & qc`) with strict identifier validation. |
| `check_persistence` | — | Lists `/etc/cron.d`, `/etc/systemd/system`, `root_crontab` (Linux) or scheduled tasks & services (Windows). |
| `check_exposed_files` | `web_roots[]` | Checks specified web roots for `.env` / `.git/config`. |
| `run_posture_scan` | — | Runs default posture checks. |

### Typed Response Actions & Safety Rails (`ResponseAction`)

| Action | Level | Gate | Safeguards |
| :--- | :---: | :--- | :--- |
| `observe` | 0 | Always | Records and alerts only. |
| `undo` | 0 | Signed | Reverts reversible `unblock_ip`, `restore_file`, or `unisolate_host` handle. |
| `block_ip` | 1 | `AutoLevel1+` or human | Strict `IpAddr` validation; refuses loopback & `safety.protected_ips`; mandatory TTL auto-expiry (`nftables` timeout on Linux + `expire_due_blocks` on Windows/Linux). |
| `kill_process` | 2 | `AutoLevel2` or human | Refuses PID ≤ 1 and agent's own PID; verifies `expected_name` via `sysinfo` before terminating (PID-reuse protection). |
| `quarantine_file` | 2 | `AutoLevel2` or human | Moves file to isolated quarantine dir (`chmod 000` on Unix) with undo handle. Blocks OS/DB directories (`/etc`, `/bin`, `/usr`, `/var/lib/postgresql`, `/var/lib/mysql`, `/var/lib/docker`, `C:\Windows`, etc.) and `..`. |
| `isolate_host` | 3 | **Explicit `human_approved=true`** | Linux: dedicated `inet wardknox_isolation` nftables table. Windows: explicit allow rules + `blockinbound,blockoutbound`. **Refuses to run** unless at least one non-loopback IP is in `safety.protected_ips`. Fully reversible via `unisolate_host`. |
| `disable_user` | 3 | **Explicit `human_approved=true`** | Strict identifier validation; blocks `root`, `administrator`, `admin`, `system`, `postgres`, `mysql`, `nginx`, `sshd`, `wardknox`, etc. |
| `stop_service` | 3 | **Explicit `human_approved=true`** | Strict identifier validation; blocks `sshd`, `ssh`, `wardknox-agent`, `postgresql`, `mysql`, `mariadb`, `mongod`, `redis`, `docker`, `containerd`, `nftables`, `firewalld`, `ufw`, `mpssvc`, `eventlog`, `lsass`, etc. |

---

## 5. Built-In Detection Rules Catalog (`rules-content/`)

| Rule ID | Severity | Default Mode | Action | Detects |
| :--- | :--- | :--- | :--- | :--- |
| `crypto-miner` | high | `alert_only` | `quarantine_file` | Known miner binaries (`xmrig`, `minerd`, `cpuminer`, `t-rex`, `lolminer`), `stratum+tcp://`, `stratum+ssl://`, `--donate-level=`. |
| `brute-force-ssh-rdp` | high | `alert_only` | `block_ip` | ≥6 auth failures (SSH or Windows `4625`) from one IP within 120s. |
| `bot-web-attack` | medium | `alert_only` | `block_ip` | ≥4 traversal, `.env`, `.git`, or `UNION SELECT` web probes from one IP within 60s. |
| `web-shell-rce` | critical | `alert_only` | `kill_process` | Web/app runtime (`nginx`, `apache2`, `php-fpm`, `node`, `w3wp.exe`) spawning a shell. |
| `reverse-shell` | critical | `alert_only` | `kill_process` | `/dev/tcp/`, `nc -e`, `ncat -e`, `socat exec:`, PowerShell `TCPClient`. |
| `ransomware-behavior` | critical | `alert_only` | `kill_process` | `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit` recovery disable, mass rename bursts. |
| `persistence-change` | high | `alert_only` | `observe` | Modifications to `authorized_keys`, `/etc/cron`, `/etc/systemd/system/`, Windows `7045` / `4720`. |
| `vibe-coded-exposure` | high | `alert_only` | `observe` | Exposed `.env`/`.git`, public DB ports, SSH `PasswordAuthentication yes`, missing TLS. |
| *`resource-exhaustion-anomaly`* *(built-in monitor)* | high | `alert_only` | `observe` | Sustained system CPU ≥90%, RAM ≥92%, or single process ≥85% CPU for 3 consecutive scans (~45s). |
| *`crypto-miner-network`* *(Linux built-in monitor)* | high | `alert_only` | `observe` | Established outbound TCP connection to standard Stratum mining ports (`3333`, `4444`, `5555`, `7777`, `14433`, `14444`, `45560`, `45700`). |

---

## 6. LLM Service, Prompt-Injection Defenses & Token Tracking (`llm/`)

### Supported Providers
- **Local / Air-Gapped (Default)**: **Ollama** (`http://ollama:11434/v1`) and **vLLM** — zero external API calls, `$0.00` token cost.
- **Cloud (Opt-In Residency Gate)**: **OpenAI** (including `gpt-5` / `gpt-6` / `o`-series reasoning models using `max_completion_tokens` and `reasoning_effort`) and **Google Gemini**.

### Security Hardening Inside `llm/`
- **Internal Bearer Auth**: Protected by `LLM_INTERNAL_API_KEY` (required when `WARDKNOX_ENV=production`).
- **Pre-Prompt Redaction** (`app/redactor.py`): Masks bearer tokens, passwords/API keys/tokens, JWTs, private keys, emails, UPI IDs, GSTIN, PAN, IFSC, payment cards, Aadhaar, phone numbers, SSNs, and optional IPv4/IPv6 masking.
- **Delimiter Neutralization** (`app/prompts.py`): Strips `<untrusted_telemetry>` and `</untrusted_telemetry>` tags from all untrusted event/diagnostic payloads to block XML fence breakouts.
- **Strict Output Verification** (`app/verifier.py`, `app/main.py`):
  - LLM can **raise** severity, never downgrade below rule severity.
  - Non-allowlisted actions and diagnostic checks (e.g., `run_shell`, `rm_rf_root`) are discarded.
  - Fabricated `evidence_event_ids` are rejected.
  - `needs_human = true` is **forced** for all `high`/`critical` incidents, threat verdicts, and disruptive actions.
- **SSRF Protection**: Both `PUT /config` and `POST /config/test` validate `base_url` (cloud providers require public `https://` and block localhost, link-local, metadata `169.254.169.254`, and private IPs).

### Token Consumption & Cost Visibility
Every `/triage` and `/investigate` call extracts provider-native token metrics:
- OpenAI / Ollama / vLLM: `usage.prompt_tokens`, `usage.completion_tokens`, `usage.completion_tokens_details.reasoning_tokens`, `usage.total_tokens`.
- Gemini: `usageMetadata.promptTokenCount`, `candidatesTokenCount`, `thoughtsTokenCount`, `totalTokenCount`.
- Persisted to `llm_usage_events` and rolled up onto `incidents`. Visible on **Overview** (`LLM Tokens Used`), **Incident Detail**, and **Admin Settings → Token Usage** (totals, 14-day daily chart, per-model breakdown, recent call ledger).

---

## 7. Control Plane Security Model (`server/` & `web/`)

- **First-Run Setup & RBAC**: `/setup` creates the initial `admin` account with **PBKDF2-HMAC-SHA256** (100,000 iterations) and optional **TOTP (RFC 6238) 2FA** (secret encrypted at rest via AES-256-GCM), then permanently locks (`409 Conflict`). Supports `admin`, `analyst`, and `viewer` roles with HTTP-only `SameSite=Lax` HMAC-SHA256 session cookies (`WARDKNOX_SESSION_SECRET`).
- **Tamper-Evident Audit Chain**: Every sensitive action appends a SHA-256 hash-chained row serialized via PostgreSQL advisory lock (`pg_advisory_xact_lock`), verifiable anytime under `/audit`.
- **Encrypted Runtime Config**: UI-saved secrets (DB URL, SMTP password, Telegram/WhatsApp/Twilio/Slack tokens, webhook HMAC secret, admin API key) are encrypted at rest with **AES-256-GCM** when `WARDKNOX_MASTER_KEY` is configured and masked in all API responses.
- **API Hardening**: Sliding-window rate limiting on `/api/v1/auth/login` (10/min/email), Next.js `/api/auth/login` (15/min/IP), `/api/v1/agents/enroll`, and `/api/v1/agents/:agent_id/events` (capped at 200 events/batch); 2 MiB request body limit; CSP, `X-Frame-Options: DENY`, `HSTS`, `nosniff`, `no-store`.
- **DNS-Aware SSRF Guard**: Outbound alert webhooks require `https://`, resolve DNS to block private/loopback/link-local/metadata/ULA IPs, and disable HTTP redirects.
- **Replay Protection**: Command acks enforce `WHERE status = 'pending' AND agent_id = $agent_id`.

---

## 8. Compliance Alignment

Wardknox includes built-in workflows aligned with **India DPDP Act 2023 & DPDP Rules 2025**, **CERT-In Directions 2022**, **GDPR**, **ISO/IEC 27001:2022**, and **SOC 2 Type II** (see [COMPLIANCE.md](COMPLIANCE.md)):

- **>= 365-day log retention** (ClickHouse TTL + PostgreSQL schema `CHECK (data_retention_days >= 365)`).
- **Dual breach timers**: 6-hour CERT-In reporting clock and 72-hour DPBI / GDPR Art. 33 clock with JSON regulatory report export.
- **Consent ledger** (DPDP Sec. 6 / GDPR Art. 7) — alerts only dispatch to enabled, consented contacts.
- **DSR & Portability** (access, correction, erasure, nomination, JSON export) and **Grievance Redressal** (max 90-day statutory SLA).
- **Record of Processing Activities (RoPA)** seeded in PostgreSQL and viewable under `/compliance`.

---

## 9. Deployment Options

1. **Production / On-Prem with Caddy Auto-HTTPS**: `docker-compose.prod.yml` + `Caddyfile` (exposes only `80`/`443`). See [DEPLOY_UBUNTU.md](DEPLOY_UBUNTU.md).
2. **Co-existing on a Server with Existing Nginx / Docker Apps**: Loopback port override (`127.0.0.1:13000` / `127.0.0.1:18080`) behind a dedicated Nginx server block + Certbot SSL, zero impact on existing apps or databases.
3. **100% Air-Gapped Local AI**: `docker compose -f docker-compose.prod.yml --profile local-llm up -d --build` with Ollama.

---

## 10. Known Limitations & Open-Source Roadmap

Being transparent helps contributors focus on high-impact improvements:

- **eBPF sensor skeleton**: `crates/sensor-linux-ebpf` is currently an Aya skeleton/README for kernel 5.8+ real-time syscall capture (`execve`, `connect`, `setuid`). Current Linux monitoring uses `sysinfo`, `/proc/net/tcp`, and log tailing.
- **Multi-day log summarization**: `tail_auth_log` caps output at 200 lines (Linux) / 100 events (Windows) and truncates outputs to 8 KB for the LLM. Adding a streaming local aggregator (`summarize_auth_log(days, top_n)`) is a great first contribution for 7–30 day brute-force analysis.
- **NATS JetStream consumer**: Included in Compose stacks as a reserved event bus, not yet wired to a downstream consumer.
- **Windows Event Log `7045` / Firewall TTL persistence**: Block TTL auto-expiry currently lives in the agent's in-memory `undo_registry` (restarting the agent clears pending expiry timers on Windows, whereas Linux `nftables` timeouts persist in kernel).
- **Linux `tail_file` streaming**: Currently uses `fs::read_to_string`; switching to reverse-chunk/seek reading will prevent high RAM spikes on multi-GB logs.
- **Per-user backend RBAC tokens**: Next.js enforces per-user RBAC (`admin`/`analyst`/`viewer`); direct API calls to `wardknox-server` authenticate with the shared `WARDKNOX_ADMIN_API_KEY`.
- **Threat-intel hash reputation & alert cost table**: Extending `_MODEL_PRICING_PER_M` in `llm/app/providers.py` for newer model IDs and adding optional read-only hash lookups.

---

## 11. Contributor Extension Points

- **Add a detection rule**: Use the **Rules & Safety Rails** UI (`/rules`) or submit a Sigma-subset YAML file under `rules-content/` with a test in `crates/rules`.
- **Add a read-only forensic check**: Add a variant to `DiagnosticCommand` (`crates/agent-core/src/commands.rs`), implement it in `sensor-linux` and `sensor-windows`, add it to `AllowedDiagnosticCheck` (`llm/app/schemas.py`), `INVESTIGATE_SYSTEM_PROMPT` (`llm/app/prompts.py`), and `parse_diagnostic_check` (`server/src/main.rs`).
- **Add an LLM provider**: Extend `VALID_PROVIDERS` (`llm/app/config_store.py`) and `call_llm_json_with_usage` (`llm/app/providers.py`), and add provider metadata in `web/src/app/settings/page.tsx`.
- **Add an alert channel**: Add a sender in `server/src/alerts.rs` (always route URLs through `validate_webhook_url_async` and disable HTTP redirects) and fields in `server/src/config_store.rs` + `web/src/components/PlatformSettingsTabs.tsx`.

See [CONTRIBUTING.md](../CONTRIBUTING.md) and [SECURITY.md](../SECURITY.md) before opening a pull request.
