# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` (v1 RC) | :white_check_mark: |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report privately to your deployment's security contact or use GitHub **Private Vulnerability Reporting** (Security Advisories) on the repository. Include:

- Affected component (`server`, `web`, `llm`, `crates/agent`, `crates/responder`, installers)
- Steps to reproduce or proof of concept
- Potential impact and suggested remediation (if known)

We aim to acknowledge reports within **48 hours** and provide a fix or mitigation plan within **7 days** for critical/high issues.

## Security Architecture Highlights

- **LLM outside the blocking path**: Deterministic Rust rules detect and enforce locally in milliseconds; LLM explanations run post-detection with PII/secret/IP redaction and evidence ID verification.
- **No arbitrary remote shell**: Agents only execute compiled, allowlisted read-only diagnostics and typed response actions signed with **Ed25519** (120s expiry).
- **Monitor-first default**: Rules default to `alert_only`, with expiring firewall blocks, `20/hour` auto-action cap, protected IPs, and a local `KILL_SWITCH` file.
- **Defense in depth**:
  - **AES-256-GCM** encryption at rest for UI-saved secrets (when `WARDKNOX_MASTER_KEY` is configured).
  - **SHA-256** hash-chained audit log serialized with PostgreSQL advisory locks (`pg_advisory_xact_lock`).
  - **DNS-aware SSRF protection** with redirects disabled on outbound alert webhooks.
  - **Non-root containers** and internal-only database/LLM networking in `docker-compose.prod.yml`.
  - **Replay protection** on agent command acknowledgements (`status = 'pending'` guard).
  - **Signed `human_approved` enforcement**: Agent respects `alert_only` mode, Level 3 gates, and hourly action caps unless an Ed25519-signed command explicitly sets `human_approved = true`.
  - **Protected target guardrails**: Refuses stopping critical database/system services (`postgresql`, `mysql`, `mariadb`, `mongod`, `redis`, `docker`, `sshd`, `wardknox-agent`), disabling privileged/system accounts (`root`, `administrator`, `system`, etc.), quarantining OS/DB directories, invalid IPs, and PID-reused targets (`expected_name` verified).
  - **Dashboard Authentication & RBAC**: First-run `/setup` admin wizard (permanently locked once created) with **PBKDF2-HMAC-SHA256** (100,000 iterations) passwords, optional **TOTP (RFC 6238) 2FA** (secrets encrypted at rest with AES-256-GCM), `admin`/`analyst`/`viewer` roles, and HTTP-only HMAC-SHA256 session cookies (`WARDKNOX_SESSION_SECRET`).
  - **API Hardening**: Sliding-window rate limiting on login, enrollment, and event ingestion; 2 MiB request body limit; CSP header; and SSRF validation on both webhook and LLM test endpoints.
  - **Prompt-Injection Defenses**: Delimiter tag neutralization (`<untrusted_telemetry>`), forced `needs_human = true` for threats/high-severity/disruptive actions, evidence ID verification, and no shell or secret-file access during automated AI investigation.

## Production Requirements

Always set the following before exposing Wardknox on a network:

- `WARDKNOX_ENV=production`
- Strong random `WARDKNOX_ADMIN_API_KEY` (>= 16 chars)
- Strong random `WARDKNOX_SESSION_SECRET` (32-byte hex)
- Strong random `WARDKNOX_DASHBOARD_PASSWORD` (legacy fallback)
- Random 32-byte hex `WARDKNOX_SIGNING_KEY_HEX` (never reuse the dev key)
- Random 32-byte hex `WARDKNOX_MASTER_KEY` (AES-256-GCM at rest)
- Random `LLM_INTERNAL_API_KEY`
- Unique `POSTGRES_PASSWORD`
- HTTPS reverse proxy (provided via `Caddyfile` in `docker-compose.prod.yml` or existing Nginx + Certbot)
