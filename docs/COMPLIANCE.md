# Wardknox Compliance Guide (India DPDP Act 2023 + Global Standards)

> **Disclaimer:** This guide documents the **technical and operational controls** built into Wardknox to support regulatory compliance. Achieving full legal compliance also requires organizational measures (signed DPAs, legal review of Privacy Notices, DPO appointment, staff training, and periodic audits).

## 1. India Digital Personal Data Protection (DPDP) Act, 2023 & DPDP Rules, 2025

Wardknox operates in two roles depending on the data stream:
- **Data Processor** for customer server security telemetry and AI triage summaries.
- **Data Fiduciary** for platform operator/on-call contact directories and audit logs.

### Control Mapping

| Provision | Requirement | Wardknox Technical Control |
|---|---|---|
| **Sec. 5 & Rule 3** | Clear, plain-language Privacy Notice (multilingual-ready) | Versioned notice (`PRIVACY_NOTICE_VERSION`) with English + Hindi (`en`/`hi`) summary in `/compliance`. |
| **Sec. 6 & 6(4)** | Free, specific, informed, withdrawable consent | `consent_records` ledger; explicit consent checkbox on `/alerts`; one-click **Withdraw** button disables alerting immediately. |
| **Sec. 11–14** | Data Principal Rights (Access, Correction, Erasure, Nomination) | `/api/v1/compliance/dsr` workflow, JSON portability export (`GET /api/v1/compliance/dsr/export/:email`), and DPDP Sec. 14 **Nominee** field. |
| **Sec. 13 & Rule 14(3)** | Grievance Redressal (<= 90 days) | Published DPO contact details and ticketed grievance tracker in `/compliance` (default internal SLA: **30 days**, capped at 90 days). |
| **Rule 6** | Reasonable security safeguards | Bearer/API key auth (constant-time comparison), Ed25519 signed allowlist commands, mTLS/TLS transport, SSRF protection, CORS restriction, security headers, and automated PII/secret redaction. |
| **Rule 7** | Breach notification (immediate + 72h DPBI report + Data Principals) | Dual-track breach workflow in `/incidents` with 72h DPBI countdown, initial/detailed report timestamps, principal notification tracker, and downloadable JSON regulatory report. |
| **Rule 8** | Minimum **1-year (365 days)** security & audit log retention | ClickHouse `TTL` set to `INTERVAL 365 DAY`; PostgreSQL `CHECK (data_retention_days >= 365)`. Security audit logs are preserved even after contact erasure requests. |
| **Sec. 16** | Cross-border data transfer controls | `ALLOW_CROSS_BORDER_LLM=false` by default blocks outbound cloud LLM calls (Gemini/OpenAI) unless explicitly consented/approved, falling back to local Ollama/vLLM or deterministic triage. |

### DPDP Phased Rollout Timeline (Reference)
- **Nov 13, 2025:** Data Protection Board of India (DPBI) framework established.
- **Nov 13, 2026:** Consent Manager registration & framework live.
- **May 13, 2027:** Core Data Fiduciary obligations (notices, breach reporting, log retention, grievance redressal, safeguards) take full effect.

---

## 2. India CERT-In Directions, 2022

- **6-Hour Reporting Tracker:** Every `high` and `critical` incident automatically receives a `cert_in_deadline_at` (`created_at + 6h`) and `cert_in_status = 'pending'`.
- **Structured Export:** One-click JSON breach report export includes timestamps, affected host, MITRE ATT&CK techniques, evidence IDs, and mitigation actions.
- **Log Retention:** 365-day default exceeds CERT-In's 180-day ICT log retention requirement.

---

## 3. Global Standards Alignment

| Standard | Mapped Controls |
|---|---|
| **GDPR (EU 2016/679)** | Art. 5(1)(c) data minimization (PII redaction), Art. 7 consent ledger, Art. 15–20 DSR & JSON portability (30-day SLA), Art. 30 Record of Processing Activities (`ropa_entries`), Art. 33–34 72-hour breach workflow, Chapter V cross-border LLM gate. |
| **ISO/IEC 27001:2022 & 27701** | Access control (API key / agent token auth), cryptographic integrity (Ed25519 commands + SHA-256 hash-chained audit log with `/api/v1/audit/verify`), supplier/channel redaction (`ALERT_REDACT_PII=true`), privacy governance (RoPA, DPO, DSR). |
| **SOC 2 Type II** | Security, Availability, Processing Integrity, Confidentiality, Privacy via monitor-first safety rails, kill switch, reversible undo handles, SSRF protection, and tamper-evident audit logging. |
| **NIST CSF 2.0** | Govern (RoPA, policies), Protect (auth, redaction, hardening), Detect (deterministic rules), Respond (signed typed actions), Recover (undo handles, offline SQLite spool). |
| **OWASP API Security** | Fail-closed production auth & signing key checks, restricted CORS origins, SSRF URL validator rejecting private/metadata IPs, constant-time secret comparison, security response headers. |
| **PCI-DSS Log Hygiene** | Payment card regex redaction (`[REDACTED_CARD]`), credential/token/private-key scrubbing prior to storage, LLM triage, and alerting. |

---

## 4. Production Deployment Checklist (India Data Residency)

1. Host PostgreSQL, ClickHouse, NATS, `wardknox-server`, `llm`, and `web` in an **India region** (e.g., Mumbai `ap-south-1` / `asia-south1` or on-prem India datacenter).
2. Set `WARDKNOX_ENV=production` in `.env`.
3. Replace `WARDKNOX_ADMIN_API_KEY` (>=16 random chars) and `WARDKNOX_SIGNING_KEY_HEX` (64 random hex chars). Server refuses to boot with dev defaults in production.
4. Set `WARDKNOX_CORS_ORIGIN` to your exact dashboard origin(s) (never wildcard).
5. Keep `ALLOW_CROSS_BORDER_LLM=false` and run **Ollama/vLLM locally in India** unless you have documented transfer approvals and consent for cloud LLM APIs.
6. Set `DPO_NAME`, `DPO_EMAIL`, and `DPO_PHONE` to your real Data Protection / Grievance Officer contact details.
7. Enable TLS/HTTPS at your reverse proxy (e.g., Caddy/Nginx/ALB) in front of both `web` and `server`, and configure `mTLS` certificates using `scripts/generate-dev-certs.sh` as reference (use a real CA in production).
8. Keep `ALERT_REDACT_PII=true` and `ALLOW_PRIVATE_WEBHOOKS=false`.
9. Verify hash-chain integrity periodically via `/audit` or `GET /api/v1/audit/verify`.
10. Execute Data Processing Agreements (DPAs) with any external alert processors (SMTP provider, Slack, Telegram) — note that external messaging platforms may process metadata outside India.
