-- Wardknox Control Plane Schema (PostgreSQL 16+)
-- Aligned with India DPDP Act 2023 & DPDP Rules 2025, CERT-In Directions 2022,
-- GDPR (EU), ISO/IEC 27001:2022 / 27701, and SOC 2 Type II.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    data_residency_region TEXT NOT NULL DEFAULT 'IN',
    -- DPDP Rules 2025 Rule 8: security/traffic/audit logs MUST be retained >= 1 year (365 days).
    data_retention_days INT NOT NULL DEFAULT 365 CHECK (data_retention_days >= 365),
    personal_data_retention_days INT NOT NULL DEFAULT 90 CHECK (personal_data_retention_days >= 7),
    dpo_name TEXT NOT NULL DEFAULT 'Data Protection Officer',
    dpo_email TEXT NOT NULL DEFAULT 'dpo@wardknox.local',
    dpo_phone TEXT NOT NULL DEFAULT '',
    grievance_sla_days INT NOT NULL DEFAULT 90 CHECK (grievance_sla_days BETWEEN 1 AND 90),
    privacy_notice_version TEXT NOT NULL DEFAULT 'v1.0-2026',
    allow_cross_border_llm BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO tenants (id, name)
VALUES ('00000000-0000-0000-0000-000000000001', 'Default Organization')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    label TEXT NOT NULL,
    used_by_agent_id TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,                 -- 'linux' | 'windows'
    os_version TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    api_token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'online',
    cpu_percent REAL NOT NULL DEFAULT 0,
    memory_percent REAL NOT NULL DEFAULT 0,
    disk_percent REAL NOT NULL DEFAULT 0,
    uptime_secs BIGINT NOT NULL DEFAULT 0,
    response_mode TEXT NOT NULL DEFAULT 'alert_only',
    kill_switch_active BOOLEAN NOT NULL DEFAULT false,
    residency_region TEXT NOT NULL DEFAULT 'IN',
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS contacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'On-Call',
    email TEXT,
    telegram_chat_id TEXT,
    whatsapp_number TEXT,
    slack_webhook_url TEXT,
    generic_webhook_url TEXT,
    min_severity TEXT NOT NULL DEFAULT 'high',  -- info | low | medium | high | critical
    enabled BOOLEAN NOT NULL DEFAULT true,
    escalation_order INT NOT NULL DEFAULT 1,
    -- DPDP Sec. 6 / GDPR Art. 7: verifiable purpose-specific consent for contact data
    consent_status TEXT NOT NULL DEFAULT 'granted', -- granted | withdrawn
    consent_purpose TEXT NOT NULL DEFAULT 'security_incident_alerting',
    consent_notice_version TEXT NOT NULL DEFAULT 'v1.0-2026',
    consent_granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    consent_withdrawn_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    hostname TEXT NOT NULL,
    platform TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', -- open | investigating | contained | resolved
    evidence_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    llm_summary TEXT,
    llm_confidence REAL,
    llm_provider TEXT,
    llm_prompt_tokens INT NOT NULL DEFAULT 0,
    llm_completion_tokens INT NOT NULL DEFAULT 0,
    llm_reasoning_tokens INT NOT NULL DEFAULT 0,
    llm_total_tokens INT NOT NULL DEFAULT 0,
    llm_estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
    mitre_attack JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    needs_human BOOLEAN NOT NULL DEFAULT true,
    redacted_fields_count INT NOT NULL DEFAULT 0,
    investigation_status TEXT NOT NULL DEFAULT 'pending', -- pending | in_progress | completed | failed
    investigation_verdict TEXT,
    investigation_rounds INT NOT NULL DEFAULT 0,
    investigation_report_json JSONB,
    investigation_updated_at TIMESTAMPTZ,
    -- Dual regulatory breach reporting trackers:
    -- 1. CERT-In Directions 2022: 6-hour cybersecurity incident reporting window
    cert_in_deadline_at TIMESTAMPTZ,
    cert_in_status TEXT NOT NULL DEFAULT 'not_applicable', -- not_applicable | pending | reported
    cert_in_reported_at TIMESTAMPTZ,
    -- 2. India DPDP Rule 7 & GDPR Art. 33/34: personal data breach (immediate + 72h detailed report)
    personal_data_breach BOOLEAN NOT NULL DEFAULT false,
    dpbi_deadline_at TIMESTAMPTZ,
    dpbi_status TEXT NOT NULL DEFAULT 'not_applicable', -- not_applicable | pending | initial_sent | detailed_sent | extension_requested
    dpbi_initial_intimation_at TIMESTAMPTZ,
    dpbi_reported_at TIMESTAMPTZ,
    data_principal_notified_at TIMESTAMPTZ,
    affected_data_categories JSONB NOT NULL DEFAULT '[]'::jsonb,
    occurrence_count INT NOT NULL DEFAULT 1,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id TEXT,
    contact_id UUID REFERENCES contacts(id) ON DELETE SET NULL,
    channel TEXT NOT NULL,               -- email | telegram | slack | webhook
    destination TEXT NOT NULL,
    status TEXT NOT NULL,                -- sent | failed | skipped
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rules_state (
    rule_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'alert_only', -- alert_only | enforce | disabled
    response_level INT NOT NULL DEFAULT 0,
    default_action TEXT NOT NULL DEFAULT 'observe',
    description TEXT NOT NULL DEFAULT '',
    platforms JSONB NOT NULL DEFAULT '["linux","windows"]'::jsonb,
    mitre_attack JSONB NOT NULL DEFAULT '[]'::jsonb,
    category TEXT NOT NULL DEFAULT 'auth',
    match_mode TEXT NOT NULL DEFAULT 'all', -- all | any
    conditions JSONB NOT NULL DEFAULT '[]'::jsonb,
    rate_group_by TEXT,
    rate_threshold INT,
    rate_window_secs INT,
    block_ttl_secs INT,
    remediation TEXT NOT NULL DEFAULT '',
    yaml_content TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'builtin', -- builtin | ui
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS signed_commands (
    command_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    command_type TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    issued_by TEXT NOT NULL,
    human_approved BOOLEAN NOT NULL DEFAULT false,
    signature_hex TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', -- pending | delivered | completed | dry_run | rejected | failed
    result_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    acked_at TIMESTAMPTZ
);

-- DPDP Act Sec. 6 & GDPR Art. 7: Verifiable, purpose-specific consent ledger
CREATE TABLE IF NOT EXISTS consent_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    principal_id TEXT NOT NULL,           -- e.g. contact email or contact_id (minimized)
    principal_name TEXT NOT NULL,
    purpose TEXT NOT NULL,                -- security_incident_alerting | telegram_channel | slack_channel | llm_triage_processing | cross_border_transfer
    notice_version TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'en',  -- en | hi | other scheduled Indian language
    status TEXT NOT NULL DEFAULT 'granted', -- granted | withdrawn
    lawful_basis TEXT NOT NULL DEFAULT 'dpdp_consent', -- dpdp_consent | dpdp_legitimate_use | gdpr_legitimate_interest | legal_obligation
    consent_manager_id TEXT,              -- Optional DPBI-registered Consent Manager reference
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    withdrawn_at TIMESTAMPTZ
);

-- DPDP Act Sec. 11–14 & GDPR Art. 15–20: Data Principal Rights Requests (DSR)
CREATE TABLE IF NOT EXISTS dsr_requests (
    request_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    principal_email TEXT NOT NULL,
    request_type TEXT NOT NULL,           -- access | correction | erasure | nomination | portability
    status TEXT NOT NULL DEFAULT 'received', -- received | verifying | in_progress | completed | rejected_legal_retention
    detail TEXT NOT NULL DEFAULT '',
    nominee_name TEXT,                    -- Used for DPDP Sec. 14 right to nominate
    resolution_note TEXT,
    due_at TIMESTAMPTZ NOT NULL,          -- Default 30 days (GDPR Art. 12(3); stricter than DPDP ceiling)
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- DPDP Act Sec. 13 & Rule 14(3): Grievance Redressal Mechanism (max 90-day statutory SLA)
CREATE TABLE IF NOT EXISTS grievances (
    ticket_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    complainant_email TEXT NOT NULL,
    category TEXT NOT NULL,               -- privacy_notice | consent | breach_delay | retention | cross_border | other
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',  -- open | investigating | resolved | escalated_to_dpbi
    resolution_note TEXT,
    assigned_to TEXT NOT NULL DEFAULT 'Data Protection Officer',
    due_at TIMESTAMPTZ NOT NULL,          -- Max 90 days from receipt per DPDP Rule 14(3)
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ
);

-- Record of Processing Activities (GDPR Art. 30 & DPDP transparency inventory)
CREATE TABLE IF NOT EXISTS ropa_entries (
    id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    activity_name TEXT NOT NULL,
    role TEXT NOT NULL,                   -- data_fiduciary | data_processor
    data_categories JSONB NOT NULL,
    purpose TEXT NOT NULL,
    lawful_basis TEXT NOT NULL,
    processors TEXT NOT NULL,
    residency_region TEXT NOT NULL,
    retention_policy TEXT NOT NULL,
    safeguards TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Dashboard users (PBKDF2-HMAC-SHA256 passwords + optional TOTP RFC 6238 2FA)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'analyst', 'viewer')),
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    totp_enabled BOOLEAN NOT NULL DEFAULT false,
    is_active BOOLEAN NOT NULL DEFAULT true,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- LLM token consumption & estimated cost ledger (visible in Admin Panel)
CREATE TABLE IF NOT EXISTS llm_usage_events (
    id BIGSERIAL PRIMARY KEY,
    incident_id TEXT,
    agent_id TEXT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    call_kind TEXT NOT NULL DEFAULT 'triage',
    prompt_tokens INT NOT NULL DEFAULT 0,
    completion_tokens INT NOT NULL DEFAULT 0,
    reasoning_tokens INT NOT NULL DEFAULT 0,
    total_tokens INT NOT NULL DEFAULT 0,
    estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Tamper-evident hash-chained audit log (DPDP Rule 8: retain >= 1 year)
CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_dpbi ON incidents(dpbi_status) WHERE personal_data_breach = true;
CREATE INDEX IF NOT EXISTS idx_commands_pending ON signed_commands(agent_id, status) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_consent_principal ON consent_records(principal_id, purpose);
CREATE INDEX IF NOT EXISTS idx_dsr_status ON dsr_requests(status, due_at);
CREATE INDEX IF NOT EXISTS idx_grievances_status ON grievances(status, due_at);
CREATE INDEX IF NOT EXISTS idx_llm_usage_created ON llm_usage_events(created_at DESC);

-- Seed baseline Record of Processing Activities (RoPA)
INSERT INTO ropa_entries (id, tenant_id, activity_name, role, data_categories, purpose, lawful_basis, processors, residency_region, retention_policy, safeguards)
VALUES
  ('ropa_telemetry', '00000000-0000-0000-0000-000000000001', 'Server Security Telemetry & Threat Detection', 'data_processor',
   '["Hostnames", "Process metadata", "Network IPs", "Auth log excerpts"]'::jsonb,
   'Detect intrusions, malware, brute force, and ransomware in real time',
   'DPDP Sec. 7(c)/(d) & Rule 6 security safeguard; GDPR Art. 6(1)(f) legitimate interest',
   'Self-hosted Rust server + ClickHouse', 'IN (Configurable)', '365 days minimum (DPDP Rule 8)',
   'TLS/mTLS in transit, PII/secret redaction, Ed25519 signed commands, RBAC/API key auth'),
  ('ropa_llm_triage', '00000000-0000-0000-0000-000000000001', 'AI Incident Explanation & MITRE Mapping', 'data_processor',
   '["Redacted alert summaries", "Anonymized event fields"]'::jsonb,
   'Post-detection human-readable triage outside blocking path',
   'DPDP Sec. 6 consent / Sec. 7 security safeguard; GDPR Art. 6(1)(f)',
   'Local Ollama/vLLM (default strict mode) or consented cloud LLM', 'IN / Local Only by default', 'Tied to parent incident (365d)',
   'Pre-prompt secret/Aadhaar/PAN/email/phone redaction, cross-border gate, evidence ID verification'),
  ('ropa_contacts', '00000000-0000-0000-0000-000000000001', 'On-Call Contact Directory & Alert Routing', 'data_fiduciary',
   '["Name", "Role", "Email", "Telegram Chat ID", "Webhook URL"]'::jsonb,
   'Notify designated responders during security incidents & CERT-In/DPBI deadlines',
   'DPDP Sec. 6 explicit consent; GDPR Art. 6(1)(a)/(b)',
   'Configured SMTP relay, Telegram/Slack (if consented)', 'IN + explicitly opted-in channel regions', 'Until consent withdrawal / erasure',
   'Purpose-specific consent ledger, PII redaction in outbound alerts, one-click erasure & withdrawal'),
  ('ropa_audit', '00000000-0000-0000-0000-000000000001', 'Tamper-Evident Security Audit Chain', 'data_fiduciary',
   '["Actor ID", "Action", "Target", "Timestamp", "SHA-256 chain hash"]'::jsonb,
   'Forensic accountability, SOC 2 / ISO 27001 / CERT-In compliance',
   'DPDP Rules 2025 Rule 8 legal obligation; GDPR Art. 6(1)(c)',
   'Self-hosted PostgreSQL', 'IN (Configurable)', '365 days minimum (exempt from erasure per Rule 8)',
   'Append-only SHA-256 hash chaining, chain verification endpoint')
ON CONFLICT (id) DO NOTHING;
