export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type IncidentStatus = "open" | "investigating" | "contained" | "resolved";
export type RuleStatus = "alert_only" | "enforce" | "disabled";
export type CertInStatus = "not_applicable" | "pending" | "reported";
export type DpbiStatus =
  | "not_applicable"
  | "pending"
  | "initial_sent"
  | "detailed_sent"
  | "extension_requested";

export interface Agent {
  agent_id: string;
  hostname: string;
  os: "linux" | "windows";
  os_version: string;
  arch: string;
  status: "online" | "offline";
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  uptime_secs: number;
  response_mode: "alert_only" | "auto_level1" | "auto_level2";
  kill_switch_active: boolean;
  residency_region?: string;
  last_seen_at: string;
}

export interface Incident {
  incident_id: string;
  agent_id: string;
  hostname: string;
  platform: "linux" | "windows";
  rule_id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  evidence_event_ids: string[];
  llm_summary: string;
  llm_confidence: number;
  llm_provider?: string;
  llm_prompt_tokens?: number;
  llm_completion_tokens?: number;
  llm_reasoning_tokens?: number;
  llm_total_tokens?: number;
  llm_estimated_cost_usd?: number;
  investigation_status?: "pending" | "in_progress" | "completed" | "failed";
  investigation_verdict?:
    | "confirmed_threat"
    | "likely_threat"
    | "suspicious"
    | "likely_benign"
    | "inconclusive"
    | null;
  investigation_rounds?: number;
  investigation_report?: {
    timeline?: Array<{
      round: number;
      kind: string;
      reasoning: string;
      checks: Array<{
        check: string;
        params: Record<string, unknown>;
        status: string;
        output: unknown;
      }>;
      timestamp?: string;
    }>;
    report?: {
      verdict: string;
      severity: Severity;
      confidence: number;
      executive_summary: string;
      what_happened: string;
      root_cause_findings?: string[];
      evidence_event_ids?: string[];
      mitre_attack?: string[];
      recommended_actions?: string[];
      action_targets?: {
        pid?: number | string | null;
        expected_name?: string | null;
        file_path?: string | null;
        ip?: string | null;
        service_name?: string | null;
        username?: string | null;
      };
      poc_immediate_steps?: string[];
      poc_recovery_steps?: string[];
      risk_if_ignored?: string;
      needs_human?: boolean;
    } | null;
    provider_used?: string;
    total_tokens_used?: number;
    estimated_cost_usd?: number;
    checks_executed?: number;
  } | null;
  investigation_updated_at?: string | null;
  occurrence_count?: number;
  last_seen_at?: string;
  mitre_attack: string[];
  recommended_actions: string[];
  needs_human: boolean;
  redacted_fields_count?: number;
  cert_in_deadline_at: string | null;
  cert_in_status?: CertInStatus;
  cert_in_reported_at?: string | null;
  personal_data_breach?: boolean;
  dpbi_deadline_at?: string | null;
  dpbi_status?: DpbiStatus;
  dpbi_initial_intimation_at?: string | null;
  dpbi_reported_at?: string | null;
  data_principal_notified_at?: string | null;
  affected_data_categories?: string[];
  created_at: string;
}

export interface Contact {
  contact_id: string;
  name: string;
  role: string;
  email?: string | null;
  telegram_chat_id?: string | null;
  whatsapp_number?: string | null;
  slack_webhook_url?: string | null;
  generic_webhook_url?: string | null;
  min_severity: Severity;
  enabled: boolean;
  consent_status?: "granted" | "withdrawn";
  consent_notice_version?: string;
  consent_granted_at?: string;
}

export type RuleConditionOp =
  | "equals"
  | "contains"
  | "starts_with"
  | "ends_with"
  | "regex"
  | "in"
  | "gt"
  | "gte"
  | "lt"
  | "lte";

export interface RuleCondition {
  field: string;
  op: RuleConditionOp;
  value: string;
}

export interface RuleState {
  rule_id: string;
  title: string;
  severity: Severity;
  status: RuleStatus;
  response_level: number;
  default_action: string;
  platforms: string[];
  description: string;
  mitre_attack?: string[];
  category?: string;
  match_mode?: "all" | "any";
  conditions?: RuleCondition[];
  rate_group_by?: string | null;
  rate_threshold?: number | null;
  rate_window_secs?: number | null;
  block_ttl_secs?: number | null;
  remediation?: string;
  yaml_content?: string;
  source?: "builtin" | "ui";
}

export interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface CommandResult {
  command_id: string;
  agent_id: string;
  command_type: string;
  status: string;
  expires_at: string;
  signature_preview: string;
  result: Record<string, unknown>;
}

export interface ConsentRecord {
  id: string;
  principal_id: string;
  principal_name: string;
  purpose: string;
  notice_version: string;
  language: string;
  status: "granted" | "withdrawn";
  lawful_basis: string;
  consent_manager_id?: string | null;
  granted_at: string;
  withdrawn_at?: string | null;
}

export interface DsrRequest {
  request_id: string;
  principal_email: string;
  request_type: "access" | "correction" | "erasure" | "nomination" | "portability";
  status:
    | "received"
    | "verifying"
    | "in_progress"
    | "completed"
    | "rejected_legal_retention";
  detail: string;
  nominee_name?: string | null;
  resolution_note?: string | null;
  due_at: string;
  created_at: string;
}

export interface Grievance {
  ticket_id: string;
  complainant_email: string;
  category: string;
  description: string;
  status: "open" | "investigating" | "resolved" | "escalated_to_dpbi";
  resolution_note?: string | null;
  assigned_to: string;
  due_at: string;
  created_at: string;
  resolved_at?: string | null;
}

export interface RopaEntry {
  id: string;
  activity_name: string;
  role: "data_fiduciary" | "data_processor";
  data_categories: string[];
  purpose: string;
  lawful_basis: string;
  processors: string;
  residency_region: string;
  retention_policy: string;
  safeguards: string;
}

export interface ComplianceStatus {
  residency_region: string;
  security_log_retention_days: number;
  personal_data_retention_days: number;
  allow_cross_border_llm: boolean;
  alert_redact_pii: boolean;
  privacy_notice_version: string;
  grievance_sla_days: number;
  dpo: {
    name: string;
    email: string;
    phone: string;
  };
  metrics: {
    pending_cert_in: number;
    pending_dpbi: number;
    open_dsr: number;
    open_grievances: number;
    active_consents: number;
  };
}
