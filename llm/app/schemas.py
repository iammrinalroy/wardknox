"""Strict Pydantic schemas matching the Wardknox build plan."""

from typing import Any, Literal
from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]

# Fixed allowlist of actions the LLM may recommend (no arbitrary shell commands).
AllowedAction = Literal[
    "observe",
    "block_ip",
    "kill_process",
    "quarantine_file",
    "isolate_host",
    "disable_user",
    "stop_service",
]


class TelemetryEvent(BaseModel):
    id: str
    category: str
    severity: Severity = "medium"
    summary: str
    fields: dict[str, Any] = Field(default_factory=dict)


class TriageRequest(BaseModel):
    incident_id: str
    hostname: str
    platform: str
    events: list[TelemetryEvent]


class TokenUsage(BaseModel):
    provider: str = ""
    model: str = ""
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)


class TriageResponse(BaseModel):
    incident_id: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    evidence_event_ids: list[str]
    mitre_attack: list[str] = Field(default_factory=list)
    recommended_actions: list[AllowedAction]
    needs_human: bool = True
    redacted_fields_count: int = 0
    provider_used: str = "deterministic-fallback"
    token_usage: TokenUsage | None = None


class AskRequest(BaseModel):
    question: str
    context_summary: str
    events: list[TelemetryEvent] = Field(default_factory=list)


class AskResponse(BaseModel):
    answer: str
    cited_event_ids: list[str]
    provider_used: str


# Strict read-only diagnostic check allowlist for automated AI investigation.
# Matches crates/agent-core::DiagnosticCommand exactly — NO shell commands allowed.
AllowedDiagnosticCheck = Literal[
    "list_processes",
    "inspect_process_details",
    "list_listening_ports",
    "list_outbound_connections",
    "tail_auth_log",
    "tail_web_log",
    "inspect_file_hash",
    "inspect_file_snippet",
    "list_recent_files",
    "inspect_service",
    "check_persistence",
    "check_exposed_files",
    "run_posture_scan",
]

Verdict = Literal["confirmed_threat", "likely_threat", "suspicious", "likely_benign", "inconclusive"]


class DiagnosticRequestItem(BaseModel):
    check: AllowedDiagnosticCheck
    pid: int | None = Field(default=None, ge=1)
    limit: int | None = Field(default=None, ge=1, le=200)
    lines: int | None = Field(default=None, ge=1, le=200)
    path: str | None = None
    dir: str | None = None
    hours: int | None = Field(default=None, ge=1, le=168)
    service_name: str | None = None
    web_roots: list[str] | None = None


class EvidenceEntry(BaseModel):
    round: int
    check: str
    params: dict[str, Any] = Field(default_factory=dict)
    status: str = "completed"
    output: Any = None


class InvestigateRequest(BaseModel):
    incident_id: str
    hostname: str
    platform: str
    round_number: int = Field(default=1, ge=1)
    max_rounds: int = Field(default=12, ge=1, le=50)
    force_conclude: bool = False
    events: list[TelemetryEvent]
    evidence_history: list[EvidenceEntry] = Field(default_factory=list)


class PocReport(BaseModel):
    verdict: Verdict = "inconclusive"
    severity: Severity = "high"
    confidence: float = Field(default=0.6, ge=0.0, le=1.0)
    executive_summary: str
    what_happened: str
    root_cause_findings: list[str] = Field(default_factory=list)
    evidence_event_ids: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    recommended_actions: list[AllowedAction] = Field(default_factory=lambda: ["observe"])
    action_targets: dict[str, Any] = Field(default_factory=dict)
    poc_immediate_steps: list[str] = Field(default_factory=list)
    poc_recovery_steps: list[str] = Field(default_factory=list)
    risk_if_ignored: str = ""
    needs_human: bool = True


class InvestigateResponse(BaseModel):
    status: Literal["needs_evidence", "complete"]
    reasoning: str = ""
    requested_checks: list[DiagnosticRequestItem] = Field(default_factory=list)
    report: PocReport | None = None
    redacted_fields_count: int = 0
    provider_used: str = "deterministic-fallback"
    token_usage: TokenUsage | None = None
