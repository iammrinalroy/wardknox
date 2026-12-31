"""Verifies LLM output against ground-truth events and safety invariants."""

from app.schemas import AllowedAction, Severity, TokenUsage, TriageResponse

_SEVERITY_RANK: dict[Severity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_ALLOWED_ACTIONS: set[str] = {
    "observe",
    "block_ip",
    "kill_process",
    "quarantine_file",
    "isolate_host",
    "disable_user",
    "stop_service",
}

_DISRUPTIVE_ACTIONS: set[str] = {
    "kill_process",
    "quarantine_file",
    "isolate_host",
    "disable_user",
    "stop_service",
}


class EvidenceVerificationError(ValueError):
    """Raised when the LLM cites event IDs that do not exist in input telemetry."""


def verify_and_harden_response(
    raw: dict,
    incident_id: str,
    valid_event_ids: set[str],
    min_rule_severity: Severity,
    provider_used: str,
    redacted_count: int,
    token_usage: dict | None = None,
) -> TriageResponse:
    cited = [str(eid) for eid in raw.get("evidence_event_ids", [])]
    if not cited:
        raise EvidenceVerificationError("LLM response did not cite any evidence_event_ids")
    fabricated = [eid for eid in cited if eid not in valid_event_ids]
    if fabricated:
        raise EvidenceVerificationError(f"LLM fabricated non-existent event IDs: {fabricated}")

    # Security invariant: LLM can RAISE severity, never downgrade below the deterministic rule severity.
    llm_sev: Severity = raw.get("severity", min_rule_severity)
    if llm_sev not in _SEVERITY_RANK:
        llm_sev = min_rule_severity
    final_sev: Severity = (
        llm_sev if _SEVERITY_RANK[llm_sev] >= _SEVERITY_RANK[min_rule_severity] else min_rule_severity
    )

    actions: list[AllowedAction] = [
        a for a in raw.get("recommended_actions", []) if a in _ALLOWED_ACTIONS
    ] or ["observe"]

    # Security invariant: LLM can NEVER suppress human review for high/critical incidents
    # or for any disruptive containment action (prompt-injection guardrail).
    requires_human = bool(raw.get("needs_human", True))
    if _SEVERITY_RANK[final_sev] >= _SEVERITY_RANK["high"] or any(
        a in _DISRUPTIVE_ACTIONS for a in actions
    ):
        requires_human = True

    parsed_usage = TokenUsage(**token_usage) if token_usage else None

    return TriageResponse(
        incident_id=incident_id,
        severity=final_sev,
        confidence=max(0.0, min(1.0, float(raw.get("confidence", 0.6)))),
        summary=str(raw.get("summary", "Security alert requires review."))[:1200],
        evidence_event_ids=cited,
        mitre_attack=[str(m) for m in raw.get("mitre_attack", [])][:10],
        recommended_actions=actions,
        needs_human=requires_human,
        redacted_fields_count=redacted_count,
        provider_used=provider_used,
        token_usage=parsed_usage,
    )
