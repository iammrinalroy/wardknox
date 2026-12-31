"""FastAPI entrypoint for Wardknox's LLM Analyst Service."""

import hmac
import logging
import os
import time
from typing import Any
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field
import httpx

from app.config_store import (
    CLOUD_PROVIDERS,
    VALID_PROVIDERS,
    _validate_base_url,
    clear_api_key,
    get_effective_config,
    get_public_config,
    reset_to_env,
    update_config,
)
from app.prompts import (
    INVESTIGATE_SYSTEM_PROMPT,
    build_investigate_user_prompt,
    build_triage_user_prompt,
)
from app.providers import call_llm_json_with_usage
from app.redactor import redact_obj
from app.schemas import (
    DiagnosticRequestItem,
    InvestigateRequest,
    InvestigateResponse,
    PocReport,
    Severity,
    TokenUsage,
    TriageRequest,
    TriageResponse,
)
from app.verifier import EvidenceVerificationError, _ALLOWED_ACTIONS, _DISRUPTIVE_ACTIONS, verify_and_harden_response

logger = logging.getLogger("wardknox.llm")

app = FastAPI(title="Wardknox LLM Analyst Service", version="0.4.0")


def require_internal_auth(authorization: str | None = Header(default=None)) -> None:
    """Enforce internal shared bearer token when LLM_INTERNAL_API_KEY is set."""
    expected = os.getenv("LLM_INTERNAL_API_KEY", "").strip()
    if not expected:
        if os.getenv("WARDKNOX_ENV", "development").lower() == "production":
            raise HTTPException(
                status_code=503,
                detail="LLM_INTERNAL_API_KEY must be configured in production.",
            )
        return
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Invalid internal API token.")

_RANK: dict[Severity, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class LlmConfigUpdate(BaseModel):
    provider: str
    model: str = ""
    base_url: str = ""
    reasoning_effort: str = "low"
    max_tokens: int = Field(default=1024, ge=128, le=16384)
    allow_cross_border_llm: bool = False
    redact_pii: bool = True
    mask_ips: bool = False
    api_key: str | None = None


def _safe_error_message(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        provider_msg = ""
        try:
            err = exc.response.json().get("error", {})
            if isinstance(err, dict):
                provider_msg = str(err.get("message") or "").strip()
        except Exception:
            provider_msg = ""
        # Strip any accidental bearer/key-like string before surfacing
        if provider_msg and "sk-" in provider_msg:
            provider_msg = ""
        provider_msg = provider_msg[:220]
        if status == 401:
            return "Authentication failed (401). Check your API key."
        if status == 403:
            return f"Access denied (403). {provider_msg or 'Verify key permissions or model access.'}"
        if status == 404:
            return f"Endpoint or model not found (404). {provider_msg or 'Check model name and base URL.'}"
        if status == 400 and provider_msg:
            return f"Bad request (400). {provider_msg}"
        if status == 429:
            return "Rate limit or quota exceeded (429)."
        return f"Provider returned HTTP {status}."
    if isinstance(exc, httpx.ConnectError):
        return "Could not connect to the LLM base URL. Check that the server is running and reachable."
    if isinstance(exc, httpx.TimeoutException):
        return "Request timed out waiting for the LLM provider."
    return f"Provider error ({type(exc).__name__})."


@app.get("/health")
def health() -> dict:
    cfg = get_effective_config()
    return {
        "ok": True,
        "provider": cfg["provider"],
        "model": cfg["model"],
        "base_url": cfg["base_url"],
        "reasoning_effort": cfg["reasoning_effort"],
        "api_key_configured": cfg["api_key_configured"],
        "source": cfg["source"],
        "redact_pii": cfg["redact_pii"],
        "mask_ips": cfg["mask_ips"],
        "data_residency_region": cfg["data_residency_region"],
        "allow_cross_border_llm": cfg["allow_cross_border_llm"],
        "blocked_for_residency": cfg["blocked_for_residency"],
    }


@app.get("/config", dependencies=[Depends(require_internal_auth)])
def read_config() -> dict:
    return get_public_config()


@app.put("/config", dependencies=[Depends(require_internal_auth)])
def save_config(payload: LlmConfigUpdate) -> dict:
    try:
        return update_config(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/config/key", dependencies=[Depends(require_internal_auth)])
def delete_config_key(provider: str | None = Query(default=None)) -> dict:
    return clear_api_key(provider)


@app.post("/config/reset", dependencies=[Depends(require_internal_auth)])
def reset_config() -> dict:
    return reset_to_env()


@app.post("/config/test", dependencies=[Depends(require_internal_auth)])
async def test_config(payload: LlmConfigUpdate | None = None) -> dict[str, Any]:
    """Run a synthetic non-PII triage round-trip to verify credentials and model connectivity."""
    cfg = get_effective_config()
    if payload is not None:
        draft_provider = payload.provider.strip().lower()
        if draft_provider not in VALID_PROVIDERS:
            return {"ok": False, "error": f"Unsupported provider '{draft_provider}'."}
        incoming_key = (payload.api_key or "").strip()
        # Only reuse the saved key if testing the same provider as active config.
        if not incoming_key and draft_provider == cfg["provider"]:
            incoming_key = cfg["api_key"]
        try:
            base_url = _validate_base_url(payload.base_url, provider=draft_provider)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        cfg = {
            **cfg,
            "provider": draft_provider,
            "model": payload.model.strip() or cfg["model"],
            "base_url": base_url,
            "reasoning_effort": payload.reasoning_effort.strip().lower(),
            "max_tokens": payload.max_tokens,
            "allow_cross_border_llm": payload.allow_cross_border_llm,
            "api_key": incoming_key,
        }

    if cfg["provider"] in CLOUD_PROVIDERS and not cfg["allow_cross_border_llm"]:
        return {
            "ok": False,
            "provider_used": "deterministic-fallback-residency-guard",
            "error": "Blocked by DPDP/GDPR residency guard. Enable 'Allow Cross-Border Cloud LLM' to test cloud providers.",
        }
    if cfg["provider"] in CLOUD_PROVIDERS and not str(cfg.get("api_key", "")).strip():
        return {
            "ok": False,
            "error": f"No API key configured for {cfg['provider']}. Paste an API key or save one first.",
        }

    sample_events = [
        {
            "id": "evt-test-1",
            "category": "auth",
            "severity": "high",
            "summary": "Synthetic test: 6 failed SSH logins from 203.0.113.10 targeting user deploy",
            "fields": {"src_ip": "203.0.113.10", "rule_id": "brute-force-ssh-rdp"},
        }
    ]
    prompt = build_triage_user_prompt("inc_test_conn", "test-host-01", "linux", sample_events)
    started = time.perf_counter()
    try:
        raw_out, provider_used, token_usage = await call_llm_json_with_usage(prompt, config_override=cfg)
        latency_ms = int((time.perf_counter() - started) * 1000)
        if raw_out is None:
            return {
                "ok": False,
                "provider_used": provider_used,
                "latency_ms": latency_ms,
                "token_usage": token_usage,
                "error": "LLM returned no response (check API key and residency setting).",
            }
        verified = verify_and_harden_response(
            raw=raw_out,
            incident_id="inc_test_conn",
            valid_event_ids={"evt-test-1"},
            min_rule_severity="high",
            provider_used=provider_used,
            redacted_count=0,
            token_usage=token_usage,
        )
        return {
            "ok": True,
            "provider_used": verified.provider_used,
            "latency_ms": latency_ms,
            "summary": verified.summary,
            "severity": verified.severity,
            "recommended_actions": verified.recommended_actions,
            "token_usage": verified.token_usage.model_dump() if verified.token_usage else None,
        }
    except EvidenceVerificationError:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "error": "Connected to model, but its JSON failed evidence verification. Try a stronger instruct/reasoning model.",
        }
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        logger.warning("LLM connection test failed (%s)", type(exc).__name__)
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "error": _safe_error_message(exc),
        }


@app.post("/triage", response_model=TriageResponse, dependencies=[Depends(require_internal_auth)])
async def triage_incident(req: TriageRequest) -> TriageResponse:
    cfg = get_effective_config()
    redact_enabled = bool(cfg["redact_pii"])
    mask_ips = bool(cfg["mask_ips"])
    raw_events = [e.model_dump() for e in req.events]
    if redact_enabled:
        clean_events, redacted_count = redact_obj(raw_events, mask_ips=mask_ips)
    else:
        clean_events, redacted_count = raw_events, 0

    valid_ids = {e.id for e in req.events}
    min_sev: Severity = max(
        (e.severity for e in req.events),
        key=lambda s: _RANK[s],
        default="medium",
    )

    prompt = build_triage_user_prompt(req.incident_id, req.hostname, req.platform, clean_events)
    token_usage: dict[str, Any] | None = None
    try:
        raw_out, provider_used, token_usage = await call_llm_json_with_usage(prompt, config_override=cfg)
    except Exception as exc:
        logger.warning("LLM triage call failed (%s); falling back to deterministic triage", type(exc).__name__)
        raw_out, provider_used = None, "deterministic-fallback"

    if raw_out is not None:
        try:
            return verify_and_harden_response(
                raw=raw_out,
                incident_id=req.incident_id,
                valid_event_ids=valid_ids,
                min_rule_severity=min_sev,
                provider_used=provider_used,
                redacted_count=redacted_count,
                token_usage=token_usage,
            )
        except EvidenceVerificationError:
            pass  # Fall through to safe deterministic response (still preserves token_usage).

    first_summary = clean_events[0]["summary"] if clean_events else "Security alert detected"
    return TriageResponse(
        incident_id=req.incident_id,
        severity=min_sev,
        confidence=0.65,
        summary=(
            f"Deterministic triage on {req.hostname} ({req.platform}): {first_summary}. "
            "Review evidence and approve containment if unexpected."
        ),
        evidence_event_ids=sorted(valid_ids),
        mitre_attack=[],
        recommended_actions=["observe"] if min_sev in ("info", "low") else ["block_ip"],
        needs_human=True,
        redacted_fields_count=redacted_count,
        provider_used=provider_used if provider_used.startswith("deterministic-fallback") else "deterministic-fallback",
        token_usage=TokenUsage(**token_usage) if token_usage else None,
    )


_VALID_VERDICTS = {
    "confirmed_threat",
    "likely_threat",
    "suspicious",
    "likely_benign",
    "inconclusive",
}


def verify_and_harden_investigation(
    raw: dict[str, Any],
    valid_event_ids: set[str],
    min_rule_severity: Severity,
    force_conclude: bool,
    provider_used: str,
    redacted_count: int,
    token_usage: dict[str, Any] | None = None,
) -> InvestigateResponse:
    """Validate an automated investigation turn against the strict read-only allowlist."""
    usage_obj = TokenUsage(**token_usage) if token_usage else None
    status = str(raw.get("status", "complete")).strip().lower()
    reasoning = str(raw.get("reasoning", ""))[:1200]

    if status == "needs_evidence" and not force_conclude:
        checked: list[DiagnosticRequestItem] = []
        raw_checks = raw.get("requested_checks") or []
        if isinstance(raw_checks, list):
            for item in raw_checks[:4]:
                if not isinstance(item, dict):
                    continue
                try:
                    checked.append(DiagnosticRequestItem.model_validate(item))
                except Exception:
                    continue
        if checked:
            return InvestigateResponse(
                status="needs_evidence",
                reasoning=reasoning,
                requested_checks=checked,
                report=None,
                redacted_fields_count=redacted_count,
                provider_used=provider_used,
                token_usage=usage_obj,
            )

    rep_raw = raw.get("report") if isinstance(raw.get("report"), dict) else raw
    verdict = str(rep_raw.get("verdict", "inconclusive")).strip().lower()
    if verdict not in _VALID_VERDICTS:
        verdict = "inconclusive"

    llm_sev: Severity = rep_raw.get("severity", min_rule_severity)
    if llm_sev not in _RANK:
        llm_sev = min_rule_severity
    final_sev: Severity = llm_sev if _RANK[llm_sev] >= _RANK[min_rule_severity] else min_rule_severity

    actions = [a for a in (rep_raw.get("recommended_actions") or []) if a in _ALLOWED_ACTIONS] or ["observe"]
    raw_ev = [str(e) for e in (rep_raw.get("evidence_event_ids") or []) if str(e) in valid_event_ids]
    evidence_ids = raw_ev or sorted(valid_event_ids)

    requires_human = bool(rep_raw.get("needs_human", True))
    if (
        _RANK[final_sev] >= _RANK["high"]
        or verdict in ("confirmed_threat", "likely_threat", "suspicious")
        or any(a in _DISRUPTIVE_ACTIONS for a in actions)
    ):
        requires_human = True

    def _str_list(val: Any, cap: int = 12) -> list[str]:
        if not isinstance(val, list):
            return []
        return [str(x).strip()[:400] for x in val if str(x).strip()][:cap]

    targets_raw = rep_raw.get("action_targets")
    safe_targets = targets_raw if isinstance(targets_raw, dict) else {}

    report = PocReport(
        verdict=verdict,  # type: ignore[arg-type]
        severity=final_sev,
        confidence=max(0.0, min(1.0, float(rep_raw.get("confidence", 0.6)))),
        executive_summary=str(rep_raw.get("executive_summary") or reasoning or "Investigation completed.")[:600],
        what_happened=str(rep_raw.get("what_happened") or reasoning or "Review collected evidence.")[:2500],
        root_cause_findings=_str_list(rep_raw.get("root_cause_findings"), 15),
        evidence_event_ids=evidence_ids,
        mitre_attack=_str_list(rep_raw.get("mitre_attack"), 10),
        recommended_actions=actions,  # type: ignore[arg-type]
        action_targets={k: v for k, v in safe_targets.items() if k in ("pid", "expected_name", "file_path", "ip", "service_name", "username")},
        poc_immediate_steps=_str_list(rep_raw.get("poc_immediate_steps"), 12),
        poc_recovery_steps=_str_list(rep_raw.get("poc_recovery_steps"), 12),
        risk_if_ignored=str(rep_raw.get("risk_if_ignored") or "")[:800],
        needs_human=requires_human,
    )
    return InvestigateResponse(
        status="complete",
        reasoning=reasoning,
        requested_checks=[],
        report=report,
        redacted_fields_count=redacted_count,
        provider_used=provider_used,
        token_usage=usage_obj,
    )


@app.post("/investigate", response_model=InvestigateResponse, dependencies=[Depends(require_internal_auth)])
async def investigate_incident(req: InvestigateRequest) -> InvestigateResponse:
    cfg = get_effective_config()
    # Do not starve security investigations on low output token limits.
    inv_cfg = {**cfg, "max_tokens": max(int(cfg.get("max_tokens", 1024)), 2048)}
    redact_enabled = bool(inv_cfg["redact_pii"])
    mask_ips = bool(inv_cfg["mask_ips"])

    raw_events = [e.model_dump() for e in req.events]
    raw_history = [h.model_dump() for h in req.evidence_history]
    if redact_enabled:
        clean_events, r1 = redact_obj(raw_events, mask_ips=mask_ips)
        clean_history, r2 = redact_obj(raw_history, mask_ips=mask_ips)
        redacted_count = r1 + r2
    else:
        clean_events, clean_history, redacted_count = raw_events, raw_history, 0

    valid_ids = {e.id for e in req.events}
    min_sev: Severity = max(
        (e.severity for e in req.events),
        key=lambda s: _RANK[s],
        default="medium",
    )

    prompt = build_investigate_user_prompt(
        incident_id=req.incident_id,
        hostname=req.hostname,
        platform=req.platform,
        round_number=req.round_number,
        max_rounds=req.max_rounds,
        force_conclude=req.force_conclude,
        events=clean_events,
        evidence_history=clean_history,
    )

    token_usage: dict[str, Any] | None = None
    try:
        raw_out, provider_used, token_usage = await call_llm_json_with_usage(
            prompt,
            config_override=inv_cfg,
            system_prompt=INVESTIGATE_SYSTEM_PROMPT,
            timeout_secs=60.0,
        )
    except Exception as exc:
        logger.warning("LLM investigate round failed (%s); returning fallback report", type(exc).__name__)
        raw_out, provider_used = None, "deterministic-fallback"

    if raw_out is not None:
        return verify_and_harden_investigation(
            raw=raw_out,
            valid_event_ids=valid_ids,
            min_rule_severity=min_sev,
            force_conclude=req.force_conclude,
            provider_used=provider_used,
            redacted_count=redacted_count,
            token_usage=token_usage,
        )

    first_summary = clean_events[0]["summary"] if clean_events else "Security alert detected"
    fallback_report = PocReport(
        verdict="suspicious",
        severity=min_sev,
        confidence=0.5,
        executive_summary=f"Automated AI investigation could not reach the LLM ({provider_used}). Manual POC review required.",
        what_happened=f"Alert on {req.hostname} ({req.platform}): {first_summary}.",
        root_cause_findings=[f"{len(clean_history)} diagnostic check(s) collected for manual review."],
        evidence_event_ids=sorted(valid_ids),
        mitre_attack=[],
        recommended_actions=["observe"],
        poc_immediate_steps=[
            "Review the collected diagnostic outputs in the Wardknox Incident Investigation Timeline.",
            "Verify the flagged process, outbound connections, and persistence entries before taking action.",
        ],
        poc_recovery_steps=["Ensure LLM provider connectivity and re-run AI Investigation if needed."],
        risk_if_ignored="Unverified high-severity activity may cause resource exhaustion, unauthorized access, or data loss.",
        needs_human=True,
    )
    return InvestigateResponse(
        status="complete",
        reasoning="LLM unavailable; returning deterministic fallback POC report.",
        report=fallback_report,
        redacted_fields_count=redacted_count,
        provider_used=provider_used,
        token_usage=TokenUsage(**token_usage) if token_usage else None,
    )
