"""Provider-agnostic LLM adapter with DPDP/GDPR cross-border transfer guardrails.

Supports self-hosted Ollama/vLLM (default for India data residency) and cloud
Gemini/OpenAI (explicitly gated by ALLOW_CROSS_BORDER_LLM=true).
"""

import json
import os
from typing import Any
import httpx

from app.config_store import CLOUD_PROVIDERS, LOCAL_PROVIDERS, get_effective_config
from app.prompts import TRIAGE_SYSTEM_PROMPT

_LOCAL_PROVIDERS = LOCAL_PROVIDERS
_CLOUD_PROVIDERS = CLOUD_PROVIDERS


def is_cross_border_allowed() -> bool:
    return bool(get_effective_config()["allow_cross_border_llm"])


def provider_residency_policy() -> dict:
    provider = os.getenv("LLM_PROVIDER", "").strip().lower()
    cfg = get_effective_config()
    eff_provider = provider or cfg["provider"]
    region = os.getenv("DATA_RESIDENCY_REGION", cfg["data_residency_region"])
    # Respect explicit env override in tests that monkeypatch ALLOW_CROSS_BORDER_LLM/LLM_PROVIDER.
    env_cb = os.getenv("ALLOW_CROSS_BORDER_LLM")
    cross_border = env_cb.lower() == "true" if env_cb is not None else bool(cfg["allow_cross_border_llm"])
    blocked_for_residency = eff_provider in _CLOUD_PROVIDERS and not cross_border
    return {
        "provider": eff_provider,
        "data_residency_region": region,
        "allow_cross_border_llm": cross_border,
        "is_local_provider": eff_provider in _LOCAL_PROVIDERS,
        "blocked_for_residency": blocked_for_residency,
    }


def _is_reasoning_model(model: str) -> bool:
    m = model.lower()
    return m.startswith(("gpt-5", "gpt-6", "o1", "o3", "o4"))


def build_openai_payload(
    provider: str,
    model: str,
    user_prompt: str,
    max_tokens: int,
    reasoning_effort: str | None = None,
    system_prompt: str | None = None,
) -> dict:
    """Build OpenAI-compatible chat completions payload.

    Handles GPT-5 / o-series reasoning models (e.g. `gpt-5-nano`), which require
    `max_completion_tokens` instead of `max_tokens` and reject custom `temperature`.
    """
    body: dict = {
        "model": model,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt or TRIAGE_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    if provider == "openai" and _is_reasoning_model(model):
        # Reasoning tokens count toward max_completion_tokens, so avoid tiny caps that truncate JSON.
        body["max_completion_tokens"] = max(max_tokens, 2048)
        effort = (reasoning_effort or os.getenv("LLM_REASONING_EFFORT", "low")).strip().lower()
        if effort in ("minimal", "low", "medium", "high"):
            body["reasoning_effort"] = effort
    else:
        body["temperature"] = 0.1
        body["max_tokens"] = max_tokens
    return body


# Approximate USD per 1M tokens (input, output) for cost visibility in admin dashboard.
# Self-hosted providers (ollama/vllm) are reported as 0.0 USD.
_MODEL_PRICING_PER_M: list[tuple[str, tuple[float, float]]] = [
    ("gpt-5-nano", (0.05, 0.40)),
    ("gpt-5-mini", (0.25, 2.00)),
    ("gpt-5", (1.25, 10.00)),
    ("gpt-4.1-nano", (0.10, 0.40)),
    ("gpt-4.1-mini", (0.40, 1.60)),
    ("gpt-4.1", (2.00, 8.00)),
    ("gpt-4o-mini", (0.15, 0.60)),
    ("gpt-4o", (2.50, 10.00)),
    ("gemini-2.5-flash-lite", (0.10, 0.40)),
    ("gemini-2.5-flash", (0.30, 2.50)),
    ("gemini-2.5-pro", (1.25, 10.00)),
    ("gemini-2.0-flash", (0.10, 0.40)),
]


def estimate_cost_usd(
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
) -> float:
    if provider in _LOCAL_PROVIDERS:
        return 0.0
    m = model.lower()
    in_rate, out_rate = (0.0, 0.0)
    for prefix, rates in _MODEL_PRICING_PER_M:
        if m.startswith(prefix):
            in_rate, out_rate = rates
            break
    cost = (prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0
    return round(cost, 6)


def extract_openai_usage(data: dict[str, Any], provider: str, model: str) -> dict[str, Any]:
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    details = usage.get("completion_tokens_details")
    reasoning_tokens = int(details.get("reasoning_tokens") or 0) if isinstance(details, dict) else 0
    total_tokens = int(usage.get("total_tokens") or (prompt_tokens + completion_tokens))
    return {
        "provider": provider,
        "model": model,
        "prompt_tokens": max(0, prompt_tokens),
        "completion_tokens": max(0, completion_tokens),
        "reasoning_tokens": max(0, reasoning_tokens),
        "total_tokens": max(0, total_tokens),
        "estimated_cost_usd": estimate_cost_usd(provider, model, prompt_tokens, completion_tokens),
    }


def extract_gemini_usage(data: dict[str, Any], model: str) -> dict[str, Any]:
    meta = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
    prompt_tokens = int(meta.get("promptTokenCount") or 0)
    completion_tokens = int(meta.get("candidatesTokenCount") or 0)
    reasoning_tokens = int(meta.get("thoughtsTokenCount") or 0)
    total_tokens = int(
        meta.get("totalTokenCount") or (prompt_tokens + completion_tokens + reasoning_tokens)
    )
    return {
        "provider": "gemini",
        "model": model,
        "prompt_tokens": max(0, prompt_tokens),
        "completion_tokens": max(0, completion_tokens),
        "reasoning_tokens": max(0, reasoning_tokens),
        "total_tokens": max(0, total_tokens),
        "estimated_cost_usd": estimate_cost_usd(
            "gemini", model, prompt_tokens, completion_tokens + reasoning_tokens
        ),
    }


async def call_llm_json_with_usage(
    user_prompt: str,
    config_override: dict[str, Any] | None = None,
    system_prompt: str | None = None,
    timeout_secs: float = 30.0,
) -> tuple[dict | None, str, dict[str, Any] | None]:
    cfg = config_override if config_override is not None else get_effective_config()
    provider = str(cfg.get("provider", "ollama")).lower()
    model = str(cfg.get("model", "qwen2.5:7b-instruct"))
    max_tokens = int(cfg.get("max_tokens", 1024))
    allow_cross_border = bool(cfg.get("allow_cross_border_llm", False))
    reasoning_effort = str(cfg.get("reasoning_effort", "low"))

    # DPDP Act Sec. 16 & GDPR Ch. V guardrail: block outbound cloud LLM transfers
    # unless explicitly enabled after transfer assessment & consent.
    if provider in _CLOUD_PROVIDERS and not allow_cross_border:
        return None, "deterministic-fallback-residency-guard", None

    async with httpx.AsyncClient(timeout=timeout_secs) as client:
        if provider == "gemini":
            api_key = str(cfg.get("api_key", "")).strip()
            if not api_key:
                return None, "deterministic-fallback", None
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
            body = {
                "systemInstruction": {"parts": [{"text": system_prompt or TRIAGE_SYSTEM_PROMPT}]},
                "contents": [{"parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "responseMimeType": "application/json",
                    "maxOutputTokens": max_tokens,
                    "temperature": 0.1,
                },
            }
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            usage = extract_gemini_usage(data, model)
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(text), f"gemini:{model}", usage

        if provider in ("openai", "ollama", "vllm"):
            base_url = str(cfg.get("base_url", "")).rstrip("/")
            if not base_url:
                base_url = "https://api.openai.com/v1" if provider == "openai" else "http://localhost:11434/v1"
            api_key = str(cfg.get("api_key", "")).strip() or ("local-key" if provider != "openai" else "")
            if provider == "openai" and not api_key:
                return None, "deterministic-fallback", None
            headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
            body = build_openai_payload(
                provider,
                model,
                user_prompt,
                max_tokens,
                reasoning_effort,
                system_prompt=system_prompt,
            )
            resp = await client.post(f"{base_url}/chat/completions", headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
            usage = extract_openai_usage(data, provider, model)
            text = data["choices"][0]["message"]["content"]
            return json.loads(text), f"{provider}:{model}", usage

    return None, "deterministic-fallback", None


async def call_llm_json(
    user_prompt: str,
    config_override: dict[str, Any] | None = None,
) -> tuple[dict | None, str]:
    parsed, provider_used, _usage = await call_llm_json_with_usage(user_prompt, config_override)
    return parsed, provider_used
