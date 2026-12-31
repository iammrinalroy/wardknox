"""Runtime LLM configuration store (UI overrides persisted outside .env).

Security properties:
- Raw API keys are NEVER returned by `get_public_config()`.
- Blank `api_key` submissions preserve the already-saved key for that provider.
- In production (`WARDKNOX_ENV=production`), `redact_pii` is always forced True.
- File is stored at `llm/.runtime_llm_config.json` (gitignored, chmod 0600 on POSIX).
"""

from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path
from typing import Any

VALID_PROVIDERS = ("openai", "gemini", "ollama", "vllm")
LOCAL_PROVIDERS = {"ollama", "vllm"}
CLOUD_PROVIDERS = {"openai", "gemini"}
VALID_EFFORTS = ("minimal", "low", "medium", "high")

DEFAULT_MODELS = {
    "openai": "gpt-6-luna",
    "gemini": "gemini-2.5-flash",
    "ollama": "phi3:mini",
    "vllm": "Qwen/Qwen2.5-7B-Instruct",
}

DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "gemini": "",
    "ollama": "http://127.0.0.1:11434/v1",
    "vllm": "http://127.0.0.1:8000/v1",
}

_LOCK = threading.Lock()
_DEFAULT_STORE_PATH = Path(__file__).resolve().parent.parent / ".runtime_llm_config.json"


def _store_path() -> Path:
    override = os.getenv("LLM_RUNTIME_CONFIG_PATH", "").strip()
    return Path(override) if override else _DEFAULT_STORE_PATH


def _load_dotenv_if_present() -> None:
    app_dir = Path(__file__).resolve().parent
    for env_path in (app_dir.parent / ".env", app_dir.parent.parent / ".env"):
        if not env_path.is_file():
            continue
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def _read_runtime_file() -> dict[str, Any]:
    path = _store_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_runtime_file(data: dict[str, Any]) -> None:
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    tmp.replace(path)


def _mask_key(key: str) -> str | None:
    key = key.strip()
    if not key:
        return None
    if len(key) <= 8:
        return "••••••••"
    prefix = key[:3] if key.startswith(("sk-", "AIz")) else ""
    return f"{prefix}••••{key[-4:]}"


def _env_api_key(provider: str) -> str:
    if provider == "openai":
        return os.getenv("OPENAI_API_KEY", "").strip()
    if provider == "gemini":
        return os.getenv("GEMINI_API_KEY", "").strip()
    if provider == "vllm":
        return os.getenv("OPENAI_API_KEY", "").strip()
    return ""


def _validate_base_url(url: str, provider: str = "ollama") -> str:
    url = url.strip().rstrip("/")
    if not url:
        return ""
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError("base_url must start with http:// or https://")
    # SSRF guard: cloud providers must use public HTTPS unless ALLOW_PRIVATE_LLM_URL=true
    allow_private = os.getenv("ALLOW_PRIVATE_LLM_URL", "false").lower() == "true"
    if provider in CLOUD_PROVIDERS and not allow_private:
        from urllib.parse import urlparse
        import ipaddress
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise ValueError(f"Cloud provider '{provider}' base_url must use https://")
        host = (parsed.hostname or "").lower()
        if host in ("localhost", "169.254.169.254") or host.endswith((".local", ".internal")):
            raise ValueError("Cloud provider base_url cannot target localhost or metadata hosts")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                raise ValueError("Cloud provider base_url cannot target private/loopback IPs")
        except ValueError as exc:
            if "cannot target" in str(exc):
                raise
    return url


def is_production() -> bool:
    return os.getenv("WARDKNOX_ENV", "development").lower() == "production"


def get_effective_config() -> dict[str, Any]:
    """Return full internal config (includes api_key — never return directly from HTTP routes)."""
    _load_dotenv_if_present()
    with _LOCK:
        saved = _read_runtime_file()

    env_provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    if env_provider not in VALID_PROVIDERS:
        env_provider = "ollama"

    provider = str(saved.get("provider", env_provider)).strip().lower()
    if provider not in VALID_PROVIDERS:
        provider = env_provider

    model = str(saved.get("model") or os.getenv("LLM_MODEL") or DEFAULT_MODELS[provider]).strip()
    raw_base_url = saved.get("base_url")
    if raw_base_url is None:
        base_url = os.getenv("LLM_BASE_URL", DEFAULT_BASE_URLS[provider]).strip().rstrip("/")
    else:
        base_url = str(raw_base_url).strip().rstrip("/")

    effort = str(
        saved.get("reasoning_effort") or os.getenv("LLM_REASONING_EFFORT", "low")
    ).strip().lower()
    if effort not in VALID_EFFORTS:
        effort = "low"

    try:
        max_tokens = int(saved.get("max_tokens", os.getenv("LLM_MAX_TOKENS", "1024")))
    except (TypeError, ValueError):
        max_tokens = 1024
    max_tokens = max(128, min(16384, max_tokens))

    allow_cross_border = bool(
        saved["allow_cross_border_llm"]
        if "allow_cross_border_llm" in saved
        else os.getenv("ALLOW_CROSS_BORDER_LLM", "false").lower() == "true"
    )
    redact_pii = (
        True
        if is_production()
        else bool(
            saved["redact_pii"]
            if "redact_pii" in saved
            else os.getenv("LLM_REDACT_PII", "true").lower() == "true"
        )
    )
    mask_ips = bool(
        saved["mask_ips"]
        if "mask_ips" in saved
        else os.getenv("LLM_MASK_IPS", "false").lower() == "true"
    )

    saved_keys = saved.get("api_keys") if isinstance(saved.get("api_keys"), dict) else {}
    api_key = str(saved_keys.get(provider) or "").strip()
    key_source = "ui" if api_key else ("env" if _env_api_key(provider) else "none")
    if not api_key:
        api_key = _env_api_key(provider)

    configured_providers: dict[str, bool] = {}
    for p in VALID_PROVIDERS:
        if p == "ollama":
            configured_providers[p] = True
        else:
            configured_providers[p] = bool(str(saved_keys.get(p) or "").strip() or _env_api_key(p))

    region = os.getenv("DATA_RESIDENCY_REGION", "IN")
    blocked_for_residency = provider in CLOUD_PROVIDERS and not allow_cross_border

    return {
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "reasoning_effort": effort,
        "max_tokens": max_tokens,
        "allow_cross_border_llm": allow_cross_border,
        "redact_pii": redact_pii,
        "mask_ips": mask_ips,
        "api_key": api_key,
        "api_key_source": key_source,
        "api_key_configured": True if provider == "ollama" else bool(api_key),
        "configured_providers": configured_providers,
        "source": "ui" if saved else "env",
        "data_residency_region": region,
        "is_local_provider": provider in LOCAL_PROVIDERS,
        "blocked_for_residency": blocked_for_residency,
        "production_locked_redaction": is_production(),
    }


def get_public_config() -> dict[str, Any]:
    """Safe config payload for HTTP responses (API key is masked, never exposed)."""
    cfg = get_effective_config()
    raw_key = cfg.pop("api_key", "")
    cfg["api_key_preview"] = _mask_key(raw_key) if raw_key else None
    cfg["defaults"] = {
        "models": DEFAULT_MODELS,
        "base_urls": DEFAULT_BASE_URLS,
    }
    return cfg


def update_config(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and persist UI LLM configuration overrides."""
    _load_dotenv_if_present()
    with _LOCK:
        saved = _read_runtime_file()
        saved_keys = saved.get("api_keys") if isinstance(saved.get("api_keys"), dict) else {}

        provider = str(payload.get("provider", saved.get("provider", "ollama"))).strip().lower()
        if provider not in VALID_PROVIDERS:
            raise ValueError(f"Unsupported provider '{provider}'. Choose one of: {', '.join(VALID_PROVIDERS)}")

        model = str(payload.get("model", "")).strip() or DEFAULT_MODELS[provider]
        base_url = _validate_base_url(str(payload.get("base_url", "")), provider=provider)

        effort = str(payload.get("reasoning_effort", "low")).strip().lower()
        if effort not in VALID_EFFORTS:
            raise ValueError(f"Invalid reasoning_effort '{effort}'.")

        try:
            max_tokens = int(payload.get("max_tokens", 1024))
        except (TypeError, ValueError) as exc:
            raise ValueError("max_tokens must be an integer.") from exc
        if not (128 <= max_tokens <= 16384):
            raise ValueError("max_tokens must be between 128 and 16384.")

        allow_cross_border = bool(payload.get("allow_cross_border_llm", False))
        redact_pii = True if is_production() else bool(payload.get("redact_pii", True))
        mask_ips = bool(payload.get("mask_ips", False))

        # Blank api_key preserves any previously stored key for this provider.
        incoming_key = payload.get("api_key")
        if isinstance(incoming_key, str) and incoming_key.strip():
            saved_keys[provider] = incoming_key.strip()

        new_saved = {
            "provider": provider,
            "model": model,
            "base_url": base_url,
            "reasoning_effort": effort,
            "max_tokens": max_tokens,
            "allow_cross_border_llm": allow_cross_border,
            "redact_pii": redact_pii,
            "mask_ips": mask_ips,
            "api_keys": saved_keys,
        }
        _write_runtime_file(new_saved)

    return get_public_config()


def clear_api_key(provider: str | None = None) -> dict[str, Any]:
    """Delete the UI-stored API key for the given (or active) provider."""
    with _LOCK:
        saved = _read_runtime_file()
        target = (provider or saved.get("provider") or os.getenv("LLM_PROVIDER", "ollama")).strip().lower()
        saved_keys = saved.get("api_keys") if isinstance(saved.get("api_keys"), dict) else {}
        if target in saved_keys:
            saved_keys.pop(target, None)
            saved["api_keys"] = saved_keys
            _write_runtime_file(saved)
    return get_public_config()


def reset_to_env() -> dict[str, Any]:
    """Remove UI runtime overrides so `.env` defaults apply again."""
    with _LOCK:
        path = _store_path()
        if path.is_file():
            path.unlink()
    return get_public_config()
