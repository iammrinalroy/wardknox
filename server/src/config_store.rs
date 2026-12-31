//! Unified runtime platform configuration store (UI overrides + `.env` fallback).
//!
//! Security & Governance Properties:
//! - Precedence: UI override (`.runtime_platform_config.json`) -> OS env / `.env` -> safe defaults.
//! - Operators can change settings from the Admin Dashboard without backend code edits,
//!   and can reset back to `.env`/env vars anytime.
//! - Raw secrets (DB password, SMTP password, Telegram token, Slack webhook, HMAC secret,
//!   admin API key) are NEVER returned from `public_view()`.
//! - Blank secret inputs on update preserve existing saved values.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const ENC_PREFIX: &str = "enc:v1:";

fn master_key_bytes() -> Option<[u8; 32]> {
    let raw = std::env::var("WARDKNOX_MASTER_KEY").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() == 64 {
        if let Ok(bytes) = hex::decode(trimmed) {
            if let Ok(arr) = bytes.try_into() {
                return Some(arr);
            }
        }
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    Some(arr)
}

pub fn encrypt_secret_if_configured(plain: &str) -> String {
    if plain.is_empty() || plain.starts_with(ENC_PREFIX) {
        return plain.to_string();
    }
    let Some(key_bytes) = master_key_bytes() else {
        return plain.to_string();
    };
    let Ok(unbound) = UnboundKey::new(&AES_256_GCM, &key_bytes) else {
        return plain.to_string();
    };
    let key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    if SystemRandom::new().fill(&mut nonce_bytes).is_err() {
        return plain.to_string();
    }
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plain.as_bytes().to_vec();
    if key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out).is_err() {
        return plain.to_string();
    }
    format!("{ENC_PREFIX}{}:{}", B64.encode(nonce_bytes), B64.encode(in_out))
}

pub fn decrypt_secret_if_encrypted(stored: &str) -> String {
    let Some(rest) = stored.strip_prefix(ENC_PREFIX) else {
        return stored.to_string();
    };
    let Some(key_bytes) = master_key_bytes() else {
        return String::new();
    };
    let Some((nonce_b64, ct_b64)) = rest.split_once(':') else {
        return String::new();
    };
    let (Ok(nonce_vec), Ok(mut ct)) = (B64.decode(nonce_b64), B64.decode(ct_b64)) else {
        return String::new();
    };
    let Ok(nonce_arr): Result<[u8; NONCE_LEN], _> = nonce_vec.try_into() else {
        return String::new();
    };
    let Ok(unbound) = UnboundKey::new(&AES_256_GCM, &key_bytes) else {
        return String::new();
    };
    let key = LessSafeKey::new(unbound);
    let Ok(plain) = key.open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::empty(), &mut ct) else {
        return String::new();
    };
    String::from_utf8(plain.to_vec()).unwrap_or_default()
}

pub fn encryption_enabled() -> bool {
    master_key_bytes().is_some()
}

pub const DEFAULT_ADMIN_PLACEHOLDER: &str = "change-me-strong-random-key";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformConfigOverrides {
    // Database & Infrastructure
    pub database_url: Option<String>,
    pub clickhouse_url: Option<String>,
    pub clickhouse_database: Option<String>,
    pub nats_url: Option<String>,
    pub llm_service_url: Option<String>,
    pub public_url: Option<String>,
    pub cors_origin: Option<String>,
    pub releases_dir: Option<String>,
    pub rules_dir: Option<String>,

    // Security
    pub admin_api_key: Option<String>,
    pub allow_private_webhooks: Option<bool>,

    // Compliance & Data Governance (DPDP / GDPR)
    pub residency_region: Option<String>,
    pub security_log_retention_days: Option<i64>,
    pub personal_data_retention_days: Option<i64>,
    pub grievance_sla_days: Option<i64>,
    pub privacy_notice_version: Option<String>,
    pub dpo_name: Option<String>,
    pub dpo_email: Option<String>,
    pub dpo_phone: Option<String>,
    pub allow_cross_border_llm: Option<bool>,
    pub alert_redact_pii: Option<bool>,

    // Automated AI Investigation (read-only allowlist, no hard token ceiling)
    pub auto_investigate_enabled: Option<bool>,
    pub auto_investigate_min_severity: Option<String>,
    pub max_investigation_rounds: Option<u32>,

    // Alert Channels
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: Option<String>,
    pub smtp_from_name: Option<String>,
    pub smtp_starttls: Option<bool>,
    pub telegram_bot_token: Option<String>,
    pub telegram_default_chat_id: Option<String>,
    pub whatsapp_provider: Option<String>,
    pub whatsapp_phone_number_id: Option<String>,
    pub whatsapp_access_token: Option<String>,
    pub twilio_account_sid: Option<String>,
    pub twilio_auth_token: Option<String>,
    pub twilio_whatsapp_from: Option<String>,
    pub slack_default_webhook_url: Option<String>,
    pub webhook_signing_secret: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlatformConfig {
    pub database_url: String,
    pub clickhouse_url: String,
    pub clickhouse_database: String,
    pub nats_url: String,
    pub llm_service_url: String,
    pub public_url: String,
    pub cors_origin: String,
    pub releases_dir: String,
    pub rules_dir: String,

    pub admin_api_key: String,
    pub allow_private_webhooks: bool,

    pub residency_region: String,
    pub security_log_retention_days: i64,
    pub personal_data_retention_days: i64,
    pub grievance_sla_days: i64,
    pub privacy_notice_version: String,
    pub dpo_name: String,
    pub dpo_email: String,
    pub dpo_phone: String,
    pub allow_cross_border_llm: bool,
    pub alert_redact_pii: bool,

    pub auto_investigate_enabled: bool,
    pub auto_investigate_min_severity: String,
    pub max_investigation_rounds: u32,

    pub smtp_host: Option<String>,
    pub smtp_port: u16,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: String,
    pub smtp_from_name: String,
    pub smtp_starttls: bool,
    pub telegram_bot_token: Option<String>,
    pub telegram_default_chat_id: Option<String>,
    pub whatsapp_provider: String,
    pub whatsapp_phone_number_id: Option<String>,
    pub whatsapp_access_token: Option<String>,
    pub twilio_account_sid: Option<String>,
    pub twilio_auth_token: Option<String>,
    pub twilio_whatsapp_from: Option<String>,
    pub slack_default_webhook_url: Option<String>,
    pub webhook_signing_secret: String,

    pub source: String,
}

pub fn store_path() -> PathBuf {
    if let Ok(custom) = std::env::var("WARDKNOX_RUNTIME_CONFIG_PATH") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(".runtime_platform_config.json")
}

/// Lightweight `.env` loader (never overrides already-set OS environment variables).
pub fn load_dotenv_if_present() {
    for candidate in [".env", "../.env"] {
        let p = Path::new(candidate);
        if !p.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(p) else {
            continue;
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() && std::env::var_os(key).is_none() {
                std::env::set_var(key, val);
            }
        }
        break;
    }
}

pub fn read_overrides() -> PlatformConfigOverrides {
    let p = store_path();
    let Ok(text) = fs::read_to_string(&p) else {
        return PlatformConfigOverrides::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn write_overrides(overrides: &PlatformConfigOverrides) -> anyhow::Result<()> {
    let p = store_path();
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let tmp = p.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(overrides)?;
    fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &p)?;
    Ok(())
}

pub fn reset_overrides() -> anyhow::Result<()> {
    let p = store_path();
    if p.is_file() {
        fs::remove_file(p)?;
    }
    Ok(())
}

fn env_opt(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    std::env::var(key)
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(default)
}

pub fn load_effective_config() -> PlatformConfig {
    let ov = read_overrides();
    let has_ui = store_path().is_file();

    let log_days = ov
        .security_log_retention_days
        .or_else(|| {
            std::env::var("DATA_RETENTION_SECURITY_LOGS_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(365)
        .max(365);

    let pii_days = ov
        .personal_data_retention_days
        .or_else(|| {
            std::env::var("PERSONAL_DATA_RETENTION_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(90)
        .max(7);

    let grievance_days = ov
        .grievance_sla_days
        .or_else(|| {
            std::env::var("GRIEVANCE_SLA_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(30)
        .clamp(1, 90);

    PlatformConfig {
        database_url: ov
            .database_url
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("DATABASE_URL"))
            .unwrap_or_else(|| "postgres://wardknox:wardknox@localhost:5432/wardknox".into()),
        clickhouse_url: ov
            .clickhouse_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("CLICKHOUSE_URL"))
            .unwrap_or_else(|| "http://localhost:8123".into()),
        clickhouse_database: ov
            .clickhouse_database
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("CLICKHOUSE_DATABASE"))
            .unwrap_or_else(|| "wardknox".into()),
        nats_url: ov
            .nats_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("NATS_URL"))
            .unwrap_or_else(|| "nats://localhost:4222".into()),
        llm_service_url: ov
            .llm_service_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("LLM_SERVICE_URL"))
            .unwrap_or_else(|| "http://localhost:8090".into()),
        public_url: ov
            .public_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("WARDKNOX_PUBLIC_URL"))
            .unwrap_or_else(|| "http://localhost:8080".into()),
        cors_origin: ov
            .cors_origin
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("WARDKNOX_CORS_ORIGIN"))
            .unwrap_or_else(|| "http://localhost:3000".into()),
        releases_dir: ov
            .releases_dir
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("WARDKNOX_RELEASES_DIR"))
            .unwrap_or_else(|| "releases".into()),
        rules_dir: ov
            .rules_dir
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("WARDKNOX_RULES_DIR"))
            .unwrap_or_else(|| "rules-content".into()),

        admin_api_key: ov
            .admin_api_key
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("WARDKNOX_ADMIN_API_KEY"))
            .unwrap_or_default(),
        allow_private_webhooks: ov
            .allow_private_webhooks
            .unwrap_or_else(|| env_bool("ALLOW_PRIVATE_WEBHOOKS", false)),

        residency_region: ov
            .residency_region
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("DATA_RESIDENCY_REGION"))
            .unwrap_or_else(|| "IN".into()),
        security_log_retention_days: log_days,
        personal_data_retention_days: pii_days,
        grievance_sla_days: grievance_days,
        privacy_notice_version: ov
            .privacy_notice_version
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("PRIVACY_NOTICE_VERSION"))
            .unwrap_or_else(|| "v1.0-2026".into()),
        dpo_name: ov
            .dpo_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("DPO_NAME"))
            .unwrap_or_else(|| "Data Protection Officer".into()),
        dpo_email: ov
            .dpo_email
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("DPO_EMAIL"))
            .unwrap_or_else(|| "dpo@company.example".into()),
        dpo_phone: ov
            .dpo_phone
            .or_else(|| std::env::var("DPO_PHONE").ok())
            .unwrap_or_default(),
        allow_cross_border_llm: ov
            .allow_cross_border_llm
            .unwrap_or_else(|| env_bool("ALLOW_CROSS_BORDER_LLM", false)),
        alert_redact_pii: ov
            .alert_redact_pii
            .unwrap_or_else(|| env_bool("ALERT_REDACT_PII", true)),

        auto_investigate_enabled: ov
            .auto_investigate_enabled
            .unwrap_or_else(|| env_bool("AUTO_INVESTIGATE_ENABLED", true)),
        auto_investigate_min_severity: ov
            .auto_investigate_min_severity
            .filter(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "info" | "low" | "medium" | "high" | "critical"))
            .map(|s| s.trim().to_ascii_lowercase())
            .or_else(|| env_opt("AUTO_INVESTIGATE_MIN_SEVERITY").map(|s| s.to_ascii_lowercase()))
            .unwrap_or_else(|| "high".into()),
        max_investigation_rounds: ov
            .max_investigation_rounds
            .or_else(|| std::env::var("MAX_INVESTIGATION_ROUNDS").ok().and_then(|v| v.parse().ok()))
            .unwrap_or(12)
            .clamp(1, 50),

        smtp_host: ov
            .smtp_host
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("SMTP_HOST")),
        smtp_port: ov
            .smtp_port
            .or_else(|| std::env::var("SMTP_PORT").ok().and_then(|v| v.parse().ok()))
            .unwrap_or(587),
        smtp_username: ov
            .smtp_username
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("SMTP_USERNAME")),
        smtp_password: ov
            .smtp_password
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("SMTP_PASSWORD")),
        smtp_from: ov
            .smtp_from
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("SMTP_FROM"))
            .unwrap_or_else(|| "alerts@wardknox.local".into()),
        smtp_from_name: ov
            .smtp_from_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("SMTP_FROM_NAME"))
            .unwrap_or_else(|| "Wardknox Security".into()),
        smtp_starttls: ov
            .smtp_starttls
            .unwrap_or_else(|| env_bool("SMTP_STARTTLS", true)),
        telegram_bot_token: ov
            .telegram_bot_token
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("TELEGRAM_BOT_TOKEN")),
        telegram_default_chat_id: ov
            .telegram_default_chat_id
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("TELEGRAM_DEFAULT_CHAT_ID")),
        whatsapp_provider: ov
            .whatsapp_provider
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("WHATSAPP_PROVIDER"))
            .unwrap_or_else(|| "meta".into())
            .to_ascii_lowercase(),
        whatsapp_phone_number_id: ov
            .whatsapp_phone_number_id
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("WHATSAPP_PHONE_NUMBER_ID")),
        whatsapp_access_token: ov
            .whatsapp_access_token
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("WHATSAPP_ACCESS_TOKEN")),
        twilio_account_sid: ov
            .twilio_account_sid
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("TWILIO_ACCOUNT_SID")),
        twilio_auth_token: ov
            .twilio_auth_token
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("TWILIO_AUTH_TOKEN")),
        twilio_whatsapp_from: ov
            .twilio_whatsapp_from
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_opt("TWILIO_WHATSAPP_FROM")),
        slack_default_webhook_url: ov
            .slack_default_webhook_url
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("SLACK_DEFAULT_WEBHOOK_URL")),
        webhook_signing_secret: ov
            .webhook_signing_secret
            .filter(|s| !s.trim().is_empty())
            .map(|s| decrypt_secret_if_encrypted(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| env_opt("WEBHOOK_SIGNING_SECRET"))
            .unwrap_or_else(|| "dev-secret".into()),

        source: if has_ui { "ui".into() } else { "env".into() },
    }
}

pub fn mask_secret(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if t.len() <= 8 {
        return Some("••••••••".into());
    }
    let tail = &t[t.len() - 4..];
    Some(format!("••••{tail}"))
}

pub fn mask_db_url(raw: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(raw) else {
        return "postgres://••••".into();
    };
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("REDACTED"));
    }
    parsed.to_string().replace(":REDACTED@", ":••••@")
}

pub fn staged_binaries_info(releases_dir: &str) -> Vec<serde_json::Value> {
    let artifacts = [
        ("wardknox-agent-windows-amd64.exe", "windows/amd64"),
        ("wardknox-agent-linux-amd64", "linux/amd64"),
        ("wardknox-agent-linux-arm64", "linux/arm64"),
    ];
    artifacts
        .iter()
        .map(|(name, target)| {
            let mut path = PathBuf::from(releases_dir).join(name);
            if !path.is_file() {
                if *name == "wardknox-agent-windows-amd64.exe" {
                    let fb = PathBuf::from("target/release/wardknox-agent.exe");
                    if fb.is_file() {
                        path = fb;
                    }
                } else if *name == "wardknox-agent-linux-amd64" && cfg!(target_os = "linux") {
                    let fb = PathBuf::from("target/release/wardknox-agent");
                    if fb.is_file() {
                        path = fb;
                    }
                }
            }
            if let Ok(bytes) = fs::read(&path) {
                let sha = hex::encode(Sha256::digest(&bytes));
                serde_json::json!({
                    "name": name,
                    "target": target,
                    "staged": true,
                    "size_bytes": bytes.len(),
                    "sha256": sha,
                })
            } else {
                serde_json::json!({
                    "name": name,
                    "target": target,
                    "staged": false,
                    "size_bytes": 0,
                    "sha256": serde_json::Value::Null,
                })
            }
        })
        .collect()
}

pub fn public_view(cfg: &PlatformConfig, verify_pubkey_hex: &str, is_production: bool) -> serde_json::Value {
    let ov = read_overrides();
    let admin_configured = !cfg.admin_api_key.is_empty() && cfg.admin_api_key != DEFAULT_ADMIN_PLACEHOLDER;
    serde_json::json!({
        "source": cfg.source,
        "is_production": is_production,
        "verify_pubkey_hex": verify_pubkey_hex,
        "database_url_preview": mask_db_url(&cfg.database_url),
        "database_url_source": if ov.database_url.is_some() { "ui" } else { "env" },
        "clickhouse_url": cfg.clickhouse_url,
        "clickhouse_database": cfg.clickhouse_database,
        "nats_url": cfg.nats_url,
        "llm_service_url": cfg.llm_service_url,
        "public_url": cfg.public_url,
        "cors_origin": cfg.cors_origin,
        "releases_dir": cfg.releases_dir,
        "rules_dir": cfg.rules_dir,
        "staged_binaries": staged_binaries_info(&cfg.releases_dir),

        "admin_api_key_configured": admin_configured,
        "admin_api_key_preview": mask_secret(&cfg.admin_api_key),
        "allow_private_webhooks": cfg.allow_private_webhooks,

        "residency_region": cfg.residency_region,
        "security_log_retention_days": cfg.security_log_retention_days,
        "personal_data_retention_days": cfg.personal_data_retention_days,
        "grievance_sla_days": cfg.grievance_sla_days,
        "privacy_notice_version": cfg.privacy_notice_version,
        "dpo_name": cfg.dpo_name,
        "dpo_email": cfg.dpo_email,
        "dpo_phone": cfg.dpo_phone,
        "allow_cross_border_llm": cfg.allow_cross_border_llm,
        "alert_redact_pii": cfg.alert_redact_pii,
        "auto_investigate_enabled": cfg.auto_investigate_enabled,
        "auto_investigate_min_severity": cfg.auto_investigate_min_severity,
        "max_investigation_rounds": cfg.max_investigation_rounds,

        "smtp_host": cfg.smtp_host.clone().unwrap_or_default(),
        "smtp_port": cfg.smtp_port,
        "smtp_username": cfg.smtp_username.clone().unwrap_or_default(),
        "smtp_password_configured": cfg.smtp_password.is_some(),
        "smtp_password_preview": cfg.smtp_password.as_deref().and_then(mask_secret),
        "smtp_from": cfg.smtp_from,
        "smtp_from_name": cfg.smtp_from_name,
        "smtp_starttls": cfg.smtp_starttls,
        "telegram_bot_token_configured": cfg.telegram_bot_token.is_some(),
        "telegram_bot_token_preview": cfg.telegram_bot_token.as_deref().and_then(mask_secret),
        "telegram_default_chat_id": cfg.telegram_default_chat_id.clone().unwrap_or_default(),
        "whatsapp_provider": cfg.whatsapp_provider,
        "whatsapp_phone_number_id": cfg.whatsapp_phone_number_id.clone().unwrap_or_default(),
        "whatsapp_access_token_configured": cfg.whatsapp_access_token.is_some(),
        "whatsapp_access_token_preview": cfg.whatsapp_access_token.as_deref().and_then(mask_secret),
        "twilio_account_sid": cfg.twilio_account_sid.clone().unwrap_or_default(),
        "twilio_auth_token_configured": cfg.twilio_auth_token.is_some(),
        "twilio_auth_token_preview": cfg.twilio_auth_token.as_deref().and_then(mask_secret),
        "twilio_whatsapp_from": cfg.twilio_whatsapp_from.clone().unwrap_or_default(),
        "secrets_encrypted_at_rest": encryption_enabled(),
        "slack_webhook_configured": cfg.slack_default_webhook_url.is_some(),
        "slack_webhook_preview": cfg.slack_default_webhook_url.as_deref().and_then(mask_secret),
        "webhook_signing_secret_configured": !cfg.webhook_signing_secret.is_empty() && cfg.webhook_signing_secret != "dev-secret",
        "webhook_signing_secret_preview": mask_secret(&cfg.webhook_signing_secret),
    })
}

pub fn merge_and_save(patch: PlatformConfigOverrides, current_db_url: &str) -> anyhow::Result<(PlatformConfig, Vec<String>)> {
    let mut ov = read_overrides();
    let mut restart_required = Vec::new();

    if let Some(url) = patch.database_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
            anyhow::bail!("database_url must start with postgres:// or postgresql://");
        }
        if url != current_db_url {
            restart_required.push("database_url".into());
        }
        ov.database_url = Some(encrypt_secret_if_configured(&url));
    }
    if let Some(v) = patch.clickhouse_url { ov.clickhouse_url = Some(v.trim().to_string()); }
    if let Some(v) = patch.clickhouse_database { ov.clickhouse_database = Some(v.trim().to_string()); }
    if let Some(v) = patch.nats_url { ov.nats_url = Some(v.trim().to_string()); }
    if let Some(v) = patch.llm_service_url { ov.llm_service_url = Some(v.trim().to_string()); }
    if let Some(v) = patch.public_url { ov.public_url = Some(v.trim().to_string()); }
    if let Some(v) = patch.cors_origin {
        if ov.cors_origin.as_deref() != Some(v.trim()) {
            restart_required.push("cors_origin".into());
        }
        ov.cors_origin = Some(v.trim().to_string());
    }
    if let Some(v) = patch.releases_dir { ov.releases_dir = Some(v.trim().to_string()); }
    if let Some(v) = patch.rules_dir { ov.rules_dir = Some(v.trim().to_string()); }

    // Secret fields: blank preserves existing saved secret; encrypted with AES-256-GCM when WARDKNOX_MASTER_KEY is set
    if let Some(v) = patch.admin_api_key.filter(|s| !s.trim().is_empty()) {
        ov.admin_api_key = Some(encrypt_secret_if_configured(v.trim()));
    }
    if let Some(v) = patch.allow_private_webhooks { ov.allow_private_webhooks = Some(v); }

    if let Some(v) = patch.residency_region { ov.residency_region = Some(v.trim().to_string()); }
    if let Some(v) = patch.security_log_retention_days { ov.security_log_retention_days = Some(v.max(365)); }
    if let Some(v) = patch.personal_data_retention_days { ov.personal_data_retention_days = Some(v.max(7)); }
    if let Some(v) = patch.grievance_sla_days { ov.grievance_sla_days = Some(v.clamp(1, 90)); }
    if let Some(v) = patch.privacy_notice_version { ov.privacy_notice_version = Some(v.trim().to_string()); }
    if let Some(v) = patch.dpo_name { ov.dpo_name = Some(v.trim().to_string()); }
    if let Some(v) = patch.dpo_email { ov.dpo_email = Some(v.trim().to_string()); }
    if let Some(v) = patch.dpo_phone { ov.dpo_phone = Some(v.trim().to_string()); }
    if let Some(v) = patch.allow_cross_border_llm { ov.allow_cross_border_llm = Some(v); }
    if let Some(v) = patch.alert_redact_pii { ov.alert_redact_pii = Some(v); }
    if let Some(v) = patch.auto_investigate_enabled { ov.auto_investigate_enabled = Some(v); }
    if let Some(v) = patch.auto_investigate_min_severity {
        let s = v.trim().to_ascii_lowercase();
        if matches!(s.as_str(), "info" | "low" | "medium" | "high" | "critical") {
            ov.auto_investigate_min_severity = Some(s);
        }
    }
    if let Some(v) = patch.max_investigation_rounds {
        ov.max_investigation_rounds = Some(v.clamp(1, 50));
    }

    if let Some(v) = patch.smtp_host { ov.smtp_host = Some(v.trim().to_string()); }
    if let Some(v) = patch.smtp_port { ov.smtp_port = Some(v); }
    if let Some(v) = patch.smtp_username { ov.smtp_username = Some(v.trim().to_string()); }
    if let Some(v) = patch.smtp_password.filter(|s| !s.trim().is_empty()) {
        ov.smtp_password = Some(encrypt_secret_if_configured(&v));
    }
    if let Some(v) = patch.smtp_from { ov.smtp_from = Some(v.trim().to_string()); }
    if let Some(v) = patch.smtp_from_name { ov.smtp_from_name = Some(v.trim().to_string()); }
    if let Some(v) = patch.smtp_starttls { ov.smtp_starttls = Some(v); }
    if let Some(v) = patch.telegram_bot_token.filter(|s| !s.trim().is_empty()) {
        ov.telegram_bot_token = Some(encrypt_secret_if_configured(v.trim()));
    }
    if let Some(v) = patch.telegram_default_chat_id { ov.telegram_default_chat_id = Some(v.trim().to_string()); }
    if let Some(v) = patch.whatsapp_provider.filter(|s| !s.trim().is_empty()) {
        let p = v.trim().to_ascii_lowercase();
        if p == "meta" || p == "twilio" {
            ov.whatsapp_provider = Some(p);
        }
    }
    if let Some(v) = patch.whatsapp_phone_number_id { ov.whatsapp_phone_number_id = Some(v.trim().to_string()); }
    if let Some(v) = patch.whatsapp_access_token.filter(|s| !s.trim().is_empty()) {
        ov.whatsapp_access_token = Some(encrypt_secret_if_configured(v.trim()));
    }
    if let Some(v) = patch.twilio_account_sid { ov.twilio_account_sid = Some(v.trim().to_string()); }
    if let Some(v) = patch.twilio_auth_token.filter(|s| !s.trim().is_empty()) {
        ov.twilio_auth_token = Some(encrypt_secret_if_configured(v.trim()));
    }
    if let Some(v) = patch.twilio_whatsapp_from { ov.twilio_whatsapp_from = Some(v.trim().to_string()); }
    if let Some(v) = patch.slack_default_webhook_url.filter(|s| !s.trim().is_empty()) {
        ov.slack_default_webhook_url = Some(encrypt_secret_if_configured(v.trim()));
    }
    if let Some(v) = patch.webhook_signing_secret.filter(|s| !s.trim().is_empty()) {
        ov.webhook_signing_secret = Some(encrypt_secret_if_configured(v.trim()));
    }

    write_overrides(&ov)?;
    Ok((load_effective_config(), restart_required))
}

pub fn clear_secret(field: &str) -> anyhow::Result<PlatformConfig> {
    let mut ov = read_overrides();
    match field {
        "admin_api_key" => ov.admin_api_key = None,
        "smtp_password" => ov.smtp_password = None,
        "telegram_bot_token" => ov.telegram_bot_token = None,
        "whatsapp_access_token" => ov.whatsapp_access_token = None,
        "twilio_auth_token" => ov.twilio_auth_token = None,
        "slack_default_webhook_url" => ov.slack_default_webhook_url = None,
        "webhook_signing_secret" => ov.webhook_signing_secret = None,
        "database_url" => ov.database_url = None,
        other => anyhow::bail!("unknown secret field '{other}'"),
    }
    write_overrides(&ov)?;
    Ok(load_effective_config())
}
