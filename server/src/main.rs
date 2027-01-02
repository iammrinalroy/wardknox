#![recursion_limit = "256"]
//! Wardknox Control Plane (`axum` + PostgreSQL + ClickHouse + LLM Analyst + Alert Dispatcher).
//!
//! Security & Compliance Alignment:
//! - India DPDP Act 2023 & DPDP Rules 2025 (Rule 6 safeguards, Rule 7 72h DPBI breach
//!   reporting, Rule 8 >= 365d log retention, Sec. 6 consent, Sec. 11-14 DSR & grievance).
//! - India CERT-In Directions 2022 (6-hour cybersecurity incident reporting tracker).
//! - Global standards: GDPR (Art. 5, 7, 15-20, 30, 32-34), ISO/IEC 27001:2022 / 27701,
//!   SOC 2 Type II, OWASP API Security (auth, SSRF, CORS, security headers).

mod alerts;
mod config_store;
mod rules_mgmt;
mod users_auth;

use agent_core::{
    redact_sensitive_with_count, HealthSnapshot, SecurityEvent, SignedCommand, SignedCommandType,
};
use alerts::{dispatch_to_contacts, validate_webhook_url_async, AlertConfig, AlertPayload, AlertTarget};
use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use uuid::Uuid;

const DEFAULT_TENANT: &str = "00000000-0000-0000-0000-000000000001";
const DEV_SIGNING_KEY_HEX: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const DEFAULT_ADMIN_PLACEHOLDER: &str = "change-me-strong-random-key";

#[derive(Clone)]
struct ComplianceConfig {
    residency_region: String,
    security_log_retention_days: i64,
    personal_data_retention_days: i64,
    allow_cross_border_llm: bool,
    privacy_notice_version: String,
    dpo_name: String,
    dpo_email: String,
    dpo_phone: String,
    grievance_sla_days: i64,
}

impl ComplianceConfig {
    #[allow(dead_code)]
    fn from_env() -> Self {
        let log_days = std::env::var("DATA_RETENTION_SECURITY_LOGS_DAYS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(365)
            .max(365); // DPDP Rules 2025 Rule 8 minimum 1-year log retention
        let pii_days = std::env::var("PERSONAL_DATA_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(90)
            .max(7);
        let grievance_days = std::env::var("GRIEVANCE_SLA_DAYS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(30)
            .clamp(1, 90); // DPDP Rule 14(3) hard ceiling is 90 days

        Self {
            residency_region: std::env::var("DATA_RESIDENCY_REGION").unwrap_or_else(|_| "IN".into()),
            security_log_retention_days: log_days,
            personal_data_retention_days: pii_days,
            allow_cross_border_llm: std::env::var("ALLOW_CROSS_BORDER_LLM")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            privacy_notice_version: std::env::var("PRIVACY_NOTICE_VERSION")
                .unwrap_or_else(|_| "v1.0-2026".into()),
            dpo_name: std::env::var("DPO_NAME")
                .unwrap_or_else(|_| "Data Protection Officer".into()),
            dpo_email: std::env::var("DPO_EMAIL")
                .unwrap_or_else(|_| "dpo@company.example".into()),
            dpo_phone: std::env::var("DPO_PHONE").unwrap_or_default(),
            grievance_sla_days: grievance_days,
        }
    }
}

#[derive(Clone)]
struct RuntimeValues {
    llm_url: String,
    clickhouse_url: String,
    clickhouse_database: String,
    auto_investigate_enabled: bool,
    auto_investigate_min_severity: String,
    max_investigation_rounds: u32,
    alert_cfg: AlertConfig,
    compliance_cfg: ComplianceConfig,
    admin_api_key: String,
}

impl RuntimeValues {
    fn from_platform_cfg(cfg: &config_store::PlatformConfig) -> Self {
        Self {
            llm_url: cfg.llm_service_url.clone(),
            clickhouse_url: cfg.clickhouse_url.clone(),
            clickhouse_database: cfg.clickhouse_database.clone(),
            auto_investigate_enabled: cfg.auto_investigate_enabled,
            auto_investigate_min_severity: cfg.auto_investigate_min_severity.clone(),
            max_investigation_rounds: cfg.max_investigation_rounds,
            alert_cfg: AlertConfig {
                smtp_host: cfg.smtp_host.clone(),
                smtp_port: cfg.smtp_port,
                smtp_username: cfg.smtp_username.clone(),
                smtp_password: cfg.smtp_password.clone(),
                smtp_from: cfg.smtp_from.clone(),
                smtp_from_name: cfg.smtp_from_name.clone(),
                telegram_bot_token: cfg.telegram_bot_token.clone(),
                whatsapp_provider: cfg.whatsapp_provider.clone(),
                whatsapp_phone_number_id: cfg.whatsapp_phone_number_id.clone(),
                whatsapp_access_token: cfg.whatsapp_access_token.clone(),
                twilio_account_sid: cfg.twilio_account_sid.clone(),
                twilio_auth_token: cfg.twilio_auth_token.clone(),
                twilio_whatsapp_from: cfg.twilio_whatsapp_from.clone(),
                webhook_signing_secret: cfg.webhook_signing_secret.clone(),
                redact_pii: cfg.alert_redact_pii,
                allow_private_webhooks: cfg.allow_private_webhooks,
            },
            compliance_cfg: ComplianceConfig {
                residency_region: cfg.residency_region.clone(),
                security_log_retention_days: cfg.security_log_retention_days,
                personal_data_retention_days: cfg.personal_data_retention_days,
                allow_cross_border_llm: cfg.allow_cross_border_llm,
                privacy_notice_version: cfg.privacy_notice_version.clone(),
                dpo_name: cfg.dpo_name.clone(),
                dpo_email: cfg.dpo_email.clone(),
                dpo_phone: cfg.dpo_phone.clone(),
                grievance_sla_days: cfg.grievance_sla_days,
            },
            admin_api_key: cfg.admin_api_key.clone(),
        }
    }
}

/// Lightweight in-memory sliding-window rate limiter for auth, enrollment, and ingest endpoints.
#[derive(Default)]
struct RateLimiter {
    buckets: Mutex<HashMap<String, VecDeque<std::time::Instant>>>,
}

impl RateLimiter {
    fn check(&self, key: &str, max_requests: usize, window_secs: u64) -> bool {
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(window_secs);
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        if map.len() > 4096 {
            map.retain(|_, q| {
                while let Some(front) = q.front() {
                    if now.duration_since(*front) > window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }
        let q = map.entry(key.to_string()).or_default();
        while let Some(front) = q.front() {
            if now.duration_since(*front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= max_requests {
            return false;
        }
        q.push_back(now);
        true
    }
}

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    http: Client,
    signing_key: Arc<SigningKey>,
    verify_pubkey_hex: String,
    runtime: Arc<std::sync::RwLock<RuntimeValues>>,
    rate_limiter: Arc<RateLimiter>,
    is_production: bool,
}

impl AppState {
    #[allow(dead_code)]
    fn runtime(&self) -> RuntimeValues {
        self.runtime.read().unwrap().clone()
    }
    fn llm_url(&self) -> String {
        self.runtime.read().unwrap().llm_url.clone()
    }
    fn clickhouse_cfg(&self) -> (String, String) {
        let g = self.runtime.read().unwrap();
        (g.clickhouse_url.clone(), g.clickhouse_database.clone())
    }
    fn investigation_cfg(&self) -> (bool, String, u32) {
        let g = self.runtime.read().unwrap();
        (
            g.auto_investigate_enabled,
            g.auto_investigate_min_severity.clone(),
            g.max_investigation_rounds,
        )
    }
    fn alert_cfg(&self) -> AlertConfig {
        self.runtime.read().unwrap().alert_cfg.clone()
    }
    fn compliance_cfg(&self) -> ComplianceConfig {
        self.runtime.read().unwrap().compliance_cfg.clone()
    }
    fn admin_api_key(&self) -> String {
        self.runtime.read().unwrap().admin_api_key.clone()
    }
    fn apply_runtime_config(&self, cfg: &config_store::PlatformConfig) {
        let mut guard = self.runtime.write().unwrap();
        *guard = RuntimeValues::from_platform_cfg(cfg);
    }
}

fn hash_str(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// Constant-time string comparison to reduce timing side-channel leakage on API tokens.
fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_bearer_or_key(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            return Some(tok.trim().to_string());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn require_operator_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let admin_key = state.admin_api_key();
    if admin_key.is_empty() && !state.is_production {
        return Ok(());
    }
    match extract_bearer_or_key(headers) {
        Some(tok) if !admin_key.is_empty() && ct_eq(&tok, &admin_key) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "operator authentication required" })),
        )
            .into_response()),
    }
}

async fn require_agent_auth(
    state: &AppState,
    agent_id: &str,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let Some(token) = extract_bearer_or_key(headers) else {
        if !state.is_production {
            return Ok(());
        }
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "agent bearer token required" })),
        )
            .into_response());
    };
    let stored_hash: Option<String> =
        sqlx::query_scalar("SELECT api_token_hash FROM agents WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    match stored_hash {
        Some(expected) if ct_eq(&hash_str(&token), &expected) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid agent credentials" })),
        )
            .into_response()),
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    resp
}

async fn append_audit(pool: &PgPool, actor: &str, action: &str, target: &str, detail: &str) {
    let Ok(mut tx) = pool.begin().await else {
        tracing::error!("append_audit failed to begin transaction");
        return;
    };
    // Serialize hash-chain appends across concurrent requests so prev_hash never forks.
    if let Err(err) = sqlx::query("SELECT pg_advisory_xact_lock(728341)")
        .execute(&mut *tx)
        .await
    {
        tracing::error!("append_audit advisory lock failed: {err}");
        return;
    }
    let prev: String =
        sqlx::query_scalar("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "GENESIS".into());
    let (safe_detail, _) = redact_sensitive_with_count(detail);
    let entry_hash = hash_str(&format!("{prev}|{actor}|{action}|{target}|{safe_detail}"));
    if let Err(err) = sqlx::query(
        "INSERT INTO audit_log (actor, action, target, detail, prev_hash, entry_hash) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(safe_detail)
    .bind(prev)
    .bind(entry_hash)
    .execute(&mut *tx)
    .await
    {
        tracing::error!("append_audit insert failed: {err}");
        return;
    }
    let _ = tx.commit().await;
}

fn build_cors_layer(is_production: bool) -> CorsLayer {
    let raw = std::env::var("WARDKNOX_CORS_ORIGIN").unwrap_or_default();
    let origins: Vec<HeaderValue> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| HeaderValue::from_str(s).ok())
        .collect();

    if !origins.is_empty() {
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(origins))
            .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
            .allow_headers([
                header::CONTENT_TYPE,
                header::AUTHORIZATION,
                header::HeaderName::from_static("x-api-key"),
            ])
    } else if is_production {
        CorsLayer::new()
            .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
            .allow_headers([
                header::CONTENT_TYPE,
                header::AUTHORIZATION,
                header::HeaderName::from_static("x-api-key"),
            ])
    } else {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let is_production = std::env::var("WARDKNOX_ENV")
        .map(|v| v.eq_ignore_ascii_case("production"))
        .unwrap_or(false);

    config_store::load_dotenv_if_present();
    let initial_cfg = config_store::load_effective_config();

    let admin_api_key = initial_cfg.admin_api_key.clone();
    if is_production
        && (admin_api_key.is_empty()
            || admin_api_key == DEFAULT_ADMIN_PLACEHOLDER
            || admin_api_key.len() < 16)
    {
        anyhow::bail!(
            "WARDKNOX_ADMIN_API_KEY must be set to a strong secret (>=16 chars) when WARDKNOX_ENV=production"
        );
    }
    if admin_api_key.is_empty() {
        tracing::warn!(
            "WARDKNOX_ADMIN_API_KEY is unset (development mode only — operator APIs unauthenticated)"
        );
    }

    let seed_hex = std::env::var("WARDKNOX_SIGNING_KEY_HEX")
        .unwrap_or_else(|_| DEV_SIGNING_KEY_HEX.into());
    if is_production && seed_hex == DEV_SIGNING_KEY_HEX {
        anyhow::bail!(
            "Refusing to start in production with the default dev WARDKNOX_SIGNING_KEY_HEX"
        );
    }
    let seed_bytes = hex::decode(&seed_hex)?;
    let seed_arr: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("WARDKNOX_SIGNING_KEY_HEX must be 32 bytes (64 hex chars)"))?;
    let signing_key = SigningKey::from_bytes(&seed_arr);
    let verify_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let database_url = initial_cfg.database_url.clone();
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;

    let _ = sqlx::query("ALTER TABLE contacts ADD COLUMN IF NOT EXISTS whatsapp_number TEXT")
        .execute(&pool)
        .await;
    // Idempotent schema upgrades for LLM token usage tracking & explicit human approval flags
    for stmt in [
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS llm_provider TEXT",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS llm_prompt_tokens INT NOT NULL DEFAULT 0",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS llm_completion_tokens INT NOT NULL DEFAULT 0",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS llm_reasoning_tokens INT NOT NULL DEFAULT 0",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS llm_total_tokens INT NOT NULL DEFAULT 0",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS llm_estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS investigation_status TEXT NOT NULL DEFAULT 'pending'",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS investigation_verdict TEXT",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS investigation_rounds INT NOT NULL DEFAULT 0",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS investigation_report_json JSONB",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS investigation_updated_at TIMESTAMPTZ",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS occurrence_count INT NOT NULL DEFAULT 1",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()",
        "ALTER TABLE signed_commands ADD COLUMN IF NOT EXISTS human_approved BOOLEAN NOT NULL DEFAULT false",
        "CREATE TABLE IF NOT EXISTS llm_usage_events (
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
        )",
        "CREATE INDEX IF NOT EXISTS idx_llm_usage_created ON llm_usage_events(created_at DESC)",
    ] {
        let _ = sqlx::query(stmt).execute(&pool).await;
    }
    rules_mgmt::ensure_schema_and_seed(&pool).await?;
    users_auth::ensure_users_schema(&pool).await?;

    let state = AppState {
        pool,
        http: Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?,
        signing_key: Arc::new(signing_key),
        verify_pubkey_hex,
        runtime: Arc::new(std::sync::RwLock::new(RuntimeValues::from_platform_cfg(&initial_cfg))),
        rate_limiter: Arc::new(RateLimiter::default()),
        is_production,
    };

    let app = Router::new()
        .route("/health", get(health))
        // First-Run Setup, Login (with TOTP 2FA) & User Management CRUD
        .route("/api/v1/auth/status", get(auth_status))
        .route("/api/v1/auth/setup/totp-preview", post(auth_setup_totp_preview))
        .route("/api/v1/auth/setup", post(auth_setup))
        .route("/api/v1/auth/login", post(auth_login))
        .route("/api/v1/users", get(list_users).post(create_user))
        .route(
            "/api/v1/users/:user_id",
            axum::routing::put(update_user).delete(delete_user),
        )
        .route("/api/v1/users/:user_id/password", post(change_user_password))
        .route("/api/v1/users/:user_id/totp/setup", post(setup_user_totp))
        .route("/api/v1/users/:user_id/totp/enable", post(enable_user_totp))
        .route("/api/v1/users/:user_id/totp/disable", post(disable_user_totp))
        .route("/api/v1/overview", get(overview))
        // LLM Token Consumption & Cost Visibility
        .route("/api/v1/llm/usage", get(get_llm_usage))
        // Agents & Telemetry
        .route("/api/v1/agents", get(list_agents))
        .route("/api/v1/agents/:agent_id", delete(delete_agent))
        .route("/api/v1/agents/enroll", post(enroll_agent))
        .route("/api/v1/agents/enrollment-tokens", post(create_enrollment_token))
        .route("/api/v1/agents/:agent_id/heartbeat", post(heartbeat))
        .route("/api/v1/agents/:agent_id/rules", get(agent_fetch_rules))
        .route("/api/v1/agents/:agent_id/events", post(ingest_events))
        .route(
            "/api/v1/agents/:agent_id/commands",
            get(fetch_commands).post(issue_command),
        )
        .route(
            "/api/v1/agents/:agent_id/commands/:command_id/ack",
            post(ack_command),
        )
        // Incidents & Breach Notification (CERT-In 6h + DPBI 72h / GDPR Art. 33)
        .route("/api/v1/incidents", get(list_incidents))
        .route("/api/v1/incidents/:incident_id", get(get_incident))
        .route("/api/v1/incidents/:incident_id/status", post(update_incident_status))
        .route(
            "/api/v1/incidents/:incident_id/investigate",
            post(trigger_incident_investigation),
        )
        .route(
            "/api/v1/incidents/:incident_id/breach-report",
            post(update_breach_report),
        )
        // Alert Contacts & Consent Withdrawal
        .route("/api/v1/contacts", get(list_contacts).post(create_contact))
        .route(
            "/api/v1/contacts/:contact_id",
            axum::routing::put(update_contact).delete(delete_contact),
        )
        .route(
            "/api/v1/contacts/:contact_id/withdraw-consent",
            post(withdraw_contact_consent),
        )
        .route("/api/v1/alerts/test", post(send_test_alert))
        // Detection Rules (full UI CRUD + YAML auto-sync)
        .route("/api/v1/rules", get(list_rules).post(create_rule))
        .route(
            "/api/v1/rules/:rule_id",
            axum::routing::put(update_rule).delete(delete_rule),
        )
        .route("/api/v1/rules/:rule_id/mode", post(update_rule_mode))
        // Audit Chain & Verification
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/audit/verify", get(verify_audit_chain))
        // DPDP Act 2023 & Global Compliance Endpoints
        .route("/api/v1/compliance/status", get(compliance_status))
        .route("/api/v1/compliance/consents", get(list_consents).post(create_consent))
        .route(
            "/api/v1/compliance/consents/:consent_id/withdraw",
            post(withdraw_consent),
        )
        .route("/api/v1/compliance/dsr", get(list_dsr).post(create_dsr))
        .route(
            "/api/v1/compliance/dsr/:request_id/status",
            post(update_dsr_status),
        )
        .route("/api/v1/compliance/dsr/export/:email", get(export_principal_data))
        .route(
            "/api/v1/compliance/grievances",
            get(list_grievances).post(create_grievance),
        )
        .route(
            "/api/v1/compliance/grievances/:ticket_id/status",
            post(update_grievance_status),
        )
        .route("/api/v1/compliance/ropa", get(list_ropa))
        // Admin Platform Configuration (UI-editable, `.env` fallback)
        .route(
            "/api/v1/system/config",
            get(get_system_config).put(update_system_config),
        )
        .route("/api/v1/system/config/test-db", post(test_system_db))
        .route(
            "/api/v1/system/config/secret/:field",
            delete(clear_system_secret),
        )
        .route("/api/v1/system/config/reset", post(reset_system_config))
        // One-line remote agent installers, allowlisted binaries, SHA-256 & rules
        .route("/install/ubuntu.sh", get(serve_ubuntu_installer))
        .route("/install/windows.ps1", get(serve_windows_installer))
        .route("/install/bin/:name", get(serve_agent_binary))
        .route("/install/rules", get(list_install_rules))
        .route("/install/rules/:name", get(serve_install_rule))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers))
        .layer(build_cors_layer(is_production))
        .with_state(state);

    let bind = std::env::var("WARDKNOX_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    tracing::info!("wardknox-server listening on {bind} (production={is_production})");
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "wardknox-server",
        "residency_region": state.compliance_cfg().residency_region,
        "security_log_retention_days": state.compliance_cfg().security_log_retention_days,
        "allow_cross_border_llm": state.compliance_cfg().allow_cross_border_llm,
    }))
}

async fn overview(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let agents = sqlx::query(
        "SELECT agent_id, hostname, os, os_version, arch, status, cpu_percent, memory_percent, disk_percent, uptime_secs, response_mode, kill_switch_active, last_seen_at
         FROM agents ORDER BY last_seen_at DESC LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "agent_id": r.get::<String, _>(0),
            "hostname": r.get::<String, _>(1),
            "os": r.get::<String, _>(2),
            "os_version": r.get::<String, _>(3),
            "arch": r.get::<String, _>(4),
            "status": r.get::<String, _>(5),
            "cpu_percent": r.get::<f32, _>(6),
            "memory_percent": r.get::<f32, _>(7),
            "disk_percent": r.get::<f32, _>(8),
            "uptime_secs": r.get::<i64, _>(9),
            "response_mode": r.get::<String, _>(10),
            "kill_switch_active": r.get::<bool, _>(11),
            "last_seen_at": r.get::<DateTime<Utc>, _>(12),
        })
    })
    .collect::<Vec<_>>();

    let incidents = sqlx::query(
        "SELECT incident_id, agent_id, hostname, platform, rule_id, title, severity, status, evidence_event_ids, COALESCE(llm_summary,''), COALESCE(llm_confidence,0.65), mitre_attack, recommended_actions, needs_human, redacted_fields_count, created_at, COALESCE(llm_provider,''), llm_total_tokens, llm_estimated_cost_usd, COALESCE(investigation_status,'pending'), investigation_verdict, investigation_rounds
         FROM incidents ORDER BY created_at DESC LIMIT 20",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "incident_id": r.get::<String, _>(0),
            "agent_id": r.get::<String, _>(1),
            "hostname": r.get::<String, _>(2),
            "platform": r.get::<String, _>(3),
            "rule_id": r.get::<String, _>(4),
            "title": r.get::<String, _>(5),
            "severity": r.get::<String, _>(6),
            "status": r.get::<String, _>(7),
            "evidence_event_ids": r.get::<serde_json::Value, _>(8),
            "llm_summary": r.get::<String, _>(9),
            "llm_confidence": r.get::<f32, _>(10),
            "mitre_attack": r.get::<serde_json::Value, _>(11),
            "recommended_actions": r.get::<serde_json::Value, _>(12),
            "needs_human": r.get::<bool, _>(13),
            "redacted_fields_count": r.get::<i32, _>(14),
            "created_at": r.get::<DateTime<Utc>, _>(15),
            "llm_provider": r.get::<String, _>(16),
            "llm_total_tokens": r.get::<i32, _>(17),
            "llm_estimated_cost_usd": r.get::<f64, _>(18),
            "investigation_status": r.get::<String, _>(19),
            "investigation_verdict": r.get::<Option<String>, _>(20),
            "investigation_rounds": r.get::<i32, _>(21),
        })
    })
    .collect::<Vec<_>>();

    let contacts = sqlx::query(
        "SELECT id::text, name, role, email, min_severity, enabled, consent_status FROM contacts ORDER BY created_at DESC LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "contact_id": r.get::<String, _>(0),
            "name": r.get::<String, _>(1),
            "role": r.get::<String, _>(2),
            "email": r.get::<Option<String>, _>(3),
            "min_severity": r.get::<String, _>(4),
            "enabled": r.get::<bool, _>(5),
            "consent_status": r.get::<String, _>(6),
        })
    })
    .collect::<Vec<_>>();

    let rules = sqlx::query(
        "SELECT rule_id, title, severity, status, response_level, default_action FROM rules_state ORDER BY rule_id ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "rule_id": r.get::<String, _>(0),
            "title": r.get::<String, _>(1),
            "severity": r.get::<String, _>(2),
            "status": r.get::<String, _>(3),
            "response_level": r.get::<i32, _>(4),
            "default_action": r.get::<String, _>(5),
        })
    })
    .collect::<Vec<_>>();

    let audit = sqlx::query(
        "SELECT id, actor, action, target, detail, prev_hash, entry_hash, created_at FROM audit_log ORDER BY id DESC LIMIT 8",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "id": r.get::<i64, _>(0),
            "actor": r.get::<String, _>(1),
            "action": r.get::<String, _>(2),
            "target": r.get::<String, _>(3),
            "detail": r.get::<String, _>(4),
            "prev_hash": r.get::<String, _>(5),
            "entry_hash": r.get::<String, _>(6),
            "created_at": r.get::<DateTime<Utc>, _>(7),
        })
    })
    .collect::<Vec<_>>();

    let llm_totals = sqlx::query(
        "SELECT COALESCE(SUM(total_tokens), 0)::bigint, COALESCE(SUM(estimated_cost_usd), 0)::double precision, COUNT(*)::bigint
         FROM llm_usage_events",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .map(|r| {
        serde_json::json!({
            "total_tokens": r.get::<i64, _>(0),
            "estimated_cost_usd": r.get::<f64, _>(1),
            "total_calls": r.get::<i64, _>(2),
        })
    })
    .unwrap_or_else(|| serde_json::json!({ "total_tokens": 0, "estimated_cost_usd": 0.0, "total_calls": 0 }));

    Json(serde_json::json!({
        "mode": "live",
        "agents": agents,
        "incidents": incidents,
        "contacts": contacts,
        "rules": rules,
        "audit": audit,
        "llm_usage_summary": llm_totals,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EnrollTokenReq {
    label: String,
}

async fn create_enrollment_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EnrollTokenReq>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let token = format!("sent_enr_{}", Uuid::new_v4().simple());
    let expires_at = Utc::now() + Duration::hours(24);
    let _ = sqlx::query(
        "INSERT INTO enrollment_tokens (token, tenant_id, label, expires_at) VALUES ($1,$2::uuid,$3,$4)",
    )
    .bind(&token)
    .bind(DEFAULT_TENANT)
    .bind(&body.label)
    .bind(expires_at)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "operator",
        "create_enrollment_token",
        &body.label,
        "24h TTL",
    )
    .await;
    Json(serde_json::json!({ "token": token, "expires_at": expires_at })).into_response()
}

#[derive(Deserialize)]
struct EnrollReq {
    enrollment_token: String,
    hostname: String,
    os: String,
    os_version: String,
    arch: String,
    agent_version: String,
}

async fn enroll_agent(State(state): State<AppState>, Json(req): Json<EnrollReq>) -> Response {
    let tok_key = format!("enroll:{}", &req.enrollment_token[..req.enrollment_token.len().min(16)]);
    if !state.rate_limiter.check(&tok_key, 15, 60)
        || !state.rate_limiter.check("enroll:global", 60, 60)
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate limit exceeded; retry later" })),
        )
            .into_response();
    }
    let row = sqlx::query(
        "SELECT tenant_id::text FROM enrollment_tokens WHERE token = $1 AND used_by_agent_id IS NULL AND expires_at > now()",
    )
    .bind(&req.enrollment_token)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some(tok_row) = row else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid or expired enrollment token" })),
        )
            .into_response();
    };
    let tenant_id: String = tok_row.get(0);
    let agent_id = format!("agt_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let agent_api_token = format!("sent_agt_{}", Uuid::new_v4().simple());

    let _ = sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, hostname, os, os_version, arch, agent_version, api_token_hash, residency_region)
         VALUES ($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(&req.hostname)
    .bind(&req.os)
    .bind(&req.os_version)
    .bind(&req.arch)
    .bind(&req.agent_version)
    .bind(hash_str(&agent_api_token))
    .bind(&state.compliance_cfg().residency_region)
    .execute(&state.pool)
    .await;

    let _ = sqlx::query("UPDATE enrollment_tokens SET used_by_agent_id = $1 WHERE token = $2")
        .bind(&agent_id)
        .bind(&req.enrollment_token)
        .execute(&state.pool)
        .await;

    append_audit(
        &state.pool,
        "agent",
        "enroll",
        &agent_id,
        &format!("{} ({})", req.hostname, req.os),
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "agent_api_token": agent_api_token,
            "command_verify_pubkey_hex": state.verify_pubkey_hex,
            "residency_region": state.compliance_cfg().residency_region,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct HeartbeatBody {
    health: HealthSnapshot,
    kill_switch_active: bool,
}

async fn heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(body): Json<HeartbeatBody>,
) -> Response {
    if let Err(resp) = require_agent_auth(&state, &agent_id, &headers).await {
        return resp;
    }
    let _ = sqlx::query(
        "UPDATE agents SET status='online', cpu_percent=$1, memory_percent=$2, disk_percent=$3, uptime_secs=$4, kill_switch_active=$5, last_seen_at=now() WHERE agent_id=$6",
    )
    .bind(body.health.cpu_percent)
    .bind(body.health.memory_percent)
    .bind(body.health.disk_percent)
    .bind(body.health.uptime_secs as i64)
    .bind(body.kill_switch_active)
    .bind(&agent_id)
    .execute(&state.pool)
    .await;

    let rules_version = compute_rules_version(&state.pool).await;
    Json(serde_json::json!({
        "ok": true,
        "server_time": Utc::now(),
        "rules_version": rules_version,
    }))
    .into_response()
}

async fn compute_rules_version(pool: &PgPool) -> String {
    let rows = sqlx::query(
        "SELECT rule_id, status, yaml_content FROM rules_state ORDER BY rule_id ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let mut hasher = Sha256::new();
    for r in rows {
        let id: String = r.get(0);
        let st: String = r.get(1);
        let yaml: String = r.get(2);
        hasher.update(id.as_bytes());
        hasher.update(b"|");
        hasher.update(st.as_bytes());
        hasher.update(b"|");
        hasher.update(yaml.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

async fn agent_fetch_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Response {
    if let Err(resp) = require_agent_auth(&state, &agent_id, &headers).await {
        return resp;
    }
    let version = compute_rules_version(&state.pool).await;
    let rows = sqlx::query(
        "SELECT rule_id, yaml_content FROM rules_state ORDER BY rule_id ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let rules: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "rule_id": r.get::<String, _>(0),
                "yaml_content": r.get::<String, _>(1),
            })
        })
        .collect();
    Json(serde_json::json!({
        "rules_version": version,
        "rules": rules,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EventsBatchBody {
    events: Vec<SecurityEvent>,
}

fn redact_event(mut evt: SecurityEvent) -> (SecurityEvent, usize) {
    let (clean_sum, mut total) = redact_sensitive_with_count(&evt.summary);
    evt.summary = clean_sum;
    for (k, v) in evt.fields.iter_mut() {
        if !matches!(k.as_str(), "rule_id" | "matched_event_id" | "pid" | "personal_data_breach") {
            let (cv, n) = redact_sensitive_with_count(v);
            *v = cv;
            total += n;
        }
    }
    (evt, total)
}

fn is_safe_ch_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

async fn write_events_to_clickhouse(
    http: &Client,
    ch_url: &str,
    ch_db: &str,
    residency_region: &str,
    rows: &[serde_json::Value],
) {
    let base = ch_url.trim().trim_end_matches('/');
    if base.is_empty() || rows.is_empty() || !is_safe_ch_ident(ch_db) {
        return;
    }
    let mut ndjson = String::new();
    for row in rows {
        if let Ok(line) = serde_json::to_string(row) {
            ndjson.push_str(&line);
            ndjson.push('\n');
        }
    }
    if ndjson.is_empty() {
        return;
    }
    let query = format!("INSERT INTO {ch_db}.events FORMAT JSONEachRow");
    let url = format!("{base}/");
    let res = http
        .post(&url)
        .query(&[("query", query)])
        .body(ndjson)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await;
    match res {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            tracing::warn!(
                "ClickHouse ingestion returned HTTP {} for db={ch_db}",
                resp.status()
            );
        }
        Err(err) => {
            tracing::debug!("ClickHouse unavailable ({err}); continuing with PostgreSQL alerting (region={residency_region})");
        }
    }
}

async fn ingest_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(body): Json<EventsBatchBody>,
) -> Response {
    if let Err(resp) = require_agent_auth(&state, &agent_id, &headers).await {
        return resp;
    }
    if !state.rate_limiter.check(&format!("events:{agent_id}"), 120, 60) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "event ingestion rate limit exceeded" })),
        )
            .into_response();
    }
    let mut incidents_created = 0usize;
    let mut total_redacted = 0usize;
    let mut ch_rows: Vec<serde_json::Value> = Vec::new();
    let residency = state.compliance_cfg().residency_region;

    for raw_evt in body.events.into_iter().take(200) {
        let (evt, redacted_count) = redact_event(raw_evt);
        total_redacted += redacted_count;

        let category_str = serde_json::to_value(evt.category)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "log".into());
        ch_rows.push(serde_json::json!({
            "event_id": evt.id,
            "tenant_id": DEFAULT_TENANT,
            "agent_id": agent_id,
            "platform": evt.platform,
            "category": category_str,
            "severity": evt.severity.as_str(),
            "summary": evt.summary,
            "fields_json": serde_json::to_string(&evt.fields).unwrap_or_else(|_| "{}".into()),
            "redacted_fields_count": redacted_count as u32,
            "residency_region": residency,
            "event_time": evt.timestamp.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
        }));

        let is_alert = matches!(evt.category, agent_core::EventCategory::RuleMatch)
            || matches!(
                evt.severity,
                agent_core::Severity::High | agent_core::Severity::Critical
            );
        if !is_alert {
            continue;
        }

        let rule_id = evt.field("rule_id").unwrap_or("sensor_alert").to_string();
        let evidence_ids = serde_json::json!([evt.id]);

        // Smart deduplication & grouping:
        // 1. Exact same event_id already recorded -> network retry, ignore completely.
        // 2. Same open/investigating (agent_id, rule_id, title) -> bump occurrence_count &
        //    last_seen_at on the existing incident instead of spamming UI, LLM, or emails.
        let existing_same_evt: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM incidents
                WHERE agent_id = $1 AND evidence_event_ids @> $2::jsonb
            )",
        )
        .bind(&agent_id)
        .bind(&evidence_ids)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(false);
        if existing_same_evt {
            tracing::debug!("ignoring retried event_id={} on {agent_id}", evt.id);
            continue;
        }

        // Group repeating open/investigating alerts smartly.
        // Normalize fluctuating numbers (CPU%/MB, PIDs, ephemeral IPs) so repeated events
        // collapse onto ONE incident instead of spawning duplicate LLM investigations.
        let group_title_pattern: String = if rule_id == "resource-exhaustion-anomaly" {
            if let Some(proc_name) = evt.field("process_name").filter(|s| !s.is_empty()) {
                format!("Runaway process '{proc_name}'%")
            } else if evt.summary.starts_with("Sustained high system CPU") {
                "Sustained high system CPU%".into()
            } else if evt.summary.starts_with("Sustained high system memory") {
                "Sustained high system memory%".into()
            } else {
                evt.summary.clone()
            }
        } else if evt.summary.starts_with("eBPF privilege escalation attempt: ") {
            if let Some(proc_name) = evt.field("process_name").filter(|s| !s.is_empty()) {
                format!("eBPF privilege escalation attempt: {proc_name} (pid=%")
            } else {
                "eBPF privilege escalation attempt:%".into()
            }
        } else if rule_id == "crypto-miner-network" {
            // Collapse eBPF RuleMatch ("Outbound Connection to Mining Pool Port") and
            // /proc/net/tcp ("Established outbound connection to suspected mining pool port ...")
            // onto one open/investigating incident per agent.
            "%".into()
        } else {
            evt.summary.clone()
        };

        let open_match: Option<String> = sqlx::query_scalar(
            "UPDATE incidents
             SET occurrence_count = occurrence_count + 1,
                 last_seen_at = now(),
                 updated_at = now(),
                 evidence_event_ids = CASE
                   WHEN jsonb_array_length(evidence_event_ids) < 25 THEN evidence_event_ids || $4::jsonb
                   ELSE evidence_event_ids
                 END
             WHERE incident_id = (
               SELECT incident_id FROM incidents
               WHERE agent_id = $1 AND rule_id = $2
                 AND (title = $3 OR title LIKE $5)
                 AND status IN ('open', 'investigating')
               ORDER BY created_at DESC
               LIMIT 1
             )
             RETURNING incident_id",
        )
        .bind(&agent_id)
        .bind(&rule_id)
        .bind(&evt.summary)
        .bind(&evidence_ids)
        .bind(&group_title_pattern)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
        if let Some(existing_id) = open_match {
            tracing::info!("grouped repeat alert onto existing incident {existing_id} ({rule_id})");
            continue;
        }

        let inc_id = format!("inc_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let hostname: String =
            sqlx::query_scalar("SELECT hostname FROM agents WHERE agent_id = $1")
                .bind(&agent_id)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| agent_id.clone());

        let is_high_or_crit = matches!(
            evt.severity,
            agent_core::Severity::Critical | agent_core::Severity::High
        );
        let cert_in_deadline = if is_high_or_crit {
            Some(Utc::now() + Duration::hours(6))
        } else {
            None
        };
        let cert_in_status = if is_high_or_crit {
            "pending"
        } else {
            "not_applicable"
        };

        let is_personal_data_breach = evt.field("personal_data_breach") == Some("true")
            || rule_id == "vibe-coded-exposure";
        let dpbi_deadline = if is_personal_data_breach {
            Some(Utc::now() + Duration::hours(72))
        } else {
            None
        };
        let dpbi_status = if is_personal_data_breach {
            "pending"
        } else {
            "not_applicable"
        };

        let initial_summary = format!("Alert received on {hostname}. Running AI triage...");
        let _ = sqlx::query(
            "INSERT INTO incidents (incident_id, tenant_id, agent_id, hostname, platform, rule_id, title, severity, evidence_event_ids, llm_summary, llm_confidence, mitre_attack, recommended_actions, needs_human, redacted_fields_count, cert_in_deadline_at, cert_in_status, personal_data_breach, dpbi_deadline_at, dpbi_status)
             VALUES ($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,0.5,'[]'::jsonb,'[\"observe\"]'::jsonb,true,$11,$12,$13,$14,$15,$16)",
        )
        .bind(&inc_id)
        .bind(DEFAULT_TENANT)
        .bind(&agent_id)
        .bind(&hostname)
        .bind(&evt.platform)
        .bind(&rule_id)
        .bind(&evt.summary)
        .bind(evt.severity.as_str())
        .bind(&evidence_ids)
        .bind(&initial_summary)
        .bind(redacted_count as i32)
        .bind(cert_in_deadline)
        .bind(cert_in_status)
        .bind(is_personal_data_breach)
        .bind(dpbi_deadline)
        .bind(dpbi_status)
        .execute(&state.pool)
        .await;

        // Run LLM triage, alert dispatch, and auto-investigation asynchronously so the
        // agent gets HTTP 200 in milliseconds (prevents 10s client timeouts & retry storms).
        let bg_state = state.clone();
        let bg_inc_id = inc_id.clone();
        let bg_agent_id = agent_id.clone();
        let bg_hostname = hostname.clone();
        let bg_evt = evt.clone();
        let bg_rule_id = rule_id.clone();
        tokio::spawn(async move {
        // Smart LLM gating: self-explanatory alerts (static posture findings) send an
        // immediate email alert with 0 LLM tokens; routine brute-force/scanner alerts skip
        // expensive multi-round auto-investigation.
        let skip_llm = matches!(bg_evt.category, agent_core::EventCategory::Posture)
            || matches!(
                bg_rule_id.as_str(),
                "vibe-coded-exposure"
            )
            || bg_evt.summary.starts_with("SSH PermitRootLogin")
            || bg_evt.summary.starts_with("SSH PasswordAuthentication")
            || bg_evt.summary.starts_with("Web root ")
            || bg_evt.summary.starts_with("Exposed ");
        let skip_auto_investigate = skip_llm
            || matches!(
                bg_rule_id.as_str(),
                "brute-force-ssh-rdp" | "bot-web-attack"
            );

        let triage = if skip_llm {
            LlmTriageResult {
                summary: format!(
                    "Deterministic alert on {bg_hostname} ({}): {}. Review configuration or access logs directly (LLM skipped to avoid unnecessary token spend).",
                    bg_evt.platform, bg_evt.summary
                ),
                confidence: 0.9,
                mitre: Vec::new(),
                actions: vec!["observe".into()],
                needs_human: true,
                provider_used: "deterministic-skip-llm".into(),
                provider: "deterministic".into(),
                model: "none".into(),
                prompt_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: 0,
                total_tokens: 0,
                estimated_cost_usd: 0.0,
            }
        } else {
            triage_with_llm(
                &bg_state.http,
                &bg_state.llm_url(),
                &bg_inc_id,
                &bg_hostname,
                &bg_evt,
            )
            .await
        };

            let _ = sqlx::query(
                "UPDATE incidents
                 SET llm_summary=$2, llm_confidence=$3, llm_provider=$4,
                     llm_prompt_tokens=$5, llm_completion_tokens=$6,
                     llm_reasoning_tokens=$7, llm_total_tokens=$8,
                     llm_estimated_cost_usd=$9, mitre_attack=$10,
                     recommended_actions=$11, needs_human=$12, updated_at=now()
                 WHERE incident_id=$1",
            )
            .bind(&bg_inc_id)
            .bind(&triage.summary)
            .bind(triage.confidence)
            .bind(&triage.provider_used)
            .bind(triage.prompt_tokens)
            .bind(triage.completion_tokens)
            .bind(triage.reasoning_tokens)
            .bind(triage.total_tokens)
            .bind(triage.estimated_cost_usd)
            .bind(serde_json::json!(triage.mitre))
            .bind(serde_json::json!(triage.actions))
            .bind(triage.needs_human)
            .execute(&bg_state.pool)
            .await;

            if triage.total_tokens > 0 {
                let (prov, model) = triage
                    .provider_used
                    .split_once(':')
                    .unwrap_or((triage.provider.as_str(), triage.model.as_str()));
                let _ = sqlx::query(
                    "INSERT INTO llm_usage_events (incident_id, agent_id, provider, model, call_kind, prompt_tokens, completion_tokens, reasoning_tokens, total_tokens, estimated_cost_usd)
                     VALUES ($1,$2,$3,$4,'triage',$5,$6,$7,$8,$9)",
                )
                .bind(&bg_inc_id)
                .bind(&bg_agent_id)
                .bind(prov)
                .bind(model)
                .bind(triage.prompt_tokens)
                .bind(triage.completion_tokens)
                .bind(triage.reasoning_tokens)
                .bind(triage.total_tokens)
                .bind(triage.estimated_cost_usd)
                .execute(&bg_state.pool)
                .await;
            }

            let (auto_inv, min_inv_sev, _) = bg_state.investigation_cfg();
            let will_auto_investigate = auto_inv
                && !skip_auto_investigate
                && severity_at_least(bg_evt.severity.as_str(), &min_inv_sev);

            if will_auto_investigate {
                // Send ONE complete email (the finished AI Investigation Report) instead of
                // spamming a bare ALERT email followed immediately by a second report email.
                run_automated_investigation(bg_state, bg_inc_id, Some(bg_evt), true).await;
            } else {
                let contacts = fetch_alert_targets(&bg_state.pool).await;
                let payload = AlertPayload {
                    incident_id: bg_inc_id.clone(),
                    severity: bg_evt.severity.as_str().into(),
                    event_kind: "alert".into(),
                    title: bg_evt.summary.clone(),
                    hostname: bg_hostname,
                    platform: bg_evt.platform.clone(),
                    summary: triage.summary,
                    recommended_actions: triage.actions,
                };
                let deliveries =
                    dispatch_to_contacts(&bg_state.alert_cfg(), &bg_state.http, &contacts, &payload).await;
                for d in deliveries {
                    if d.status != "sent" {
                        tracing::warn!(
                            "Alert delivery failed for {bg_inc_id} via {} to {}: {:?}",
                            d.channel,
                            d.destination,
                            d.error
                        );
                    }
                    let _ = sqlx::query(
                        "INSERT INTO alert_deliveries (incident_id, contact_id, channel, destination, status, error) VALUES ($1,$2::uuid,$3,$4,$5,$6)",
                    )
                    .bind(&bg_inc_id)
                    .bind(&d.contact_id)
                    .bind(&d.channel)
                    .bind(&d.destination)
                    .bind(&d.status)
                    .bind(&d.error)
                    .execute(&bg_state.pool)
                    .await;
                }
            }
        });

        incidents_created += 1;
    }

    let (ch_url, ch_db) = state.clickhouse_cfg();
    let ch_persisted = !ch_rows.is_empty();
    if ch_persisted {
        write_events_to_clickhouse(&state.http, &ch_url, &ch_db, &residency, &ch_rows).await;
    }

    Json(serde_json::json!({
        "incidents_created": incidents_created,
        "events_ingested": ch_rows.len(),
        "redacted_fields_count": total_redacted,
    }))
    .into_response()
}

struct LlmTriageResult {
    summary: String,
    confidence: f32,
    mitre: Vec<String>,
    actions: Vec<String>,
    needs_human: bool,
    provider_used: String,
    provider: String,
    model: String,
    prompt_tokens: i32,
    completion_tokens: i32,
    reasoning_tokens: i32,
    total_tokens: i32,
    estimated_cost_usd: f64,
}

async fn triage_with_llm(
    http: &Client,
    llm_url: &str,
    incident_id: &str,
    hostname: &str,
    evt: &SecurityEvent,
) -> LlmTriageResult {
    let url = format!("{}/triage", llm_url.trim_end_matches('/'));
    let req = serde_json::json!({
        "incident_id": incident_id,
        "hostname": hostname,
        "platform": evt.platform,
        "events": [evt],
    });
    let mut builder = http.post(url).json(&req);
    if let Ok(tok) = std::env::var("LLM_INTERNAL_API_KEY") {
        let tok = tok.trim();
        if !tok.is_empty() {
            builder = builder.bearer_auth(tok);
        }
    }
    if let Ok(resp) = builder.send().await {
        if let Ok(val) = resp.json::<serde_json::Value>().await {
            let summary = val
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or(&evt.summary)
                .to_string();
            let confidence = val.get("confidence").and_then(|v| v.as_f64()).unwrap_or(0.5) as f32;
            let mitre = val
                .get("mitre_attack")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let actions = val
                .get("recommended_actions")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_else(|| vec!["observe".into()]);
            let needs_human = val
                .get("needs_human")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let provider_used = val
                .get("provider_used")
                .and_then(|v| v.as_str())
                .unwrap_or("deterministic-fallback")
                .to_string();
            let usage = val.get("token_usage");
            let provider = usage
                .and_then(|u| u.get("provider"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let model = usage
                .and_then(|u| u.get("model"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let prompt_tokens = usage
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let completion_tokens = usage
                .and_then(|u| u.get("completion_tokens"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let reasoning_tokens = usage
                .and_then(|u| u.get("reasoning_tokens"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let total_tokens = usage
                .and_then(|u| u.get("total_tokens"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let estimated_cost_usd = usage
                .and_then(|u| u.get("estimated_cost_usd"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            return LlmTriageResult {
                summary,
                confidence,
                mitre,
                actions,
                needs_human,
                provider_used,
                provider,
                model,
                prompt_tokens,
                completion_tokens,
                reasoning_tokens,
                total_tokens,
                estimated_cost_usd,
            };
        }
    }
    LlmTriageResult {
        summary: format!(
            "Rule triggered on {hostname}: {}. Review evidence before enforcing.",
            evt.summary
        ),
        confidence: 0.5,
        mitre: vec![],
        actions: vec!["observe".into()],
        needs_human: true,
        provider_used: "deterministic-fallback".into(),
        provider: "deterministic".into(),
        model: "fallback".into(),
        prompt_tokens: 0,
        completion_tokens: 0,
        reasoning_tokens: 0,
        total_tokens: 0,
        estimated_cost_usd: 0.0,
    }
}

async fn get_llm_usage(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let totals = sqlx::query(
        "SELECT
            COALESCE(SUM(prompt_tokens), 0)::bigint,
            COALESCE(SUM(completion_tokens), 0)::bigint,
            COALESCE(SUM(reasoning_tokens), 0)::bigint,
            COALESCE(SUM(total_tokens), 0)::bigint,
            COALESCE(SUM(estimated_cost_usd), 0)::double precision,
            COUNT(*)::bigint
         FROM llm_usage_events",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .map(|r| {
        serde_json::json!({
            "prompt_tokens": r.get::<i64, _>(0),
            "completion_tokens": r.get::<i64, _>(1),
            "reasoning_tokens": r.get::<i64, _>(2),
            "total_tokens": r.get::<i64, _>(3),
            "estimated_cost_usd": r.get::<f64, _>(4),
            "total_calls": r.get::<i64, _>(5),
        })
    })
    .unwrap_or_else(|| {
        serde_json::json!({
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "reasoning_tokens": 0,
            "total_tokens": 0,
            "estimated_cost_usd": 0.0,
            "total_calls": 0,
        })
    });

    let by_model: Vec<_> = sqlx::query(
        "SELECT provider, model, COUNT(*)::bigint,
                COALESCE(SUM(prompt_tokens), 0)::bigint,
                COALESCE(SUM(completion_tokens), 0)::bigint,
                COALESCE(SUM(reasoning_tokens), 0)::bigint,
                COALESCE(SUM(total_tokens), 0)::bigint,
                COALESCE(SUM(estimated_cost_usd), 0)::double precision
         FROM llm_usage_events
         GROUP BY provider, model
         ORDER BY SUM(total_tokens) DESC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "provider": r.get::<String, _>(0),
            "model": r.get::<String, _>(1),
            "calls": r.get::<i64, _>(2),
            "prompt_tokens": r.get::<i64, _>(3),
            "completion_tokens": r.get::<i64, _>(4),
            "reasoning_tokens": r.get::<i64, _>(5),
            "total_tokens": r.get::<i64, _>(6),
            "estimated_cost_usd": r.get::<f64, _>(7),
        })
    })
    .collect();

    let daily: Vec<_> = sqlx::query(
        "SELECT to_char(date_trunc('day', created_at), 'YYYY-MM-DD') AS day,
                COUNT(*)::bigint,
                COALESCE(SUM(total_tokens), 0)::bigint,
                COALESCE(SUM(estimated_cost_usd), 0)::double precision
         FROM llm_usage_events
         WHERE created_at >= now() - interval '14 days'
         GROUP BY day
         ORDER BY day ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "day": r.get::<String, _>(0),
            "calls": r.get::<i64, _>(1),
            "total_tokens": r.get::<i64, _>(2),
            "estimated_cost_usd": r.get::<f64, _>(3),
        })
    })
    .collect();

    let recent: Vec<_> = sqlx::query(
        "SELECT id, COALESCE(incident_id, ''), COALESCE(agent_id, ''), provider, model, call_kind,
                prompt_tokens, completion_tokens, reasoning_tokens, total_tokens, estimated_cost_usd, created_at
         FROM llm_usage_events
         ORDER BY id DESC
         LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "id": r.get::<i64, _>(0),
            "incident_id": r.get::<String, _>(1),
            "agent_id": r.get::<String, _>(2),
            "provider": r.get::<String, _>(3),
            "model": r.get::<String, _>(4),
            "call_kind": r.get::<String, _>(5),
            "prompt_tokens": r.get::<i32, _>(6),
            "completion_tokens": r.get::<i32, _>(7),
            "reasoning_tokens": r.get::<i32, _>(8),
            "total_tokens": r.get::<i32, _>(9),
            "estimated_cost_usd": r.get::<f64, _>(10),
            "created_at": r.get::<DateTime<Utc>, _>(11),
        })
    })
    .collect();

    Json(serde_json::json!({
        "totals": totals,
        "by_model": by_model,
        "daily": daily,
        "recent": recent,
    }))
    .into_response()
}

async fn list_agents(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT agent_id, hostname, os, os_version, arch,
                CASE WHEN last_seen_at > now() - interval '90 seconds' THEN 'online' ELSE 'offline' END AS live_status,
                cpu_percent, memory_percent, disk_percent, uptime_secs, response_mode, kill_switch_active, residency_region, last_seen_at
         FROM agents ORDER BY hostname ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let agents: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "agent_id": r.get::<String, _>(0),
                "hostname": r.get::<String, _>(1),
                "os": r.get::<String, _>(2),
                "os_version": r.get::<String, _>(3),
                "arch": r.get::<String, _>(4),
                "status": r.get::<String, _>(5),
                "cpu_percent": r.get::<f32, _>(6),
                "memory_percent": r.get::<f32, _>(7),
                "disk_percent": r.get::<f32, _>(8),
                "uptime_secs": r.get::<i64, _>(9),
                "response_mode": r.get::<String, _>(10),
                "kill_switch_active": r.get::<bool, _>(11),
                "residency_region": r.get::<String, _>(12),
                "last_seen_at": r.get::<DateTime<Utc>, _>(13),
            })
        })
        .collect();

    let cmd_rows = sqlx::query(
        "SELECT command_id, agent_id, payload_json,
                CASE WHEN status = 'pending' AND expires_at <= now() THEN 'expired' ELSE status END AS live_status,
                expires_at, signature_hex, COALESCE(result_json, '{}'::jsonb)
         FROM signed_commands ORDER BY created_at DESC LIMIT 15",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let commands: Vec<_> = cmd_rows
        .into_iter()
        .map(|r| {
            let payload: serde_json::Value = r.get(2);
            let check_or_action = payload
                .get("check")
                .or_else(|| payload.get("action"))
                .and_then(|v| v.as_str())
                .unwrap_or("command")
                .to_string();
            let sig: String = r.get(5);
            let sig_preview = format!("ed25519:{}...", &sig[..sig.len().min(12)]);
            serde_json::json!({
                "command_id": r.get::<String, _>(0),
                "agent_id": r.get::<String, _>(1),
                "command_type": check_or_action,
                "status": r.get::<String, _>(3),
                "expires_at": r.get::<DateTime<Utc>, _>(4),
                "signature_preview": sig_preview,
                "result": r.get::<serde_json::Value, _>(6),
            })
        })
        .collect();

    Json(serde_json::json!({ "agents": agents, "commands": commands })).into_response()
}

async fn delete_agent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let Ok(mut tx) = state.pool.begin().await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to begin transaction" })),
        )
            .into_response();
    };
    let hostname: Option<String> =
        sqlx::query_scalar("SELECT hostname FROM agents WHERE agent_id = $1")
            .bind(&agent_id)
            .fetch_optional(&mut *tx)
            .await
            .ok()
            .flatten();
    let Some(hostname) = hostname else {
        let _ = tx.rollback().await;
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "server/agent not found" })),
        )
            .into_response();
    };
    // Remove dependent commands & incidents before deleting the agent record.
    if let Err(err) = sqlx::query("DELETE FROM signed_commands WHERE agent_id = $1")
        .bind(&agent_id)
        .execute(&mut *tx)
        .await
    {
        tracing::error!("delete_agent signed_commands error: {err}");
        let _ = tx.rollback().await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to remove agent commands" })),
        )
            .into_response();
    }
    if let Err(err) = sqlx::query("DELETE FROM incidents WHERE agent_id = $1")
        .bind(&agent_id)
        .execute(&mut *tx)
        .await
    {
        tracing::error!("delete_agent incidents error: {err}");
        let _ = tx.rollback().await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to remove agent incidents" })),
        )
            .into_response();
    }
    if let Err(err) = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
        .bind(&agent_id)
        .execute(&mut *tx)
        .await
    {
        tracing::error!("delete_agent agents error: {err}");
        let _ = tx.rollback().await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to delete agent" })),
        )
            .into_response();
    }
    let _ = tx.commit().await;
    append_audit(
        &state.pool,
        "operator",
        "delete_agent",
        &agent_id,
        &format!("Removed server '{hostname}' and its commands/incidents"),
    )
    .await;
    Json(serde_json::json!({ "ok": true, "deleted": agent_id })).into_response()
}

#[derive(Deserialize)]
struct IssueCommandBody {
    payload: SignedCommandType,
    issued_by: String,
    ttl_secs: Option<i64>,
    #[serde(default)]
    human_approved: bool,
}

async fn issue_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(body): Json<IssueCommandBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let cmd_id = format!("cmd_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let expires_at = Utc::now() + Duration::seconds(body.ttl_secs.unwrap_or(120).clamp(30, 900));
    let mut cmd = SignedCommand {
        command_id: cmd_id.clone(),
        agent_id: agent_id.clone(),
        payload: body.payload,
        expires_at,
        issued_by: body.issued_by.clone(),
        human_approved: body.human_approved,
        signature_hex: String::new(),
    };
    let sig = state.signing_key.sign(&cmd.signing_message());
    cmd.signature_hex = hex::encode(sig.to_bytes());
    let payload_json = serde_json::to_value(&cmd.payload).unwrap_or_default();

    let _ = sqlx::query(
        "INSERT INTO signed_commands (command_id, agent_id, command_type, payload_json, expires_at, issued_by, human_approved, signature_hex)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&cmd_id)
    .bind(&agent_id)
    .bind(
        payload_json
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("diagnostic"),
    )
    .bind(&payload_json)
    .bind(expires_at)
    .bind(&body.issued_by)
    .bind(body.human_approved)
    .bind(&cmd.signature_hex)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        &body.issued_by,
        "issue_signed_command",
        &agent_id,
        &format!("{cmd_id} human_approved={}", body.human_approved),
    )
    .await;
    Json(cmd).into_response()
}

async fn fetch_commands(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Response {
    if let Err(resp) = require_agent_auth(&state, &agent_id, &headers).await {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT command_id, payload_json, expires_at, issued_by, COALESCE(human_approved, false), signature_hex
         FROM signed_commands WHERE agent_id = $1 AND status = 'pending' AND expires_at > now()",
    )
    .bind(&agent_id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut commands = Vec::new();
    for r in rows {
        let payload_val: serde_json::Value = r.get(1);
        if let Ok(payload) = serde_json::from_value::<SignedCommandType>(payload_val) {
            commands.push(SignedCommand {
                command_id: r.get(0),
                agent_id: agent_id.clone(),
                payload,
                expires_at: r.get(2),
                issued_by: r.get(3),
                human_approved: r.get(4),
                signature_hex: r.get(5),
            });
        }
    }
    Json(serde_json::json!({ "commands": commands })).into_response()
}

#[derive(Deserialize)]
struct AckBody {
    status: String,
    result: serde_json::Value,
}

async fn ack_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((agent_id, command_id)): Path<(String, String)>,
    Json(body): Json<AckBody>,
) -> Response {
    if let Err(resp) = require_agent_auth(&state, &agent_id, &headers).await {
        return resp;
    }
    let updated = sqlx::query(
        "UPDATE signed_commands SET status=$1, result_json=$2, acked_at=now() WHERE command_id=$3 AND agent_id=$4 AND status='pending' RETURNING command_type",
    )
    .bind(&body.status)
    .bind(&body.result)
    .bind(&command_id)
    .bind(&agent_id)
    .fetch_optional(&state.pool)
    .await;

    let cmd_type: String = match updated {
        Ok(Some(row)) => row.get(0),
        Ok(None) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "command not found or already acknowledged" })),
            )
                .into_response();
        }
        Err(err) => {
            tracing::error!("ack_command db error: {err}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "database error" })),
            )
                .into_response();
        }
    };

    append_audit(&state.pool, &agent_id, "command_ack", &command_id, &body.status).await;

    // Send live follow-up notification once a containment response action executes on the server.
    if cmd_type == "response" && (body.status == "completed" || body.status == "executed") {
        let host_info = sqlx::query("SELECT hostname, os FROM agents WHERE agent_id=$1")
            .bind(&agent_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
        let (hostname, platform) = host_info
            .map(|r| (r.get::<String, _>(0), r.get::<String, _>(1)))
            .unwrap_or_else(|| (agent_id.clone(), "unknown".into()));
        let action_name = body
            .result
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("response_action");
        let detail = body
            .result
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("Containment action completed on host.");
        let contacts = fetch_alert_targets(&state.pool).await;
        if !contacts.is_empty() {
            let payload = AlertPayload {
                incident_id: command_id.clone(),
                severity: "high".into(),
                event_kind: "contained".into(),
                title: format!("Containment action executed: {action_name}"),
                hostname,
                platform,
                summary: format!("Agent {agent_id} executed '{action_name}' ({detail}). Verify host stability and mark incident resolved once reviewed."),
                recommended_actions: vec!["observe".into()],
            };
            let deliveries = dispatch_to_contacts(&state.alert_cfg(), &state.http, &contacts, &payload).await;
            for d in deliveries {
                let _ = sqlx::query(
                    "INSERT INTO alert_deliveries (incident_id, contact_id, channel, destination, status, error) VALUES ($1,$2::uuid,$3,$4,$5,$6)",
                )
                .bind(&command_id)
                .bind(&d.contact_id)
                .bind(&d.channel)
                .bind(&d.destination)
                .bind(&d.status)
                .bind(&d.error)
                .execute(&state.pool)
                .await;
            }
        }
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn list_incidents(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT incident_id, agent_id, hostname, platform, rule_id, title, severity, status,
                evidence_event_ids, llm_summary, llm_confidence, mitre_attack, recommended_actions,
                needs_human, redacted_fields_count, cert_in_deadline_at, cert_in_status,
                cert_in_reported_at, personal_data_breach, dpbi_deadline_at, dpbi_status,
                dpbi_initial_intimation_at, dpbi_reported_at, data_principal_notified_at,
                affected_data_categories, created_at,
                COALESCE(llm_provider, ''), llm_prompt_tokens, llm_completion_tokens,
                llm_reasoning_tokens, llm_total_tokens, llm_estimated_cost_usd,
                COALESCE(investigation_status, 'pending'), investigation_verdict,
                investigation_rounds, investigation_report_json, investigation_updated_at,
                COALESCE(occurrence_count, 1), COALESCE(last_seen_at, created_at)
         FROM incidents ORDER BY last_seen_at DESC, created_at DESC LIMIT 500",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let incidents: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "incident_id": r.get::<String, _>(0),
                "agent_id": r.get::<String, _>(1),
                "hostname": r.get::<String, _>(2),
                "platform": r.get::<String, _>(3),
                "rule_id": r.get::<String, _>(4),
                "title": r.get::<String, _>(5),
                "severity": r.get::<String, _>(6),
                "status": r.get::<String, _>(7),
                "evidence_event_ids": r.get::<serde_json::Value, _>(8),
                "llm_summary": r.get::<Option<String>, _>(9),
                "llm_confidence": r.get::<Option<f32>, _>(10),
                "mitre_attack": r.get::<serde_json::Value, _>(11),
                "recommended_actions": r.get::<serde_json::Value, _>(12),
                "needs_human": r.get::<bool, _>(13),
                "redacted_fields_count": r.get::<i32, _>(14),
                "cert_in_deadline_at": r.get::<Option<DateTime<Utc>>, _>(15),
                "cert_in_status": r.get::<String, _>(16),
                "cert_in_reported_at": r.get::<Option<DateTime<Utc>>, _>(17),
                "personal_data_breach": r.get::<bool, _>(18),
                "dpbi_deadline_at": r.get::<Option<DateTime<Utc>>, _>(19),
                "dpbi_status": r.get::<String, _>(20),
                "dpbi_initial_intimation_at": r.get::<Option<DateTime<Utc>>, _>(21),
                "dpbi_reported_at": r.get::<Option<DateTime<Utc>>, _>(22),
                "data_principal_notified_at": r.get::<Option<DateTime<Utc>>, _>(23),
                "affected_data_categories": r.get::<serde_json::Value, _>(24),
                "created_at": r.get::<DateTime<Utc>, _>(25),
                "llm_provider": r.get::<String, _>(26),
                "llm_prompt_tokens": r.get::<i32, _>(27),
                "llm_completion_tokens": r.get::<i32, _>(28),
                "llm_reasoning_tokens": r.get::<i32, _>(29),
                "llm_total_tokens": r.get::<i32, _>(30),
                "llm_estimated_cost_usd": r.get::<f64, _>(31),
                "investigation_status": r.get::<String, _>(32),
                "investigation_verdict": r.get::<Option<String>, _>(33),
                "investigation_rounds": r.get::<i32, _>(34),
                "investigation_report": r.get::<Option<serde_json::Value>, _>(35),
                "investigation_updated_at": r.get::<Option<DateTime<Utc>>, _>(36),
                "occurrence_count": r.get::<i32, _>(37),
                "last_seen_at": r.get::<DateTime<Utc>, _>(38),
            })
        })
        .collect();
    Json(serde_json::json!({ "incidents": incidents })).into_response()
}

async fn get_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let row = sqlx::query(
        "SELECT incident_id, agent_id, hostname, platform, rule_id, title, severity, status,
                evidence_event_ids, llm_summary, llm_confidence, mitre_attack, recommended_actions,
                needs_human, redacted_fields_count, cert_in_deadline_at, cert_in_status,
                cert_in_reported_at, personal_data_breach, dpbi_deadline_at, dpbi_status,
                dpbi_initial_intimation_at, dpbi_reported_at, data_principal_notified_at,
                affected_data_categories, created_at,
                COALESCE(llm_provider, ''), llm_prompt_tokens, llm_completion_tokens,
                llm_reasoning_tokens, llm_total_tokens, llm_estimated_cost_usd,
                COALESCE(investigation_status, 'pending'), investigation_verdict,
                investigation_rounds, investigation_report_json, investigation_updated_at,
                COALESCE(occurrence_count, 1), COALESCE(last_seen_at, created_at)
         FROM incidents WHERE incident_id = $1",
    )
    .bind(&incident_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some(r) = row else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "incident not found" })),
        )
            .into_response();
    };

    Json(serde_json::json!({
        "incident": {
            "incident_id": r.get::<String, _>(0),
            "agent_id": r.get::<String, _>(1),
            "hostname": r.get::<String, _>(2),
            "platform": r.get::<String, _>(3),
            "rule_id": r.get::<String, _>(4),
            "title": r.get::<String, _>(5),
            "severity": r.get::<String, _>(6),
            "status": r.get::<String, _>(7),
            "evidence_event_ids": r.get::<serde_json::Value, _>(8),
            "llm_summary": r.get::<Option<String>, _>(9),
            "llm_confidence": r.get::<Option<f32>, _>(10),
            "mitre_attack": r.get::<serde_json::Value, _>(11),
            "recommended_actions": r.get::<serde_json::Value, _>(12),
            "needs_human": r.get::<bool, _>(13),
            "redacted_fields_count": r.get::<i32, _>(14),
            "cert_in_deadline_at": r.get::<Option<DateTime<Utc>>, _>(15),
            "cert_in_status": r.get::<String, _>(16),
            "cert_in_reported_at": r.get::<Option<DateTime<Utc>>, _>(17),
            "personal_data_breach": r.get::<bool, _>(18),
            "dpbi_deadline_at": r.get::<Option<DateTime<Utc>>, _>(19),
            "dpbi_status": r.get::<String, _>(20),
            "dpbi_initial_intimation_at": r.get::<Option<DateTime<Utc>>, _>(21),
            "dpbi_reported_at": r.get::<Option<DateTime<Utc>>, _>(22),
            "data_principal_notified_at": r.get::<Option<DateTime<Utc>>, _>(23),
            "affected_data_categories": r.get::<serde_json::Value, _>(24),
            "created_at": r.get::<DateTime<Utc>, _>(25),
            "llm_provider": r.get::<String, _>(26),
            "llm_prompt_tokens": r.get::<i32, _>(27),
            "llm_completion_tokens": r.get::<i32, _>(28),
            "llm_reasoning_tokens": r.get::<i32, _>(29),
            "llm_total_tokens": r.get::<i32, _>(30),
            "llm_estimated_cost_usd": r.get::<f64, _>(31),
            "investigation_status": r.get::<String, _>(32),
            "investigation_verdict": r.get::<Option<String>, _>(33),
            "investigation_rounds": r.get::<i32, _>(34),
            "investigation_report": r.get::<Option<serde_json::Value>, _>(35),
            "investigation_updated_at": r.get::<Option<DateTime<Utc>>, _>(36),
            "occurrence_count": r.get::<i32, _>(37),
            "last_seen_at": r.get::<DateTime<Utc>, _>(38),
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
struct StatusUpdateBody {
    status: String,
    actor: String,
}

async fn update_incident_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
    Json(body): Json<StatusUpdateBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let status = body.status.trim().to_ascii_lowercase();
    if !matches!(status.as_str(), "open" | "investigating" | "contained" | "resolved") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid status; use open, investigating, contained, or resolved" })),
        )
            .into_response();
    }
    let row = sqlx::query(
        "UPDATE incidents SET status=$1, updated_at=now() WHERE incident_id=$2
         RETURNING title, severity, hostname, platform, COALESCE(llm_summary, '')",
    )
    .bind(&status)
    .bind(&incident_id)
    .fetch_optional(&state.pool)
    .await;

    let inc_row = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "incident not found" })),
            )
                .into_response();
        }
        Err(err) => {
            tracing::error!("update_incident_status db error: {err}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "database error" })),
            )
                .into_response();
        }
    };

    append_audit(
        &state.pool,
        &body.actor,
        "update_incident_status",
        &incident_id,
        &status,
    )
    .await;

    // Dispatch live CONTAINED / RESOLVED confirmation to all consented contacts.
    if status == "contained" || status == "resolved" {
        let title: String = inc_row.get(0);
        let severity: String = inc_row.get(1);
        let hostname: String = inc_row.get(2);
        let platform: String = inc_row.get(3);
        let prev_summary: String = inc_row.get(4);
        let contacts = fetch_alert_targets(&state.pool).await;
        if !contacts.is_empty() {
            let status_note = if status == "resolved" {
                format!("Threat eliminated / resolved by {}. Original AI triage: {}", body.actor, prev_summary)
            } else {
                format!("Threat contained by {}. Monitor host and verify remediation. Original AI triage: {}", body.actor, prev_summary)
            };
            let payload = AlertPayload {
                incident_id: incident_id.clone(),
                severity,
                event_kind: status.clone(),
                title,
                hostname,
                platform,
                summary: status_note,
                recommended_actions: vec!["observe".into()],
            };
            let deliveries = dispatch_to_contacts(&state.alert_cfg(), &state.http, &contacts, &payload).await;
            for d in deliveries {
                let _ = sqlx::query(
                    "INSERT INTO alert_deliveries (incident_id, contact_id, channel, destination, status, error) VALUES ($1,$2::uuid,$3,$4,$5,$6)",
                )
                .bind(&incident_id)
                .bind(&d.contact_id)
                .bind(&d.channel)
                .bind(&d.destination)
                .bind(&d.status)
                .bind(&d.error)
                .execute(&state.pool)
                .await;
            }
        }
    }
    Json(serde_json::json!({ "ok": true, "status": status })).into_response()
}

#[derive(Deserialize)]
struct BreachReportUpdateBody {
    personal_data_breach: Option<bool>,
    cert_in_status: Option<String>,
    dpbi_status: Option<String>,
    mark_principals_notified: Option<bool>,
    affected_data_categories: Option<Vec<String>>,
    actor: Option<String>,
}

async fn update_breach_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
    Json(body): Json<BreachReportUpdateBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let actor = body.actor.unwrap_or_else(|| "dpo".into());

    if let Some(is_pdb) = body.personal_data_breach {
        let deadline = if is_pdb {
            Some(Utc::now() + Duration::hours(72))
        } else {
            None
        };
        let status = if is_pdb { "pending" } else { "not_applicable" };
        let _ = sqlx::query(
            "UPDATE incidents SET personal_data_breach=$1, dpbi_deadline_at=COALESCE(dpbi_deadline_at, $2), dpbi_status=CASE WHEN $1 AND dpbi_status='not_applicable' THEN $3 ELSE dpbi_status END, updated_at=now() WHERE incident_id=$4",
        )
        .bind(is_pdb)
        .bind(deadline)
        .bind(status)
        .bind(&incident_id)
        .execute(&state.pool)
        .await;
    }

    if let Some(ref c_status) = body.cert_in_status {
        let reported_at = if c_status == "reported" {
            Some(Utc::now())
        } else {
            None
        };
        let _ = sqlx::query(
            "UPDATE incidents SET cert_in_status=$1, cert_in_reported_at=COALESCE($2, cert_in_reported_at), updated_at=now() WHERE incident_id=$3",
        )
        .bind(c_status)
        .bind(reported_at)
        .bind(&incident_id)
        .execute(&state.pool)
        .await;
    }

    if let Some(ref d_status) = body.dpbi_status {
        let init_at = if d_status == "initial_sent" {
            Some(Utc::now())
        } else {
            None
        };
        let rep_at = if d_status == "detailed_sent" {
            Some(Utc::now())
        } else {
            None
        };
        let _ = sqlx::query(
            "UPDATE incidents SET dpbi_status=$1, dpbi_initial_intimation_at=COALESCE($2, dpbi_initial_intimation_at), dpbi_reported_at=COALESCE($3, dpbi_reported_at), updated_at=now() WHERE incident_id=$4",
        )
        .bind(d_status)
        .bind(init_at)
        .bind(rep_at)
        .bind(&incident_id)
        .execute(&state.pool)
        .await;
    }

    if body.mark_principals_notified == Some(true) {
        let _ = sqlx::query(
            "UPDATE incidents SET data_principal_notified_at=now(), updated_at=now() WHERE incident_id=$1",
        )
        .bind(&incident_id)
        .execute(&state.pool)
        .await;
    }

    if let Some(ref cats) = body.affected_data_categories {
        let _ = sqlx::query(
            "UPDATE incidents SET affected_data_categories=$1, updated_at=now() WHERE incident_id=$2",
        )
        .bind(serde_json::json!(cats))
        .bind(&incident_id)
        .execute(&state.pool)
        .await;
    }

    append_audit(
        &state.pool,
        &actor,
        "update_breach_report",
        &incident_id,
        &format!(
            "cert_in={:?} dpbi={:?} pdb={:?} principals_notified={:?}",
            body.cert_in_status,
            body.dpbi_status,
            body.personal_data_breach,
            body.mark_principals_notified
        ),
    )
    .await;

    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn fetch_alert_targets(pool: &PgPool) -> Vec<AlertTarget> {
    sqlx::query(
        "SELECT id::text, name, email, telegram_chat_id, whatsapp_number, slack_webhook_url, generic_webhook_url, min_severity, enabled
         FROM contacts
         WHERE enabled = true AND consent_status = 'granted'
         ORDER BY escalation_order ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| AlertTarget {
        contact_id: r.get(0),
        name: r.get(1),
        email: r.get(2),
        telegram_chat_id: r.get(3),
        whatsapp_number: r.get(4),
        slack_webhook_url: r.get(5),
        generic_webhook_url: r.get(6),
        min_severity: r.get(7),
        enabled: r.get(8),
    })
    .collect()
}

async fn list_contacts(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT id::text, name, role, email, telegram_chat_id, whatsapp_number, slack_webhook_url, generic_webhook_url, min_severity, enabled, consent_status, consent_notice_version, consent_granted_at
         FROM contacts ORDER BY escalation_order ASC, created_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let contacts: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "contact_id": r.get::<String, _>(0),
                "name": r.get::<String, _>(1),
                "role": r.get::<String, _>(2),
                "email": r.get::<Option<String>, _>(3),
                "telegram_chat_id": r.get::<Option<String>, _>(4),
                "whatsapp_number": r.get::<Option<String>, _>(5),
                "slack_webhook_url": r.get::<Option<String>, _>(6),
                "generic_webhook_url": r.get::<Option<String>, _>(7),
                "min_severity": r.get::<String, _>(8),
                "enabled": r.get::<bool, _>(9),
                "consent_status": r.get::<String, _>(10),
                "consent_notice_version": r.get::<String, _>(11),
                "consent_granted_at": r.get::<DateTime<Utc>, _>(12),
            })
        })
        .collect();
    Json(serde_json::json!({ "contacts": contacts })).into_response()
}

#[derive(Deserialize)]
struct CreateContactBody {
    name: String,
    role: Option<String>,
    email: Option<String>,
    telegram_chat_id: Option<String>,
    whatsapp_number: Option<String>,
    slack_webhook_url: Option<String>,
    generic_webhook_url: Option<String>,
    min_severity: String,
    consent_acknowledged: Option<bool>,
    consent_language: Option<String>,
}

async fn create_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateContactBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    if body.consent_acknowledged == Some(false) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "DPDP Sec. 6 requires explicit consent acknowledgment before storing contact details"
            })),
        )
            .into_response();
    }
    if let Some(ref url) = body.slack_webhook_url {
        if !url.trim().is_empty() {
            if let Err(e) = validate_webhook_url_async(url, state.alert_cfg().allow_private_webhooks).await {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid Slack webhook URL: {e}") })),
                )
                    .into_response();
            }
        }
    }
    if let Some(ref url) = body.generic_webhook_url {
        if !url.trim().is_empty() {
            if let Err(e) = validate_webhook_url_async(url, state.alert_cfg().allow_private_webhooks).await {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid webhook URL: {e}") })),
                )
                    .into_response();
            }
        }
    }

    let id_res: Result<String, _> = sqlx::query_scalar(
        "INSERT INTO contacts (tenant_id, name, role, email, telegram_chat_id, whatsapp_number, slack_webhook_url, generic_webhook_url, min_severity, consent_status, consent_notice_version)
         VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,'granted',$10) RETURNING id::text",
    )
    .bind(DEFAULT_TENANT)
    .bind(&body.name)
    .bind(body.role.unwrap_or_else(|| "On-Call".into()))
    .bind(&body.email)
    .bind(&body.telegram_chat_id)
    .bind(&body.whatsapp_number)
    .bind(&body.slack_webhook_url)
    .bind(&body.generic_webhook_url)
    .bind(&body.min_severity)
    .bind(&state.compliance_cfg().privacy_notice_version)
    .fetch_one(&state.pool)
    .await;
    let id = match id_res {
        Ok(id) => id,
        Err(err) => {
            tracing::error!("create_contact db error: {err}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "failed to save contact" })),
            )
                .into_response();
        }
    };

    let principal_id = body.email.clone().unwrap_or_else(|| id.clone());
    let lang = body.consent_language.unwrap_or_else(|| "en".into());
    let _ = sqlx::query(
        "INSERT INTO consent_records (tenant_id, principal_id, principal_name, purpose, notice_version, language, status, lawful_basis)
         VALUES ($1::uuid,$2,$3,'security_incident_alerting',$4,$5,'granted','dpdp_consent')",
    )
    .bind(DEFAULT_TENANT)
    .bind(&principal_id)
    .bind(&body.name)
    .bind(&state.compliance_cfg().privacy_notice_version)
    .bind(&lang)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "operator",
        "create_contact_with_consent",
        &body.name,
        &format!("min_severity={} notice={}", body.min_severity, state.compliance_cfg().privacy_notice_version),
    )
    .await;
    Json(serde_json::json!({ "id": id, "ok": true })).into_response()
}

async fn withdraw_contact_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let email: Option<String> = sqlx::query_scalar(
        "UPDATE contacts SET consent_status='withdrawn', enabled=false, consent_withdrawn_at=now() WHERE id=$1::uuid RETURNING email",
    )
    .bind(&contact_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .flatten();

    let principal_id = email.unwrap_or_else(|| contact_id.clone());
    let _ = sqlx::query(
        "UPDATE consent_records SET status='withdrawn', withdrawn_at=now() WHERE principal_id=$1 AND status='granted'",
    )
    .bind(&principal_id)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "data_principal",
        "withdraw_consent",
        &contact_id,
        "DPDP Sec. 6(4) withdrawal applied; alerting disabled",
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct UpdateContactBody {
    name: Option<String>,
    role: Option<String>,
    email: Option<String>,
    telegram_chat_id: Option<String>,
    whatsapp_number: Option<String>,
    slack_webhook_url: Option<String>,
    generic_webhook_url: Option<String>,
    min_severity: Option<String>,
    enabled: Option<bool>,
}

async fn update_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_id): Path<String>,
    Json(body): Json<UpdateContactBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    if let Some(ref url) = body.slack_webhook_url {
        if !url.trim().is_empty() {
            if let Err(e) = validate_webhook_url_async(url, state.alert_cfg().allow_private_webhooks).await {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid Slack webhook URL: {e}") })),
                )
                    .into_response();
            }
        }
    }
    if let Some(ref url) = body.generic_webhook_url {
        if !url.trim().is_empty() {
            if let Err(e) = validate_webhook_url_async(url, state.alert_cfg().allow_private_webhooks).await {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid webhook URL: {e}") })),
                )
                    .into_response();
            }
        }
    }
    if let Some(ref sev) = body.min_severity {
        if !matches!(sev.to_ascii_lowercase().as_str(), "info" | "low" | "medium" | "high" | "critical") {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid min_severity" })),
            )
                .into_response();
        }
    }

    let existing = sqlx::query(
        "SELECT name, role, email, telegram_chat_id, whatsapp_number, slack_webhook_url, generic_webhook_url, min_severity, enabled
         FROM contacts WHERE id = $1::uuid",
    )
    .bind(&contact_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let Some(r) = existing else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "contact not found" })),
        )
            .into_response();
    };

    let opt_str = |incoming: Option<String>, fallback: Option<String>| -> Option<String> {
        match incoming {
            Some(s) => {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            }
            None => fallback,
        }
    };

    let next_name = body
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r.get::<String, _>(0));
    let next_role = body
        .role
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r.get::<String, _>(1));
    let next_email = opt_str(body.email, r.get(2));
    let next_tg = opt_str(body.telegram_chat_id, r.get(3));
    let next_wa = opt_str(body.whatsapp_number, r.get(4));
    let next_slack = opt_str(body.slack_webhook_url, r.get(5));
    let next_hook = opt_str(body.generic_webhook_url, r.get(6));
    let next_sev = body
        .min_severity
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| r.get::<String, _>(7));
    let next_enabled = body.enabled.unwrap_or_else(|| r.get::<bool, _>(8));

    if let Err(err) = sqlx::query(
        "UPDATE contacts
         SET name=$2, role=$3, email=$4, telegram_chat_id=$5, whatsapp_number=$6,
             slack_webhook_url=$7, generic_webhook_url=$8, min_severity=$9, enabled=$10
         WHERE id=$1::uuid",
    )
    .bind(&contact_id)
    .bind(&next_name)
    .bind(&next_role)
    .bind(&next_email)
    .bind(&next_tg)
    .bind(&next_wa)
    .bind(&next_slack)
    .bind(&next_hook)
    .bind(&next_sev)
    .bind(next_enabled)
    .execute(&state.pool)
    .await
    {
        tracing::error!("update_contact db error: {err}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to update contact" })),
        )
            .into_response();
    }

    append_audit(
        &state.pool,
        "operator",
        "update_contact",
        &next_name,
        &format!("contact_id={contact_id} min_severity={next_sev} enabled={next_enabled}"),
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn delete_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let _ = sqlx::query("DELETE FROM contacts WHERE id = $1::uuid")
        .bind(&contact_id)
        .execute(&state.pool)
        .await;
    append_audit(
        &state.pool,
        "operator",
        "delete_contact_erasure",
        &contact_id,
        "Contact PII erased; audit entry retained per DPDP Rule 8",
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn send_test_alert(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let contacts = fetch_alert_targets(&state.pool).await;
    let payload = AlertPayload {
        incident_id: "inc_test_alert".into(),
        severity: "high".into(),
        event_kind: "alert".into(),
        title: "Test Alert from Wardknox Control Plane".into(),
        hostname: "wardknox-control-plane".into(),
        platform: "linux".into(),
        summary: "This verifies your Email, WhatsApp, Telegram, Slack, and Webhook alert routing with PII redaction enabled.".into(),
        recommended_actions: vec!["observe".into()],
    };
    let deliveries =
        dispatch_to_contacts(&state.alert_cfg(), &state.http, &contacts, &payload).await;
    Json(serde_json::json!({ "deliveries": deliveries })).into_response()
}

async fn list_rules(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rules = rules_mgmt::fetch_all_rules(&state.pool).await;
    Json(serde_json::json!({ "rules": rules })).into_response()
}

async fn create_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<rules_mgmt::RuleUpsertInput>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let clean = match rules_mgmt::normalize_and_validate(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    match rules_mgmt::upsert_rule_in_db(&state.pool, &clean, true).await {
        Ok(res) => {
            append_audit(
                &state.pool,
                "operator",
                "create_rule",
                &clean.rule_id,
                &format!("{} ({})", clean.title, clean.severity),
            )
            .await;
            (StatusCode::CREATED, Json(res)).into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.contains("duplicate key") || msg.contains("unique") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, Json(serde_json::json!({ "error": msg }))).into_response()
        }
    }
}

async fn update_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(mut body): Json<rules_mgmt::RuleUpsertInput>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    body.rule_id = rule_id.clone();
    let clean = match rules_mgmt::normalize_and_validate(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    match rules_mgmt::upsert_rule_in_db(&state.pool, &clean, false).await {
        Ok(res) => {
            append_audit(
                &state.pool,
                "operator",
                "update_rule",
                &clean.rule_id,
                &format!("{} ({} / {})", clean.title, clean.severity, clean.status),
            )
            .await;
            Json(res).into_response()
        }
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    if !rules_mgmt::validate_rule_id(&rule_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid rule_id" })),
        )
            .into_response();
    }
    let res = sqlx::query("DELETE FROM rules_state WHERE rule_id=$1")
        .bind(&rule_id)
        .execute(&state.pool)
        .await;
    match res {
        Ok(done) if done.rows_affected() > 0 => {
            rules_mgmt::delete_rule_yaml_from_disk(&rule_id);
            append_audit(
                &state.pool,
                "operator",
                "delete_rule",
                &rule_id,
                "Deleted rule and removed YAML file",
            )
            .await;
            Json(serde_json::json!({ "ok": true, "deleted": rule_id })).into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "rule not found" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct RuleModeBody {
    status: String,
}

async fn update_rule_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(body): Json<RuleModeBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let _ = sqlx::query("UPDATE rules_state SET status=$1, updated_at=now() WHERE rule_id=$2")
        .bind(&body.status)
        .bind(&rule_id)
        .execute(&state.pool)
        .await;
    rules_mgmt::sync_status_change_to_yaml(&state.pool, &rule_id, &body.status).await;
    append_audit(
        &state.pool,
        "operator",
        "update_rule_mode",
        &rule_id,
        &body.status,
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn list_audit(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT id, actor, action, target, detail, prev_hash, entry_hash, created_at FROM audit_log ORDER BY id DESC LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let entries: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>(0),
                "actor": r.get::<String, _>(1),
                "action": r.get::<String, _>(2),
                "target": r.get::<String, _>(3),
                "detail": r.get::<String, _>(4),
                "prev_hash": r.get::<String, _>(5),
                "entry_hash": r.get::<String, _>(6),
                "created_at": r.get::<DateTime<Utc>, _>(7),
            })
        })
        .collect();
    Json(serde_json::json!({ "entries": entries })).into_response()
}

async fn verify_audit_chain(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT id, actor, action, target, detail, prev_hash, entry_hash FROM audit_log ORDER BY id ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let total = rows.len();
    let mut expected_prev = "GENESIS".to_string();
    for r in rows {
        let id: i64 = r.get(0);
        let actor: String = r.get(1);
        let action: String = r.get(2);
        let target: String = r.get(3);
        let detail: String = r.get(4);
        let prev_hash: String = r.get(5);
        let entry_hash: String = r.get(6);

        let computed = hash_str(&format!("{prev_hash}|{actor}|{action}|{target}|{detail}"));
        if prev_hash != expected_prev || computed != entry_hash {
            return Json(serde_json::json!({
                "valid": false,
                "total_entries": total,
                "broken_at_id": id,
                "checked_at": Utc::now(),
            }))
            .into_response();
        }
        expected_prev = entry_hash;
    }

    Json(serde_json::json!({
        "valid": true,
        "total_entries": total,
        "broken_at_id": serde_json::Value::Null,
        "checked_at": Utc::now(),
    }))
    .into_response()
}

async fn compliance_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let pending_cert_in: i64 =
        sqlx::query_scalar("SELECT count(*) FROM incidents WHERE cert_in_status = 'pending'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let pending_dpbi: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incidents WHERE personal_data_breach = true AND dpbi_status IN ('pending', 'initial_sent')",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let open_dsr: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dsr_requests WHERE status IN ('received', 'verifying', 'in_progress')",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let open_grievances: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM grievances WHERE status IN ('open', 'investigating')",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let active_consents: i64 =
        sqlx::query_scalar("SELECT count(*) FROM consent_records WHERE status = 'granted'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);

    Json(serde_json::json!({
        "residency_region": state.compliance_cfg().residency_region,
        "security_log_retention_days": state.compliance_cfg().security_log_retention_days,
        "personal_data_retention_days": state.compliance_cfg().personal_data_retention_days,
        "allow_cross_border_llm": state.compliance_cfg().allow_cross_border_llm,
        "alert_redact_pii": state.alert_cfg().redact_pii,
        "privacy_notice_version": state.compliance_cfg().privacy_notice_version,
        "grievance_sla_days": state.compliance_cfg().grievance_sla_days,
        "dpo": {
            "name": state.compliance_cfg().dpo_name,
            "email": state.compliance_cfg().dpo_email,
            "phone": state.compliance_cfg().dpo_phone,
        },
        "metrics": {
            "pending_cert_in": pending_cert_in,
            "pending_dpbi": pending_dpbi,
            "open_dsr": open_dsr,
            "open_grievances": open_grievances,
            "active_consents": active_consents,
        },
    }))
    .into_response()
}

async fn list_consents(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT id::text, principal_id, principal_name, purpose, notice_version, language, status, lawful_basis, consent_manager_id, granted_at, withdrawn_at
         FROM consent_records ORDER BY granted_at DESC LIMIT 200",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let consents: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<String, _>(0),
                "principal_id": r.get::<String, _>(1),
                "principal_name": r.get::<String, _>(2),
                "purpose": r.get::<String, _>(3),
                "notice_version": r.get::<String, _>(4),
                "language": r.get::<String, _>(5),
                "status": r.get::<String, _>(6),
                "lawful_basis": r.get::<String, _>(7),
                "consent_manager_id": r.get::<Option<String>, _>(8),
                "granted_at": r.get::<DateTime<Utc>, _>(9),
                "withdrawn_at": r.get::<Option<DateTime<Utc>>, _>(10),
            })
        })
        .collect();
    Json(serde_json::json!({ "consents": consents })).into_response()
}

#[derive(Deserialize)]
struct CreateConsentBody {
    principal_id: String,
    principal_name: String,
    purpose: String,
    language: Option<String>,
    lawful_basis: Option<String>,
    consent_manager_id: Option<String>,
}

async fn create_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateConsentBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let id: String = sqlx::query_scalar(
        "INSERT INTO consent_records (tenant_id, principal_id, principal_name, purpose, notice_version, language, status, lawful_basis, consent_manager_id)
         VALUES ($1::uuid,$2,$3,$4,$5,$6,'granted',$7,$8) RETURNING id::text",
    )
    .bind(DEFAULT_TENANT)
    .bind(&body.principal_id)
    .bind(&body.principal_name)
    .bind(&body.purpose)
    .bind(&state.compliance_cfg().privacy_notice_version)
    .bind(body.language.unwrap_or_else(|| "en".into()))
    .bind(body.lawful_basis.unwrap_or_else(|| "dpdp_consent".into()))
    .bind(&body.consent_manager_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or_default();

    append_audit(
        &state.pool,
        "operator",
        "grant_consent",
        &body.principal_id,
        &body.purpose,
    )
    .await;
    Json(serde_json::json!({ "ok": true, "id": id })).into_response()
}

async fn withdraw_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(consent_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let _ = sqlx::query(
        "UPDATE consent_records SET status='withdrawn', withdrawn_at=now() WHERE id=$1::uuid",
    )
    .bind(&consent_id)
    .execute(&state.pool)
    .await;
    append_audit(
        &state.pool,
        "data_principal",
        "withdraw_consent",
        &consent_id,
        "Consent withdrawn via compliance portal",
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn list_dsr(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT request_id, principal_email, request_type, status, detail, nominee_name, resolution_note, due_at, created_at
         FROM dsr_requests ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let requests: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "request_id": r.get::<String, _>(0),
                "principal_email": r.get::<String, _>(1),
                "request_type": r.get::<String, _>(2),
                "status": r.get::<String, _>(3),
                "detail": r.get::<String, _>(4),
                "nominee_name": r.get::<Option<String>, _>(5),
                "resolution_note": r.get::<Option<String>, _>(6),
                "due_at": r.get::<DateTime<Utc>, _>(7),
                "created_at": r.get::<DateTime<Utc>, _>(8),
            })
        })
        .collect();
    Json(serde_json::json!({ "requests": requests })).into_response()
}

#[derive(Deserialize)]
struct CreateDsrBody {
    principal_email: String,
    request_type: String,
    detail: Option<String>,
    nominee_name: Option<String>,
}

async fn create_dsr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateDsrBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let req_id = format!("dsr_{}", &Uuid::new_v4().simple().to_string()[..8]);
    let due_at = Utc::now() + Duration::days(30); // GDPR Art. 12(3) 30-day SLA
    let _ = sqlx::query(
        "INSERT INTO dsr_requests (request_id, tenant_id, principal_email, request_type, detail, nominee_name, due_at)
         VALUES ($1,$2::uuid,$3,$4,$5,$6,$7)",
    )
    .bind(&req_id)
    .bind(DEFAULT_TENANT)
    .bind(&body.principal_email)
    .bind(&body.request_type)
    .bind(body.detail.unwrap_or_default())
    .bind(&body.nominee_name)
    .bind(due_at)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "data_principal",
        "create_dsr",
        &req_id,
        &body.request_type,
    )
    .await;
    Json(serde_json::json!({ "ok": true, "request_id": req_id, "due_at": due_at })).into_response()
}

#[derive(Deserialize)]
struct UpdateDsrStatusBody {
    status: String,
    resolution_note: Option<String>,
}

async fn update_dsr_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
    Json(body): Json<UpdateDsrStatusBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let _ = sqlx::query(
        "UPDATE dsr_requests SET status=$1, resolution_note=COALESCE($2, resolution_note), updated_at=now() WHERE request_id=$3",
    )
    .bind(&body.status)
    .bind(&body.resolution_note)
    .bind(&request_id)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "dpo",
        "update_dsr_status",
        &request_id,
        &body.status,
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn export_principal_data(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(email): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let contacts: Vec<serde_json::Value> = sqlx::query(
        "SELECT id::text, name, role, email, min_severity, enabled, consent_status, consent_notice_version FROM contacts WHERE lower(email) = lower($1)",
    )
    .bind(&email)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "contact_id": r.get::<String, _>(0),
            "name": r.get::<String, _>(1),
            "role": r.get::<String, _>(2),
            "email": r.get::<Option<String>, _>(3),
            "min_severity": r.get::<String, _>(4),
            "enabled": r.get::<bool, _>(5),
            "consent_status": r.get::<String, _>(6),
            "consent_notice_version": r.get::<String, _>(7),
        })
    })
    .collect();

    let consents: Vec<serde_json::Value> = sqlx::query(
        "SELECT id::text, purpose, notice_version, language, status, granted_at, withdrawn_at FROM consent_records WHERE lower(principal_id) = lower($1)",
    )
    .bind(&email)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "id": r.get::<String, _>(0),
            "purpose": r.get::<String, _>(1),
            "notice_version": r.get::<String, _>(2),
            "language": r.get::<String, _>(3),
            "status": r.get::<String, _>(4),
            "granted_at": r.get::<DateTime<Utc>, _>(5),
            "withdrawn_at": r.get::<Option<DateTime<Utc>>, _>(6),
        })
    })
    .collect();

    append_audit(
        &state.pool,
        "dpo",
        "export_principal_data",
        &email,
        "DPDP Sec. 11 / GDPR Art. 20 portability export",
    )
    .await;

    Json(serde_json::json!({
        "principal_email": email,
        "exported_at": Utc::now(),
        "standard": "DPDP Sec. 11 / GDPR Art. 15 & 20",
        "contacts": contacts,
        "consents": consents,
        "retention_note": "Security & audit logs are retained for >=365 days per DPDP Rules 2025 Rule 8.",
    }))
    .into_response()
}

async fn list_grievances(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT ticket_id, complainant_email, category, description, status, resolution_note, assigned_to, due_at, created_at, resolved_at
         FROM grievances ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let grievances: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "ticket_id": r.get::<String, _>(0),
                "complainant_email": r.get::<String, _>(1),
                "category": r.get::<String, _>(2),
                "description": r.get::<String, _>(3),
                "status": r.get::<String, _>(4),
                "resolution_note": r.get::<Option<String>, _>(5),
                "assigned_to": r.get::<String, _>(6),
                "due_at": r.get::<DateTime<Utc>, _>(7),
                "created_at": r.get::<DateTime<Utc>, _>(8),
                "resolved_at": r.get::<Option<DateTime<Utc>>, _>(9),
            })
        })
        .collect();
    Json(serde_json::json!({ "grievances": grievances })).into_response()
}

#[derive(Deserialize)]
struct CreateGrievanceBody {
    complainant_email: String,
    category: String,
    description: String,
}

async fn create_grievance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateGrievanceBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let ticket_id = format!("grv_{}", &Uuid::new_v4().simple().to_string()[..8]);
    let due_at = Utc::now() + Duration::days(state.compliance_cfg().grievance_sla_days);
    let _ = sqlx::query(
        "INSERT INTO grievances (ticket_id, tenant_id, complainant_email, category, description, assigned_to, due_at)
         VALUES ($1,$2::uuid,$3,$4,$5,$6,$7)",
    )
    .bind(&ticket_id)
    .bind(DEFAULT_TENANT)
    .bind(&body.complainant_email)
    .bind(&body.category)
    .bind(&body.description)
    .bind(&state.compliance_cfg().dpo_name)
    .bind(due_at)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "data_principal",
        "create_grievance",
        &ticket_id,
        &body.category,
    )
    .await;
    Json(serde_json::json!({ "ok": true, "ticket_id": ticket_id, "due_at": due_at })).into_response()
}

#[derive(Deserialize)]
struct UpdateGrievanceStatusBody {
    status: String,
    resolution_note: Option<String>,
}

async fn update_grievance_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<String>,
    Json(body): Json<UpdateGrievanceStatusBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let resolved_at = if body.status == "resolved" {
        Some(Utc::now())
    } else {
        None
    };
    let _ = sqlx::query(
        "UPDATE grievances SET status=$1, resolution_note=COALESCE($2, resolution_note), resolved_at=COALESCE($3, resolved_at) WHERE ticket_id=$4",
    )
    .bind(&body.status)
    .bind(&body.resolution_note)
    .bind(resolved_at)
    .bind(&ticket_id)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "dpo",
        "update_grievance_status",
        &ticket_id,
        &body.status,
    )
    .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn list_ropa(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let rows = sqlx::query(
        "SELECT id, activity_name, role, data_categories, purpose, lawful_basis, processors, residency_region, retention_policy, safeguards
         FROM ropa_entries ORDER BY activity_name ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let entries: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<String, _>(0),
                "activity_name": r.get::<String, _>(1),
                "role": r.get::<String, _>(2),
                "data_categories": r.get::<serde_json::Value, _>(3),
                "purpose": r.get::<String, _>(4),
                "lawful_basis": r.get::<String, _>(5),
                "processors": r.get::<String, _>(6),
                "residency_region": r.get::<String, _>(7),
                "retention_policy": r.get::<String, _>(8),
                "safeguards": r.get::<String, _>(9),
            })
        })
        .collect();
    Json(serde_json::json!({ "entries": entries })).into_response()
}

fn severity_at_least(sev: &str, min_sev: &str) -> bool {
    let rank = |s: &str| match s.to_ascii_lowercase().as_str() {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 2,
    };
    rank(sev) >= rank(min_sev)
}

fn truncate_json_str(v: &serde_json::Value, max_chars: usize) -> serde_json::Value {
    let s = serde_json::to_string(v).unwrap_or_default();
    if s.len() <= max_chars {
        return v.clone();
    }
    let truncated: String = s.chars().take(max_chars).collect();
    serde_json::json!({ "truncated": true, "preview": truncated })
}

fn parse_diagnostic_check(item: &serde_json::Value) -> Option<(agent_core::DiagnosticCommand, String, serde_json::Value)> {
    let check = item.get("check").and_then(|v| v.as_str())?;
    let cmd = match check {
        "list_processes" => agent_core::DiagnosticCommand::ListProcesses {
            limit: item.get("limit").and_then(|v| v.as_u64()).unwrap_or(40).clamp(1, 200) as usize,
        },
        "inspect_process_details" => agent_core::DiagnosticCommand::InspectProcessDetails {
            pid: item.get("pid").and_then(|v| v.as_u64()).filter(|p| *p >= 1)? as u32,
        },
        "list_listening_ports" => agent_core::DiagnosticCommand::ListListeningPorts,
        "list_outbound_connections" => agent_core::DiagnosticCommand::ListOutboundConnections {
            limit: item.get("limit").and_then(|v| v.as_u64()).unwrap_or(60).clamp(1, 200) as usize,
        },
        "tail_auth_log" => agent_core::DiagnosticCommand::TailAuthLog {
            lines: item.get("lines").and_then(|v| v.as_u64()).unwrap_or(80).clamp(1, 200) as usize,
        },
        "tail_web_log" => agent_core::DiagnosticCommand::TailWebLog {
            path: item.get("path").and_then(|v| v.as_str())?.to_string(),
            lines: item.get("lines").and_then(|v| v.as_u64()).unwrap_or(80).clamp(1, 200) as usize,
        },
        "inspect_file_hash" => agent_core::DiagnosticCommand::InspectFileHash {
            path: item.get("path").and_then(|v| v.as_str())?.to_string(),
        },
        "inspect_file_snippet" => agent_core::DiagnosticCommand::InspectFileSnippet {
            path: item.get("path").and_then(|v| v.as_str())?.to_string(),
            lines: item.get("lines").and_then(|v| v.as_u64()).unwrap_or(80).clamp(1, 200) as usize,
        },
        "list_recent_files" => agent_core::DiagnosticCommand::ListRecentFiles {
            dir: item.get("dir").and_then(|v| v.as_str())?.to_string(),
            hours: item.get("hours").and_then(|v| v.as_u64()).unwrap_or(24).clamp(1, 168),
        },
        "inspect_service" => agent_core::DiagnosticCommand::InspectService {
            service_name: item.get("service_name").and_then(|v| v.as_str())?.to_string(),
        },
        "check_persistence" => agent_core::DiagnosticCommand::CheckPersistence,
        "check_exposed_files" => agent_core::DiagnosticCommand::CheckExposedFiles {
            web_roots: item
                .get("web_roots")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default(),
        },
        "run_posture_scan" => agent_core::DiagnosticCommand::RunPostureScan,
        _ => return None,
    };
    let canonical_json = serde_json::to_value(&cmd).unwrap_or_default();
    let dedup_key = serde_json::to_string(&canonical_json).unwrap_or_default();
    Some((cmd, dedup_key, canonical_json))
}

async fn queue_and_wait_diagnostic(
    state: &AppState,
    agent_id: &str,
    diag: agent_core::DiagnosticCommand,
) -> (String, serde_json::Value) {
    let cmd_id = format!("cmd_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let expires_at = Utc::now() + Duration::seconds(90);
    let mut cmd = SignedCommand {
        command_id: cmd_id.clone(),
        agent_id: agent_id.to_string(),
        payload: SignedCommandType::Diagnostic(diag),
        expires_at,
        issued_by: "ai-investigator".into(),
        human_approved: false, // Read-only diagnostics only — never executes mutations.
        signature_hex: String::new(),
    };
    let sig = state.signing_key.sign(&cmd.signing_message());
    cmd.signature_hex = hex::encode(sig.to_bytes());
    let payload_json = serde_json::to_value(&cmd.payload).unwrap_or_default();

    let ins = sqlx::query(
        "INSERT INTO signed_commands (command_id, agent_id, command_type, payload_json, expires_at, issued_by, human_approved, signature_hex)
         VALUES ($1,$2,'diagnostic',$3,$4,'ai-investigator',false,$5)",
    )
    .bind(&cmd_id)
    .bind(agent_id)
    .bind(&payload_json)
    .bind(expires_at)
    .bind(&cmd.signature_hex)
    .execute(&state.pool)
    .await;
    if ins.is_err() {
        return ("failed".into(), serde_json::json!({ "error": "failed to queue diagnostic command" }));
    }

    append_audit(
        &state.pool,
        "ai-investigator",
        "auto_diagnostic_check",
        agent_id,
        &format!("{cmd_id} {}", payload_json.get("check").and_then(|v| v.as_str()).unwrap_or("diagnostic")),
    )
    .await;

    // Poll Postgres up to 45s for the agent to execute and ack the read-only check.
    for _ in 0..45 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let row = sqlx::query(
            "SELECT status, COALESCE(result_json, '{}'::jsonb) FROM signed_commands WHERE command_id=$1",
        )
        .bind(&cmd_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
        if let Some(r) = row {
            let status: String = r.get(0);
            if status != "pending" && status != "delivered" {
                let result: serde_json::Value = r.get(1);
                return (status, result);
            }
        }
    }
    (
        "timeout".into(),
        serde_json::json!({ "error": "agent did not reply within 45s (check if agent service is online)" }),
    )
}

async fn run_automated_investigation(
    state: AppState,
    incident_id: String,
    initial_event: Option<SecurityEvent>,
    notify_contacts: bool,
) {
    let inc_row = sqlx::query(
        "SELECT agent_id, hostname, platform, title, severity, rule_id, evidence_event_ids
         FROM incidents WHERE incident_id=$1",
    )
    .bind(&incident_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let Some(r) = inc_row else {
        return;
    };
    let agent_id: String = r.get(0);
    let hostname: String = r.get(1);
    let platform: String = r.get(2);
    let title: String = r.get(3);
    let orig_severity: String = r.get(4);
    let rule_id: String = r.get(5);
    let ev_ids_json: serde_json::Value = r.get(6);

    let events_payload = if let Some(evt) = initial_event {
        vec![serde_json::to_value(evt).unwrap_or_default()]
    } else {
        let first_id = ev_ids_json
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or(&incident_id)
            .to_string();
        vec![serde_json::json!({
            "id": first_id,
            "category": "rule_match",
            "severity": orig_severity,
            "summary": title,
            "fields": { "rule_id": rule_id },
        })]
    };

    let (_, _, max_rounds) = state.investigation_cfg();
    let max_rounds = max_rounds.clamp(1, 50);

    let _ = sqlx::query(
        "UPDATE incidents SET investigation_status='in_progress', investigation_rounds=0, investigation_updated_at=now(), updated_at=now() WHERE incident_id=$1",
    )
    .bind(&incident_id)
    .execute(&state.pool)
    .await;

    let mut evidence_history: Vec<serde_json::Value> = Vec::new();
    let mut timeline: Vec<serde_json::Value> = Vec::new();
    let mut seen_checks: HashSet<String> = HashSet::new();
    let mut final_report: Option<serde_json::Value> = None;
    let mut total_prompt: i32 = 0;
    let mut total_completion: i32 = 0;
    let mut total_reasoning: i32 = 0;
    let mut total_tokens: i32 = 0;
    let mut total_cost: f64 = 0.0;
    let mut last_provider = String::new();
    let mut rounds_done: u32 = 0;
    let mut force_next = false;

    for round in 1..=max_rounds {
        rounds_done = round;
        let force_conclude = force_next || round == max_rounds;
        let llm_url = format!("{}/investigate", state.llm_url().trim_end_matches('/'));
        let req_body = serde_json::json!({
            "incident_id": incident_id,
            "hostname": hostname,
            "platform": platform,
            "round_number": round,
            "max_rounds": max_rounds,
            "force_conclude": force_conclude,
            "events": events_payload,
            "evidence_history": evidence_history,
        });

        let mut builder = state
            .http
            .post(&llm_url)
            .timeout(std::time::Duration::from_secs(75))
            .json(&req_body);
        if let Ok(tok) = std::env::var("LLM_INTERNAL_API_KEY") {
            let tok = tok.trim();
            if !tok.is_empty() {
                builder = builder.bearer_auth(tok);
            }
        }

        let resp_json: Option<serde_json::Value> = match builder.send().await {
            Ok(resp) => resp.json::<serde_json::Value>().await.ok(),
            Err(err) => {
                tracing::warn!("LLM investigate call failed on {incident_id} round {round}: {err}");
                None
            }
        };

        let Some(val) = resp_json else {
            break;
        };

        if let Some(pu) = val.get("provider_used").and_then(|v| v.as_str()) {
            last_provider = pu.to_string();
        }
        if let Some(u) = val.get("token_usage") {
            let pt = u.get("prompt_tokens").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let ct = u.get("completion_tokens").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let rt = u.get("reasoning_tokens").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let tt = u.get("total_tokens").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let cost = u.get("estimated_cost_usd").and_then(|v| v.as_f64()).unwrap_or(0.0);
            if tt > 0 {
                total_prompt = total_prompt.saturating_add(pt);
                total_completion = total_completion.saturating_add(ct);
                total_reasoning = total_reasoning.saturating_add(rt);
                total_tokens = total_tokens.saturating_add(tt);
                total_cost += cost;
                let (prov, model) = last_provider.split_once(':').unwrap_or(("llm", "unknown"));
                let _ = sqlx::query(
                    "INSERT INTO llm_usage_events (incident_id, agent_id, provider, model, call_kind, prompt_tokens, completion_tokens, reasoning_tokens, total_tokens, estimated_cost_usd)
                     VALUES ($1,$2,$3,$4,'investigate',$5,$6,$7,$8,$9)",
                )
                .bind(&incident_id)
                .bind(&agent_id)
                .bind(prov)
                .bind(model)
                .bind(pt)
                .bind(ct)
                .bind(rt)
                .bind(tt)
                .bind(cost)
                .execute(&state.pool)
                .await;
            }
        }

        let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("complete");
        let reasoning = val.get("reasoning").and_then(|v| v.as_str()).unwrap_or("").to_string();

        if status == "complete" || force_conclude {
            final_report = val.get("report").cloned();
            timeline.push(serde_json::json!({
                "round": round,
                "kind": "conclusion",
                "reasoning": reasoning,
                "checks": [],
                "timestamp": Utc::now(),
            }));
            break;
        }

        let requested = val
            .get("requested_checks")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut round_checks_ui: Vec<serde_json::Value> = Vec::new();
        let mut ran_new = false;

        for item in requested.iter().take(4) {
            let Some((diag, dedup_key, canonical_json)) = parse_diagnostic_check(item) else {
                continue;
            };
            if !seen_checks.insert(dedup_key) {
                continue; // Duplicate-check breaker prevents spinning without capping genuine depth.
            }
            ran_new = true;
            let (check_status, raw_out) = queue_and_wait_diagnostic(&state, &agent_id, diag).await;
            let safe_out = truncate_json_str(&raw_out, 8000);
            let check_name = canonical_json
                .get("check")
                .and_then(|v| v.as_str())
                .unwrap_or("diagnostic")
                .to_string();
            evidence_history.push(serde_json::json!({
                "round": round,
                "check": check_name,
                "params": canonical_json,
                "status": check_status,
                "output": safe_out,
            }));
            round_checks_ui.push(serde_json::json!({
                "check": check_name,
                "params": canonical_json,
                "status": check_status,
                "output": truncate_json_str(&raw_out, 3000),
            }));
        }

        timeline.push(serde_json::json!({
            "round": round,
            "kind": "evidence_gathering",
            "reasoning": reasoning,
            "checks": round_checks_ui,
            "timestamp": Utc::now(),
        }));

        // Persist incremental progress so the POC sees live investigation rounds in /incidents.
        let progress_doc = serde_json::json!({
            "timeline": timeline,
            "report": serde_json::Value::Null,
        });
        let _ = sqlx::query(
            "UPDATE incidents SET investigation_rounds=$1, investigation_report_json=$2, investigation_updated_at=now(), updated_at=now() WHERE incident_id=$3",
        )
        .bind(round as i32)
        .bind(&progress_doc)
        .bind(&incident_id)
        .execute(&state.pool)
        .await;

        if !ran_new {
            force_next = true;
        }
    }

    let report_val = final_report.unwrap_or_else(|| {
        serde_json::json!({
            "verdict": "inconclusive",
            "severity": orig_severity,
            "confidence": 0.5,
            "executive_summary": format!("Investigation stopped after {rounds_done} round(s) without a final LLM report. Review collected evidence timeline."),
            "what_happened": title,
            "root_cause_findings": [format!("{} forensic check(s) gathered.", evidence_history.len())],
            "recommended_actions": ["observe"],
            "poc_immediate_steps": ["Inspect the diagnostic timeline in Wardknox and verify the host manually."],
            "poc_recovery_steps": [],
            "risk_if_ignored": "Potential unconfirmed threat on server.",
            "needs_human": true,
        })
    });

    let verdict = report_val
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("inconclusive")
        .to_string();
    let new_sev = report_val
        .get("severity")
        .and_then(|v| v.as_str())
        .unwrap_or(&orig_severity);
    let effective_sev = if severity_at_least(new_sev, &orig_severity) {
        new_sev.to_string()
    } else {
        orig_severity.clone()
    };
    let exec_summary = report_val
        .get("executive_summary")
        .and_then(|v| v.as_str())
        .unwrap_or(&title)
        .to_string();
    let confidence = report_val
        .get("confidence")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.65) as f32;
    let rec_actions: Vec<String> = report_val
        .get("recommended_actions")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["observe".into()]);
    let mitre: Vec<String> = report_val
        .get("mitre_attack")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let combined_doc = serde_json::json!({
        "timeline": timeline,
        "report": report_val,
        "provider_used": last_provider,
        "total_tokens_used": total_tokens,
        "estimated_cost_usd": total_cost,
        "checks_executed": evidence_history.len(),
    });

    let _ = sqlx::query(
        "UPDATE incidents
         SET investigation_status='completed',
             investigation_verdict=$2,
             investigation_rounds=$3,
             investigation_report_json=$4,
             investigation_updated_at=now(),
             severity=$5,
             llm_summary=$6,
             llm_confidence=$7,
             mitre_attack=CASE WHEN jsonb_array_length($8::jsonb) > 0 THEN $8::jsonb ELSE mitre_attack END,
             recommended_actions=$9::jsonb,
             needs_human=true,
             llm_prompt_tokens=llm_prompt_tokens + $10,
             llm_completion_tokens=llm_completion_tokens + $11,
             llm_reasoning_tokens=llm_reasoning_tokens + $12,
             llm_total_tokens=llm_total_tokens + $13,
             llm_estimated_cost_usd=llm_estimated_cost_usd + $14,
             updated_at=now()
         WHERE incident_id=$1",
    )
    .bind(&incident_id)
    .bind(&verdict)
    .bind(rounds_done as i32)
    .bind(&combined_doc)
    .bind(&effective_sev)
    .bind(&exec_summary)
    .bind(confidence)
    .bind(serde_json::json!(mitre))
    .bind(serde_json::json!(rec_actions))
    .bind(total_prompt)
    .bind(total_completion)
    .bind(total_reasoning)
    .bind(total_tokens)
    .bind(total_cost)
    .execute(&state.pool)
    .await;

    append_audit(
        &state.pool,
        "ai-investigator",
        "investigation_completed",
        &incident_id,
        &format!("verdict={verdict} rounds={rounds_done} checks={} tokens={total_tokens}", evidence_history.len()),
    )
    .await;

    // Build detailed POC-ready notification once per new incident (skip re-emailing on manual re-runs).
    if notify_contacts {
    let contacts = fetch_alert_targets(&state.pool).await;
    if !contacts.is_empty() {
        let what_happened = report_val.get("what_happened").and_then(|v| v.as_str()).unwrap_or("");
        let findings = report_val
            .get("root_cause_findings")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| format!("- {s}")).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        let steps = report_val
            .get("poc_immediate_steps")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).enumerate().map(|(i, s)| format!("{}. {s}", i + 1)).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        let risk = report_val.get("risk_if_ignored").and_then(|v| v.as_str()).unwrap_or("");

        let mut poc_summary = format!(
            "Verdict: {} ({} round(s), {} forensic check(s))\n\n{}",
            verdict.to_uppercase(),
            rounds_done,
            evidence_history.len(),
            exec_summary
        );
        if !what_happened.is_empty() {
            poc_summary.push_str(&format!("\n\nWhat Happened:\n{what_happened}"));
        }
        if !findings.is_empty() {
            poc_summary.push_str(&format!("\n\nKey Findings:\n{findings}"));
        }
        if !steps.is_empty() {
            poc_summary.push_str(&format!("\n\nWhat You Need To Do:\n{steps}"));
        }
        if !risk.is_empty() {
            poc_summary.push_str(&format!("\n\nRisk If Ignored:\n{risk}"));
        }

        let payload = AlertPayload {
            incident_id: incident_id.clone(),
            severity: effective_sev,
            event_kind: "investigated".into(),
            title: format!("[{}] {title}", verdict.to_uppercase()),
            hostname,
            platform,
            summary: poc_summary,
            recommended_actions: rec_actions,
        };
        let deliveries = dispatch_to_contacts(&state.alert_cfg(), &state.http, &contacts, &payload).await;
        for d in deliveries {
            let _ = sqlx::query(
                "INSERT INTO alert_deliveries (incident_id, contact_id, channel, destination, status, error) VALUES ($1,$2::uuid,$3,$4,$5,$6)",
            )
            .bind(&incident_id)
            .bind(&d.contact_id)
            .bind(&d.channel)
            .bind(&d.destination)
            .bind(&d.status)
            .bind(&d.error)
            .execute(&state.pool)
            .await;
        }
    }
    }
}

async fn trigger_incident_investigation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let exists: Option<String> = sqlx::query_scalar("SELECT investigation_status FROM incidents WHERE incident_id=$1")
        .bind(&incident_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(cur_status) = exists else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "incident not found" })),
        )
            .into_response();
    };
    if cur_status == "in_progress" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "investigation already in progress" })),
        )
            .into_response();
    }
    let st_clone = state.clone();
    let inc_clone = incident_id.clone();
    tokio::spawn(async move {
        run_automated_investigation(st_clone, inc_clone, None, false).await;
    });
    append_audit(&state.pool, "operator", "trigger_ai_investigation", &incident_id, "manual start").await;
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "ok": true, "incident_id": incident_id, "status": "in_progress" })),
    )
        .into_response()
}
// ---------------------------------------------------------------------------

fn resolve_agent_binary_path(canonical: &str) -> Option<std::path::PathBuf> {
    let releases_dir = config_store::load_effective_config().releases_dir;
    let candidate = std::path::PathBuf::from(&releases_dir).join(canonical);
    if candidate.is_file() {
        return Some(candidate);
    }
    // Convenience fallback for local dev builds
    let fallback = match canonical {
        "wardknox-agent-windows-amd64.exe" => Some("target/release/wardknox-agent.exe"),
        "wardknox-agent-linux-amd64" if cfg!(target_os = "linux") => {
            Some("target/release/wardknox-agent")
        }
        _ => None,
    };
    fallback
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_file())
}

fn rules_dir_path() -> std::path::PathBuf {
    std::path::PathBuf::from(config_store::load_effective_config().rules_dir)
}

async fn serve_ubuntu_installer() -> Response {
    let script = r#"#!/usr/bin/env bash
# Wardknox Security Agent — One-Line Ubuntu/Debian Remote Installer
# Usage: curl -fsSL https://YOUR_SERVER/install/ubuntu.sh | sudo bash -s -- --server https://YOUR_SERVER --token sent_enr_xxx
set -euo pipefail

SERVER_URL=""
ENROLL_TOKEN=""
ARCH_OVERRIDE=""
CONFIG_DIR="/etc/wardknox"
DATA_DIR="/var/lib/wardknox"
BIN_PATH="/usr/local/bin/wardknox-agent"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_URL="${2%/}"; shift 2 ;;
    --token) ENROLL_TOKEN="$2"; shift 2 ;;
    --arch) ARCH_OVERRIDE="$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$SERVER_URL" || -z "$ENROLL_TOKEN" ]]; then
  echo "Usage: curl -fsSL <SERVER>/install/ubuntu.sh | sudo bash -s -- --server <URL> --token <ENROLLMENT_TOKEN>" >&2
  exit 1
fi

if [[ -n "$ARCH_OVERRIDE" ]]; then
  ARCH="$ARCH_OVERRIDE"
else
  case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "Unsupported CPU architecture: $(uname -m)" >&2; exit 1 ;;
  esac
fi

BIN_NAME="wardknox-agent-linux-${ARCH}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/4] Downloading ${BIN_NAME} from ${SERVER_URL}..."
curl -fsSL "${SERVER_URL}/install/bin/${BIN_NAME}" -o "${TMP_DIR}/${BIN_NAME}"
if curl -fsSL "${SERVER_URL}/install/bin/${BIN_NAME}.sha256" -o "${TMP_DIR}/${BIN_NAME}.sha256"; then
  (cd "$TMP_DIR" && sha256sum -c "${BIN_NAME}.sha256")
fi

mkdir -p "$CONFIG_DIR" "$DATA_DIR/rules" "$DATA_DIR/quarantine"
install -m 0755 "${TMP_DIR}/${BIN_NAME}" "$BIN_PATH"

echo "[2/4] Downloading detection rules..."
RULE_LIST="$(curl -fsSL "${SERVER_URL}/install/rules" | tr -d '[]"\r ' | tr ',' '\n' | grep -E '\.yaml$' || true)"
for rule in $RULE_LIST; do
  curl -fsSL "${SERVER_URL}/install/rules/${rule}" -o "${DATA_DIR}/rules/${rule}"
done

echo "[3/4] Enrolling agent..."
"$BIN_PATH" --config "$CONFIG_DIR/wardknox-agent.toml" enroll \
  --server "$SERVER_URL" \
  --token "$ENROLL_TOKEN"
chmod 600 "$CONFIG_DIR/wardknox-agent.toml"
chmod 700 "$DATA_DIR/quarantine"

echo "[4/4] Installing systemd service..."
cat >/etc/systemd/system/wardknox-agent.service <<EOF
[Unit]
Description=Wardknox AI Security Platform Agent (Outbound-Only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_PATH --config $CONFIG_DIR/wardknox-agent.toml run
Restart=always
RestartSec=5
NoNewPrivileges=no
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wardknox-agent
echo "Wardknox agent installed and running in ALERT-ONLY mode."
echo "Emergency kill switch: sudo touch $CONFIG_DIR/KILL_SWITCH"
"#;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
        .into_response()
}

async fn serve_windows_installer() -> Response {
    let script = r#"<#
.SYNOPSIS
  Wardknox Security Agent — One-Line Windows Server Remote Installer
.EXAMPLE
  & ([scriptblock]::Create((irm 'https://YOUR_SERVER/install/windows.ps1'))) -Server 'https://YOUR_SERVER' -Token 'sent_enr_xxx'
#>
param(
  [Parameter(Mandatory=$true)][string]$Server,
  [Parameter(Mandatory=$true)][string]$Token
)

$ErrorActionPreference = "Stop"
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
  Write-Host "ERROR: Please run this installer in PowerShell AS ADMINISTRATOR (Right-click PowerShell -> Run as administrator)." -ForegroundColor Red
  exit 1
}
$Server = $Server.TrimEnd('/')
$ConfigDir = "C:\ProgramData\Wardknox"
$RulesDir = "$ConfigDir\rules"
$QuarantineDir = "$ConfigDir\quarantine"
$InstallDir = "$env:ProgramFiles\Wardknox"
$InstalledBin = "$InstallDir\wardknox-agent.exe"
$BinName = "wardknox-agent-windows-amd64.exe"
$TmpBin = Join-Path $env:TEMP $BinName

New-Item -ItemType Directory -Force -Path $ConfigDir, $RulesDir, $QuarantineDir, $InstallDir | Out-Null

Write-Host "[1/4] Downloading $BinName from $Server..." -ForegroundColor Cyan
Invoke-WebRequest -UseBasicParsing -Uri "$Server/install/bin/$BinName" -OutFile $TmpBin
try {
  $ExpectedLine = (Invoke-WebRequest -UseBasicParsing -Uri "$Server/install/bin/$BinName.sha256").Content.Trim()
  $ExpectedHash = ($ExpectedLine -split '\s+')[0].ToUpper()
  $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $TmpBin).Hash.ToUpper()
  if ($ExpectedHash -and ($ActualHash -ne $ExpectedHash)) {
    throw "SHA-256 verification failed! Expected $ExpectedHash, got $ActualHash"
  }
  Write-Host "SHA-256 verified: $ActualHash" -ForegroundColor Green
} catch {
  if ($_.Exception.Message -like "SHA-256 verification failed*") { throw }
}
Copy-Item -Force $TmpBin $InstalledBin
Remove-Item -Force $TmpBin -ErrorAction SilentlyContinue

Write-Host "[2/4] Downloading detection rules..." -ForegroundColor Cyan
$RuleManifest = Invoke-RestMethod -Uri "$Server/install/rules"
foreach ($rule in $RuleManifest.rules) {
  if ($rule -match '^[a-zA-Z0-9._-]+\.yaml$') {
    Invoke-WebRequest -UseBasicParsing -Uri "$Server/install/rules/$rule" -OutFile (Join-Path $RulesDir $rule)
  }
}

Write-Host "[3/4] Enrolling agent..." -ForegroundColor Cyan
& $InstalledBin --config "$ConfigDir\wardknox-agent.toml" enroll --server $Server --token $Token

Write-Host "[4/4] Installing Windows Service..." -ForegroundColor Cyan
$ServiceName = "WardknoxAgent"
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
  Stop-Service -Name $ServiceName -Force
  sc.exe delete $ServiceName | Out-Null
}

New-Service -Name $ServiceName `
  -BinaryPathName "`"$InstalledBin`" --config `"$ConfigDir\wardknox-agent.toml`" run" `
  -DisplayName "Wardknox Security Agent" `
  -StartupType Automatic `
  -Description "Lightweight outbound-only security monitoring & response agent." | Out-Null

Start-Service -Name $ServiceName
Write-Host "Wardknox Windows agent installed and running in ALERT-ONLY mode." -ForegroundColor Green
Write-Host "Emergency kill switch: New-Item $ConfigDir\KILL_SWITCH -ItemType File"
"#;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        script,
    )
        .into_response()
}

async fn serve_agent_binary(Path(name): Path<String>) -> Response {
    let is_sha = name.ends_with(".sha256");
    let canonical = name.strip_suffix(".sha256").unwrap_or(&name);
    let allowed = [
        "wardknox-agent-windows-amd64.exe",
        "wardknox-agent-linux-amd64",
        "wardknox-agent-linux-arm64",
    ];
    if !allowed.contains(&canonical) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "unknown agent binary artifact" })),
        )
            .into_response();
    }
    let Some(path) = resolve_agent_binary_path(canonical) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("binary '{canonical}' not staged on this server yet"),
                "hint": "Build with `cargo build --release -p wardknox-agent` and copy into ./releases/ (or set WARDKNOX_RELEASES_DIR)."
            })),
        )
            .into_response();
    };
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to read staged binary" })),
        )
            .into_response();
    };
    if is_sha {
        let digest = hex::encode(Sha256::digest(&bytes));
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            format!("{digest}  {canonical}\n"),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{canonical}\""),
            ),
        ],
        bytes,
    )
        .into_response()
}

async fn list_install_rules() -> Response {
    let dir = rules_dir_path();
    let mut rules = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".yaml")
                && !name.contains('/')
                && !name.contains('\\')
                && !name.contains("..")
            {
                rules.push(name);
            }
        }
    }
    rules.sort();
    Json(serde_json::json!({ "rules": rules })).into_response()
}

async fn serve_install_rule(Path(name): Path<String>) -> Response {
    let valid = name.ends_with(".yaml")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if !valid {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid rule filename" })),
        )
            .into_response();
    }
    let path = rules_dir_path().join(&name);
    match tokio::fs::read_to_string(&path).await {
        Ok(content) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
            content,
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "rule not found" })),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Unified Platform Configuration Endpoints (UI-configurable + .env fallback)
// ---------------------------------------------------------------------------

async fn get_system_config(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let cfg = config_store::load_effective_config();
    Json(config_store::public_view(
        &cfg,
        &state.verify_pubkey_hex,
        state.is_production,
    ))
    .into_response()
}

async fn update_system_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(patch): Json<config_store::PlatformConfigOverrides>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let current = config_store::load_effective_config();
    match config_store::merge_and_save(patch, &current.database_url) {
        Ok((updated, restart_required)) => {
            state.apply_runtime_config(&updated);
            append_audit(
                &state.pool,
                "operator",
                "update_system_config",
                "platform",
                &format!(
                    "Saved via UI (restart_required={})",
                    if restart_required.is_empty() {
                        "none".to_string()
                    } else {
                        restart_required.join(",")
                    }
                ),
            )
            .await;
            let view = config_store::public_view(
                &updated,
                &state.verify_pubkey_hex,
                state.is_production,
            );
            Json(serde_json::json!({
                "ok": true,
                "config": view,
                "restart_required": restart_required,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct TestDbBody {
    database_url: Option<String>,
}

async fn test_system_db(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<TestDbBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let url = body
        .database_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| config_store::load_effective_config().database_url);
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "URL must start with postgres:// or postgresql://" })),
        )
            .into_response();
    }
    let start = std::time::Instant::now();
    match PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(&url)
        .await
    {
        Ok(pool) => {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*)::bigint FROM information_schema.tables WHERE table_schema = 'public'",
            )
            .fetch_one(&pool)
            .await
            .unwrap_or(0);
            pool.close().await;
            Json(serde_json::json!({
                "ok": true,
                "latency_ms": start.elapsed().as_millis() as u64,
                "tables_count": count,
                "database_url_preview": config_store::mask_db_url(&url),
            }))
            .into_response()
        }
        Err(_) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": false,
                "latency_ms": start.elapsed().as_millis() as u64,
                "error": "Could not connect to PostgreSQL. Verify host, port, username, password, and database name."
            })),
        )
            .into_response(),
    }
}

async fn clear_system_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(field): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    match config_store::clear_secret(&field) {
        Ok(updated) => {
            state.apply_runtime_config(&updated);
            append_audit(
                &state.pool,
                "operator",
                "clear_system_secret",
                &field,
                "Cleared UI override secret",
            )
            .await;
            Json(config_store::public_view(
                &updated,
                &state.verify_pubkey_hex,
                state.is_production,
            ))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn reset_system_config(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let _ = config_store::reset_overrides();
    let cfg = config_store::load_effective_config();
    state.apply_runtime_config(&cfg);
    append_audit(
        &state.pool,
        "operator",
        "reset_system_config",
        "platform",
        "Reset UI overrides back to .env defaults",
    )
    .await;
    Json(serde_json::json!({
        "ok": true,
        "config": config_store::public_view(&cfg, &state.verify_pubkey_hex, state.is_production),
    }))
    .into_response()
}


// ---------------------------------------------------------------------------
// First-Run Setup, Login (PBKDF2 + TOTP 2FA) & User Management CRUD
// ---------------------------------------------------------------------------

async fn auth_status(State(state): State<AppState>) -> Response {
    let count = users_auth::count_users(&state.pool).await;
    Json(serde_json::json!({
        "needs_setup": count == 0,
        "user_count": count,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct TotpPreviewBody {
    email: String,
}

async fn auth_setup_totp_preview(
    State(state): State<AppState>,
    Json(body): Json<TotpPreviewBody>,
) -> Response {
    if users_auth::count_users(&state.pool).await > 0 {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "Initial setup is already complete." })),
        )
            .into_response();
    }
    let email = body.email.trim().to_ascii_lowercase();
    let secret = users_auth::generate_totp_secret();
    let otpauth_uri = users_auth::build_otpauth_uri(&email, &secret);
    Json(serde_json::json!({
        "secret": secret,
        "otpauth_uri": otpauth_uri,
    }))
    .into_response()
}

async fn auth_setup(
    State(state): State<AppState>,
    Json(body): Json<users_auth::SetupBody>,
) -> Response {
    if users_auth::count_users(&state.pool).await > 0 {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "Initial setup is already complete. Sign in at /login." })),
        )
            .into_response();
    }
    let mut totp_secret: Option<String> = None;
    let mut totp_enabled = false;
    if body.enable_2fa {
        let Some(sec) = body.totp_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "TOTP secret missing. Refresh the QR code and try again." })),
            )
                .into_response();
        };
        let Some(code) = body.totp_code.as_deref() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Enter the 6-digit code from your authenticator app to enable 2FA." })),
            )
                .into_response();
        };
        if !users_auth::verify_totp_code(sec, code) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid 6-digit authenticator code. Check your device clock and try again." })),
            )
                .into_response();
        }
        totp_secret = Some(sec.to_string());
        totp_enabled = true;
    }

    match users_auth::create_user_record(
        &state.pool,
        &body.full_name,
        &body.email,
        "admin",
        &body.password,
        totp_secret.as_deref(),
        totp_enabled,
    )
    .await
    {
        Ok(user) => {
            append_audit(
                &state.pool,
                &user.email,
                "first_run_setup",
                &user.email,
                &format!("Created initial admin account (2FA={totp_enabled})"),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "ok": true, "user": user })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn auth_login(
    State(state): State<AppState>,
    Json(body): Json<users_auth::LoginBody>,
) -> Response {
    let email_key = format!("login:{}", body.email.trim().to_ascii_lowercase());
    if !state.rate_limiter.check(&email_key, 10, 60) {
        append_audit(&state.pool, &body.email, "user_login_rate_limited", "dashboard", "429 too many attempts").await;
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "ok": false, "error": "Too many login attempts. Please wait a minute and try again." })),
        )
            .into_response();
    }
    let result = users_auth::authenticate_user(
        &state.pool,
        &body.email,
        &body.password,
        body.totp_code.as_deref(),
    )
    .await;
    let ok = result.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    if ok {
        append_audit(&state.pool, &body.email, "user_login", "dashboard", "success").await;
        return Json(result).into_response();
    }
    let requires_2fa = result.get("requires_2fa").and_then(|v| v.as_bool()).unwrap_or(false);
    if !requires_2fa {
        append_audit(&state.pool, &body.email, "user_login_failed", "dashboard", "invalid credentials").await;
    }
    (StatusCode::UNAUTHORIZED, Json(result)).into_response()
}

async fn list_users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let users = users_auth::list_users_public(&state.pool).await;
    Json(serde_json::json!({ "users": users })).into_response()
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<users_auth::CreateUserBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    match users_auth::create_user_record(
        &state.pool,
        &body.full_name,
        &body.email,
        &body.role,
        &body.password,
        None,
        false,
    )
    .await
    {
        Ok(user) => {
            append_audit(
                &state.pool,
                "operator",
                "create_user",
                &user.email,
                &format!("role={}", user.role),
            )
            .await;
            (StatusCode::CREATED, Json(serde_json::json!({ "ok": true, "user": user }))).into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.contains("duplicate") || msg.contains("unique") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, Json(serde_json::json!({ "error": msg }))).into_response()
        }
    }
}

async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(body): Json<users_auth::UpdateUserBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let current = sqlx::query("SELECT email, full_name, role, is_active FROM users WHERE id=$1::uuid")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(row) = current else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "User not found" }))).into_response();
    };
    let cur_email: String = row.get(0);
    let cur_name: String = row.get(1);
    let cur_role: String = row.get(2);
    let cur_active: bool = row.get(3);

    let next_name = body.full_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or(cur_name);
    let next_email = match body.email {
        Some(e) => match users_auth::normalize_email(&e) {
            Ok(v) => v,
            Err(err) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err.to_string() }))).into_response(),
        },
        None => cur_email.clone(),
    };
    let next_role = body.role.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_else(|| cur_role.clone());
    if !users_auth::VALID_ROLES.contains(&next_role.as_str()) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid role" }))).into_response();
    }
    let next_active = body.is_active.unwrap_or(cur_active);

    // Safety rail: keep at least one active admin
    if cur_role == "admin" && cur_active && (next_role != "admin" || !next_active) {
        if users_auth::count_active_admins(&state.pool).await <= 1 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Cannot demote or disable the last active admin account." })),
            )
                .into_response();
        }
    }

    match sqlx::query(
        "UPDATE users SET full_name=$2, email=$3, role=$4, is_active=$5, updated_at=now() WHERE id=$1::uuid",
    )
    .bind(&user_id)
    .bind(&next_name)
    .bind(&next_email)
    .bind(&next_role)
    .bind(next_active)
    .execute(&state.pool)
    .await
    {
        Ok(_) => {
            append_audit(
                &state.pool,
                "operator",
                "update_user",
                &next_email,
                &format!("role={next_role} active={next_active}"),
            )
            .await;
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn change_user_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(body): Json<users_auth::ChangePasswordBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let row = sqlx::query("SELECT email, password_hash FROM users WHERE id=$1::uuid")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(r) = row else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "User not found" }))).into_response();
    };
    let email: String = r.get(0);
    let existing_hash: String = r.get(1);
    if let Some(ref cur_pw) = body.current_password {
        if !cur_pw.is_empty() && !users_auth::verify_password(cur_pw, &existing_hash) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Current password is incorrect." })),
            )
                .into_response();
        }
    }
    let new_hash = match users_auth::hash_password(&body.new_password) {
        Ok(h) => h,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
    };
    let _ = sqlx::query("UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1::uuid")
        .bind(&user_id)
        .bind(&new_hash)
        .execute(&state.pool)
        .await;
    append_audit(&state.pool, "operator", "update_user_password", &email, "Password updated").await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn setup_user_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id=$1::uuid")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(email) = email else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "User not found" }))).into_response();
    };
    let secret = users_auth::generate_totp_secret();
    let enc = users_auth::store_totp_secret_encrypted(&secret);
    let _ = sqlx::query("UPDATE users SET totp_secret=$2, updated_at=now() WHERE id=$1::uuid")
        .bind(&user_id)
        .bind(&enc)
        .execute(&state.pool)
        .await;
    let otpauth_uri = users_auth::build_otpauth_uri(&email, &secret);
    Json(serde_json::json!({ "secret": secret, "otpauth_uri": otpauth_uri })).into_response()
}

async fn enable_user_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(body): Json<users_auth::EnableTotpBody>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let row = sqlx::query("SELECT email, totp_secret FROM users WHERE id=$1::uuid")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(r) = row else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "User not found" }))).into_response();
    };
    let email: String = r.get(0);
    let stored = r.get::<Option<String>, _>(1).unwrap_or_default();
    let secret = body
        .secret
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| users_auth::load_totp_secret_decrypted(&stored));
    if secret.is_empty() || !users_auth::verify_totp_code(&secret, &body.code) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid 6-digit authenticator code." })),
        )
            .into_response();
    }
    let enc = users_auth::store_totp_secret_encrypted(&secret);
    let _ = sqlx::query("UPDATE users SET totp_secret=$2, totp_enabled=true, updated_at=now() WHERE id=$1::uuid")
        .bind(&user_id)
        .bind(&enc)
        .execute(&state.pool)
        .await;
    append_audit(&state.pool, "operator", "enable_user_2fa", &email, "TOTP 2FA enabled").await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn disable_user_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let email: Option<String> = sqlx::query_scalar(
        "UPDATE users SET totp_secret=NULL, totp_enabled=false, updated_at=now() WHERE id=$1::uuid RETURNING email",
    )
    .bind(&user_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let Some(email) = email else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "User not found" }))).into_response();
    };
    append_audit(&state.pool, "operator", "disable_user_2fa", &email, "TOTP 2FA disabled").await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Response {
    if let Err(resp) = require_operator_auth(&state, &headers) {
        return resp;
    }
    let row = sqlx::query("SELECT email, role, is_active FROM users WHERE id=$1::uuid")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(r) = row else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "User not found" }))).into_response();
    };
    let email: String = r.get(0);
    let role: String = r.get(1);
    let active: bool = r.get(2);
    if role == "admin" && active && users_auth::count_active_admins(&state.pool).await <= 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Cannot delete the last active admin account." })),
        )
            .into_response();
    }
    let _ = sqlx::query("DELETE FROM users WHERE id=$1::uuid")
        .bind(&user_id)
        .execute(&state.pool)
        .await;
    append_audit(&state.pool, "operator", "delete_user", &email, "User account deleted").await;
    Json(serde_json::json!({ "ok": true })).into_response()
}
