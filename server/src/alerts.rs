//! Real-time multi-channel alert dispatcher (Email SMTP, WhatsApp, Telegram, Slack, HMAC Webhook).
//!
//! Security & Reliability Properties:
//! - Routes threat alerts AND follow-up CONTAINED/RESOLVED updates to consented contacts.
//! - Redacts PII/secrets before egress (DPDP data minimization).
//! - DNS-aware SSRF guard (blocks private, loopback, link-local, metadata, ULA, and IPv4-mapped IPv6).
//! - Disables HTTP redirects on outbound webhook calls to prevent 302-based SSRF bypasses.
//! - Escapes HTML entities in Telegram messages (prevents Markdown injection / 400 parse errors).

use agent_core::redact_sensitive;
use hmac::{Hmac, Mac};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::{redirect::Policy, Client, Url};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertTarget {
    pub contact_id: String,
    pub name: String,
    pub email: Option<String>,
    pub telegram_chat_id: Option<String>,
    #[serde(default)]
    pub whatsapp_number: Option<String>,
    pub slack_webhook_url: Option<String>,
    pub generic_webhook_url: Option<String>,
    pub min_severity: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertPayload {
    pub incident_id: String,
    pub severity: String,
    /// Lifecycle stage: `"alert"` (new threat), `"contained"` (mitigated), `"resolved"` (fixed).
    #[serde(default = "default_event_kind")]
    pub event_kind: String,
    pub title: String,
    pub hostname: String,
    pub platform: String,
    pub summary: String,
    pub recommended_actions: Vec<String>,
}

fn default_event_kind() -> String {
    "alert".into()
}

#[derive(Debug, Clone)]
pub struct AlertConfig {
    pub smtp_host: Option<String>,
    pub smtp_port: u16,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: String,
    #[allow(dead_code)]
    pub smtp_from_name: String,
    pub telegram_bot_token: Option<String>,
    pub whatsapp_provider: String, // "meta" | "twilio"
    pub whatsapp_phone_number_id: Option<String>,
    pub whatsapp_access_token: Option<String>,
    pub twilio_account_sid: Option<String>,
    pub twilio_auth_token: Option<String>,
    pub twilio_whatsapp_from: Option<String>,
    pub webhook_signing_secret: String,
    pub redact_pii: bool,
    pub allow_private_webhooks: bool,
}

impl AlertConfig {
    #[allow(dead_code)]
    pub fn from_env() -> Self {
        Self {
            smtp_host: std::env::var("SMTP_HOST").ok().filter(|s| !s.is_empty()),
            smtp_port: std::env::var("SMTP_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(587),
            smtp_username: std::env::var("SMTP_USERNAME").ok().filter(|s| !s.is_empty()),
            smtp_password: std::env::var("SMTP_PASSWORD").ok().filter(|s| !s.is_empty()),
            smtp_from: std::env::var("SMTP_FROM")
                .unwrap_or_else(|_| "alerts@wardknox.local".into()),
            smtp_from_name: std::env::var("SMTP_FROM_NAME")
                .unwrap_or_else(|_| "Wardknox Security".into()),
            telegram_bot_token: std::env::var("TELEGRAM_BOT_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            whatsapp_provider: std::env::var("WHATSAPP_PROVIDER")
                .unwrap_or_else(|_| "meta".into())
                .to_ascii_lowercase(),
            whatsapp_phone_number_id: std::env::var("WHATSAPP_PHONE_NUMBER_ID")
                .ok()
                .filter(|s| !s.is_empty()),
            whatsapp_access_token: std::env::var("WHATSAPP_ACCESS_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            twilio_account_sid: std::env::var("TWILIO_ACCOUNT_SID")
                .ok()
                .filter(|s| !s.is_empty()),
            twilio_auth_token: std::env::var("TWILIO_AUTH_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            twilio_whatsapp_from: std::env::var("TWILIO_WHATSAPP_FROM")
                .ok()
                .filter(|s| !s.is_empty()),
            webhook_signing_secret: std::env::var("WEBHOOK_SIGNING_SECRET")
                .unwrap_or_else(|_| "dev-secret".into()),
            redact_pii: std::env::var("ALERT_REDACT_PII")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(true),
            allow_private_webhooks: std::env::var("ALLOW_PRIVATE_WEBHOOKS")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
        }
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

/// Synchronous URL validation (scheme, reserved hostnames, literal IP checks).
pub fn validate_webhook_url(raw_url: &str, allow_private: bool) -> anyhow::Result<()> {
    let parsed = Url::parse(raw_url)?;
    let scheme = parsed.scheme();
    if scheme != "https" && !(allow_private && scheme == "http") {
        anyhow::bail!("webhook URL must use https:// (got {scheme}://)");
    }
    if allow_private {
        return Ok(());
    }
    let Some(host) = parsed.host_str() else {
        anyhow::bail!("webhook URL missing host");
    };
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".local") || h.ends_with(".internal") || h.ends_with(".localhost") {
        anyhow::bail!("blocked private/local webhook host: {host}");
    }
    if let Ok(ip) = h.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            anyhow::bail!("blocked non-public webhook IP: {ip}");
        }
    }
    Ok(())
}

/// DNS-aware SSRF check: resolves the hostname and rejects any private/metadata/loopback IP.
pub async fn validate_webhook_url_async(raw_url: &str, allow_private: bool) -> anyhow::Result<()> {
    validate_webhook_url(raw_url, allow_private)?;
    if allow_private {
        return Ok(());
    }
    let parsed = Url::parse(raw_url)?;
    let Some(host) = parsed.host_str() else {
        anyhow::bail!("webhook URL missing host");
    };
    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
    if clean_host.parse::<IpAddr>().is_ok() {
        return Ok(()); // Already validated above
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let resolved = tokio::net::lookup_host((clean_host, port))
        .await
        .map_err(|_| anyhow::anyhow!("DNS lookup failed for webhook host: {clean_host}"))?;
    let mut saw_any = false;
    for addr in resolved {
        saw_any = true;
        if is_blocked_ip(addr.ip()) {
            anyhow::bail!("webhook host {clean_host} resolves to non-public IP {}", addr.ip());
        }
    }
    if !saw_any {
        anyhow::bail!("webhook host {clean_host} did not resolve to any IP");
    }
    Ok(())
}

fn no_redirect_client() -> anyhow::Result<Client> {
    Ok(Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn kind_badge(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "resolved" => ("RESOLVED", "✅"),
        "contained" => ("CONTAINED", "🛡️"),
        "investigated" => ("AI INVESTIGATION REPORT", "🔎"),
        _ => ("ALERT", "🚨"),
    }
}

fn sanitize_alert(alert: &AlertPayload, redact: bool) -> AlertPayload {
    if !redact {
        return alert.clone();
    }
    let mut cleaned = alert.clone();
    cleaned.title = redact_sensitive(&cleaned.title);
    cleaned.summary = redact_sensitive(&cleaned.summary);
    cleaned
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryResult {
    pub contact_id: String,
    pub channel: String,
    pub destination: String,
    pub status: String,
    pub error: Option<String>,
}

fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 2,
    }
}

pub async fn dispatch_to_contacts(
    cfg: &AlertConfig,
    http: &Client,
    contacts: &[AlertTarget],
    alert: &AlertPayload,
) -> Vec<DeliveryResult> {
    let mut results = Vec::new();
    let rank = severity_rank(&alert.severity);
    let safe_alert = sanitize_alert(alert, cfg.redact_pii);
    let webhook_http = no_redirect_client().unwrap_or_else(|_| http.clone());

    for contact in contacts {
        if !contact.enabled {
            continue;
        }
        // Always deliver resolved/contained follow-ups to enabled contacts whose min_severity matched.
        if rank < severity_rank(&contact.min_severity) {
            continue;
        }

        if let Some(ref email) = contact.email {
            if !email.trim().is_empty() {
                let res = send_email(cfg, email, &safe_alert).await;
                results.push(DeliveryResult {
                    contact_id: contact.contact_id.clone(),
                    channel: "email".into(),
                    destination: email.clone(),
                    status: if res.is_ok() { "sent" } else { "failed" }.into(),
                    error: res.err().map(|e| e.to_string()),
                });
            }
        }

        if let Some(ref wa) = contact.whatsapp_number {
            if !wa.trim().is_empty() {
                let res = send_whatsapp(cfg, http, wa.trim(), &safe_alert).await;
                results.push(DeliveryResult {
                    contact_id: contact.contact_id.clone(),
                    channel: "whatsapp".into(),
                    destination: wa.clone(),
                    status: if res.is_ok() { "sent" } else { "failed" }.into(),
                    error: res.err().map(|e| e.to_string()),
                });
            }
        }

        if let Some(ref chat_id) = contact.telegram_chat_id {
            if !chat_id.trim().is_empty() {
                let res = send_telegram(cfg, http, chat_id, &safe_alert).await;
                results.push(DeliveryResult {
                    contact_id: contact.contact_id.clone(),
                    channel: "telegram".into(),
                    destination: chat_id.clone(),
                    status: if res.is_ok() { "sent" } else { "failed" }.into(),
                    error: res.err().map(|e| e.to_string()),
                });
            }
        }

        if let Some(ref url) = contact.slack_webhook_url {
            if !url.trim().is_empty() {
                let res = match validate_webhook_url_async(url, cfg.allow_private_webhooks).await {
                    Ok(()) => send_slack(&webhook_http, url, &safe_alert).await,
                    Err(e) => Err(e),
                };
                results.push(DeliveryResult {
                    contact_id: contact.contact_id.clone(),
                    channel: "slack".into(),
                    destination: url.clone(),
                    status: if res.is_ok() { "sent" } else { "failed" }.into(),
                    error: res.err().map(|e| e.to_string()),
                });
            }
        }

        if let Some(ref url) = contact.generic_webhook_url {
            if !url.trim().is_empty() {
                let res = match validate_webhook_url_async(url, cfg.allow_private_webhooks).await {
                    Ok(()) => send_signed_webhook(cfg, &webhook_http, url, &safe_alert).await,
                    Err(e) => Err(e),
                };
                results.push(DeliveryResult {
                    contact_id: contact.contact_id.clone(),
                    channel: "webhook".into(),
                    destination: url.clone(),
                    status: if res.is_ok() { "sent" } else { "failed" }.into(),
                    error: res.err().map(|e| e.to_string()),
                });
            }
        }
    }

    results
}

async fn send_email(cfg: &AlertConfig, to: &str, alert: &AlertPayload) -> anyhow::Result<()> {
    let host = cfg
        .smtp_host
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SMTP_HOST not configured"))?;
    let (label, _) = kind_badge(&alert.event_kind);
    let subject = format!(
        "[Wardknox {label} · {}] {} on {}",
        alert.severity.to_uppercase(),
        alert.title,
        alert.hostname
    );
    let body = format!(
        "Wardknox Security {label}\n\nIncident: {}\nStatus: {}\nSeverity: {}\nHost: {} ({})\n\nSummary:\n{}\n\nRecommended Actions: {}\n",
        alert.incident_id,
        label,
        alert.severity.to_uppercase(),
        alert.hostname,
        alert.platform,
        alert.summary,
        alert.recommended_actions.join(", ")
    );
    let from_name = cfg.smtp_from_name.trim();
    let from_mailbox = lettre::message::Mailbox::new(
        if from_name.is_empty() {
            None
        } else {
            Some(from_name.to_string())
        },
        cfg.smtp_from.parse()?,
    );
    let email = Message::builder()
        .from(from_mailbox)
        .to(to.parse()?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body)?;

    let mut builder = if cfg.smtp_port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?
    }
    .port(cfg.smtp_port)
    .timeout(Some(Duration::from_secs(10)));
    if let (Some(u), Some(p)) = (&cfg.smtp_username, &cfg.smtp_password) {
        builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
    }
    builder.build().send(email).await?;
    Ok(())
}

async fn send_whatsapp(
    cfg: &AlertConfig,
    http: &Client,
    to_number: &str,
    alert: &AlertPayload,
) -> anyhow::Result<()> {
    let (label, emoji) = kind_badge(&alert.event_kind);
    let message = format!(
        "{emoji} Wardknox {label} ({})\n{}\nHost: {} ({})\nIncident: {}\n\n{}\nActions: {}",
        alert.severity.to_uppercase(),
        alert.title,
        alert.hostname,
        alert.platform,
        alert.incident_id,
        alert.summary,
        alert.recommended_actions.join(", ")
    );

    if cfg.whatsapp_provider == "twilio" {
        let sid = cfg
            .twilio_account_sid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("TWILIO_ACCOUNT_SID not configured"))?;
        let token = cfg
            .twilio_auth_token
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("TWILIO_AUTH_TOKEN not configured"))?;
        let from = cfg
            .twilio_whatsapp_from
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("TWILIO_WHATSAPP_FROM not configured"))?;
        let to_fmt = if to_number.starts_with("whatsapp:") {
            to_number.to_string()
        } else {
            format!("whatsapp:{to_number}")
        };
        let from_fmt = if from.starts_with("whatsapp:") {
            from.to_string()
        } else {
            format!("whatsapp:{from}")
        };
        let url = format!("https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json");
        http.post(url)
            .basic_auth(sid, Some(token))
            .form(&[("From", from_fmt), ("To", to_fmt), ("Body", message)])
            .send()
            .await?
            .error_for_status()?;
        return Ok(());
    }

    // Default: Meta WhatsApp Business Cloud API
    let phone_id = cfg
        .whatsapp_phone_number_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("WHATSAPP_PHONE_NUMBER_ID not configured"))?;
    let token = cfg
        .whatsapp_access_token
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("WHATSAPP_ACCESS_TOKEN not configured"))?;
    let recipient = to_number.trim_start_matches("whatsapp:").trim_start_matches('+');
    let url = format!("https://graph.facebook.com/v21.0/{phone_id}/messages");
    http.post(url)
        .bearer_auth(token)
        .json(&serde_json::json!({
            "messaging_product": "whatsapp",
            "to": recipient,
            "type": "text",
            "text": { "body": message }
        }))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn send_telegram(
    cfg: &AlertConfig,
    http: &Client,
    chat_id: &str,
    alert: &AlertPayload,
) -> anyhow::Result<()> {
    let token = cfg
        .telegram_bot_token
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("TELEGRAM_BOT_TOKEN not configured"))?;
    let (label, emoji) = kind_badge(&alert.event_kind);
    let text = format!(
        "{emoji} <b>Wardknox {label} ({})</b>\n<b>{}</b>\nHost: <code>{}</code> ({})\nIncident: <code>{}</code>\n\n{}\nActions: <code>{}</code>",
        escape_html(&alert.severity.to_uppercase()),
        escape_html(&alert.title),
        escape_html(&alert.hostname),
        escape_html(&alert.platform),
        escape_html(&alert.incident_id),
        escape_html(&alert.summary),
        escape_html(&alert.recommended_actions.join(", "))
    );
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    http.post(url)
        .json(&serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML"
        }))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn send_slack(http: &Client, webhook_url: &str, alert: &AlertPayload) -> anyhow::Result<()> {
    let (label, emoji) = kind_badge(&alert.event_kind);
    let text = format!(
        "{emoji} *[Wardknox {label} · {}]* {} on `{}` ({})\n> {}\n*Incident:* `{}` | *Actions:* {}",
        alert.severity.to_uppercase(),
        alert.title,
        alert.hostname,
        alert.platform,
        alert.summary,
        alert.incident_id,
        alert.recommended_actions.join(", ")
    );
    http.post(webhook_url)
        .json(&serde_json::json!({ "text": text }))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn send_signed_webhook(
    cfg: &AlertConfig,
    http: &Client,
    webhook_url: &str,
    alert: &AlertPayload,
) -> anyhow::Result<()> {
    let body = serde_json::to_string(alert)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(cfg.webhook_signing_secret.as_bytes())?;
    mac.update(body.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());

    http.post(webhook_url)
        .header("content-type", "application/json")
        .header("x-wardknox-signature", format!("sha256={sig}"))
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}
