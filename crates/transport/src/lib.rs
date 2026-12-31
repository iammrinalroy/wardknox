//! Outbound-only transport with local SQLite offline spool (`rusqlite`).
//!
//! If the control plane is unreachable, the agent keeps protecting the server
//! locally and spools events into SQLite to replay once connectivity returns.

use agent_core::{HealthSnapshot, SecurityEvent, SignedCommand};
use anyhow::{Context, Result};
use reqwest::Client;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_token: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub agent_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub agent_api_token: String,
    pub command_verify_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandAck {
    pub agent_id: String,
    pub command_id: String,
    pub status: String,
    pub result: serde_json::Value,
}

/// Persistent SQLite spool so zero security events are lost during network outages.
pub struct EventSpool {
    conn: Connection,
}

impl EventSpool {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path).with_context(|| format!("opening spool DB {:?}", path))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS spooled_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn enqueue(&self, event: &SecurityEvent) -> Result<()> {
        let json = serde_json::to_string(event)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO spooled_events (event_id, payload_json, created_at) VALUES (?1, ?2, ?3)",
            params![event.id, json, event.timestamp.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn peek_batch(&self, limit: usize) -> Result<Vec<(i64, SecurityEvent)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, payload_json FROM spooled_events ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let id: i64 = row.get(0)?;
            let raw: String = row.get(1)?;
            Ok((id, raw))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, raw) = item?;
            if let Ok(evt) = serde_json::from_str::<SecurityEvent>(&raw) {
                out.push((id, evt));
            }
        }
        Ok(out)
    }

    pub fn delete_ids(&self, ids: &[i64]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for id in ids {
            tx.execute("DELETE FROM spooled_events WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(())
    }
}

pub struct ControlPlaneClient {
    base_url: String,
    http: Client,
    api_token: Option<String>,
}

impl ControlPlaneClient {
    pub fn new(base_url: impl Into<String>, api_token: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
            api_token,
        })
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(tok) = &self.api_token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    pub async fn enroll(&self, body: &EnrollRequest) -> Result<EnrollResponse> {
        let url = format!("{}/api/v1/agents/enroll", self.base_url);
        let resp = self.http.post(url).json(body).send().await?.error_for_status()?;
        Ok(resp.json().await?)
    }

    pub async fn heartbeat(
        &self,
        agent_id: &str,
        health: &HealthSnapshot,
        kill_switch_active: bool,
    ) -> Result<Option<String>> {
        let url = format!("{}/api/v1/agents/{agent_id}/heartbeat", self.base_url);
        let payload = serde_json::json!({
            "health": health,
            "kill_switch_active": kill_switch_active,
        });
        let resp = self
            .auth(self.http.post(url).json(&payload))
            .send()
            .await?
            .error_for_status()?;
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        Ok(body
            .get("rules_version")
            .and_then(|v| v.as_str())
            .map(String::from))
    }

    pub async fn fetch_rules(&self, agent_id: &str) -> Result<(String, Vec<(String, String)>)> {
        let url = format!("{}/api/v1/agents/{agent_id}/rules", self.base_url);
        let resp = self
            .auth(self.http.get(url))
            .send()
            .await?
            .error_for_status()?;
        let body: serde_json::Value = resp.json().await?;
        let version = body
            .get("rules_version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut out = Vec::new();
        if let Some(arr) = body.get("rules").and_then(|v| v.as_array()) {
            for item in arr {
                if let (Some(id), Some(yaml)) = (
                    item.get("rule_id").and_then(|v| v.as_str()),
                    item.get("yaml_content").and_then(|v| v.as_str()),
                ) {
                    out.push((id.to_string(), yaml.to_string()));
                }
            }
        }
        Ok((version, out))
    }

    pub async fn send_events(&self, agent_id: &str, events: &[SecurityEvent]) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let url = format!("{}/api/v1/agents/{agent_id}/events", self.base_url);
        let payload = serde_json::json!({ "events": events });
        self.auth(self.http.post(url).json(&payload))
            .send()
            .await?
            .error_for_status()?;
        Ok(events.len())
    }

    pub async fn fetch_commands(&self, agent_id: &str) -> Result<Vec<SignedCommand>> {
        let url = format!("{}/api/v1/agents/{agent_id}/commands", self.base_url);
        let resp = self.auth(self.http.get(url)).send().await?.error_for_status()?;
        let body: serde_json::Value = resp.json().await?;
        let cmds = body
            .get("commands")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        Ok(serde_json::from_value(cmds)?)
    }

    pub async fn ack_command(&self, ack: &CommandAck) -> Result<()> {
        let url = format!(
            "{}/api/v1/agents/{}/commands/{}/ack",
            self.base_url, ack.agent_id, ack.command_id
        );
        self.auth(self.http.post(url).json(ack))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}
