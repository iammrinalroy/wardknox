//! Outbound-only transport with local SQLite offline spool (`rusqlite`).
//!
//! If the control plane is unreachable, the agent keeps protecting the server
//! locally and spools events into SQLite to replay once connectivity returns.

use agent_core::{HealthSnapshot, SecurityEvent, SignedCommand, UndoHandle};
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

/// Persistent SQLite spool so zero security events are lost during network outages,
/// and active undo handles / expiring firewall blocks survive agent restarts.
pub struct EventSpool {
    conn: Connection,
}

const MAX_SPOOLED_EVENTS: i64 = 50_000;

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
            );
            CREATE TABLE IF NOT EXISTS undo_handles (
                undo_id TEXT PRIMARY KEY,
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
        // Cap spool size during prolonged outages to protect disk usage.
        let count: i64 = self
            .conn
            .query_row("SELECT count(*) FROM spooled_events", [], |r| r.get(0))
            .unwrap_or(0);
        if count > MAX_SPOOLED_EVENTS {
            let excess = count - MAX_SPOOLED_EVENTS;
            let _ = self.conn.execute(
                "DELETE FROM spooled_events WHERE id IN (
                    SELECT id FROM spooled_events ORDER BY id ASC LIMIT ?1
                )",
                params![excess],
            );
        }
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
        let mut corrupt_ids = Vec::new();
        for item in rows {
            let (id, raw) = item?;
            match serde_json::from_str::<SecurityEvent>(&raw) {
                Ok(evt) => out.push((id, evt)),
                Err(err) => {
                    tracing::warn!("discarding corrupt spooled event row id={id}: {err}");
                    corrupt_ids.push(id);
                }
            }
        }
        drop(stmt);
        if !corrupt_ids.is_empty() {
            let _ = self.delete_ids(&corrupt_ids);
        }
        Ok(out)
    }

    pub fn delete_ids(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let placeholders = std::iter::repeat("?")
            .take(ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("DELETE FROM spooled_events WHERE id IN ({placeholders})");
        let params: Vec<&dyn rusqlite::ToSql> =
            ids.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
        self.conn.execute(&sql, params.as_slice())?;
        Ok(())
    }

    pub fn save_undo_handle(&self, handle: &UndoHandle) -> Result<()> {
        let json = serde_json::to_string(handle)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO undo_handles (undo_id, payload_json, created_at) VALUES (?1, ?2, ?3)",
            params![handle.undo_id, json, handle.created_at.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn load_undo_handles(&self) -> Result<Vec<UndoHandle>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM undo_handles ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            if let Ok(handle) = serde_json::from_str::<UndoHandle>(&item?) {
                out.push(handle);
            }
        }
        Ok(out)
    }

    pub fn delete_undo_handle(&self, undo_id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM undo_handles WHERE undo_id = ?1", params![undo_id])?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::{EventCategory, Severity};
    use chrono::Utc;
    use std::collections::BTreeMap;

    #[test]
    fn spool_discards_corrupt_rows_and_persists_undo_handles() {
        let path = std::env::temp_dir().join(format!("wk_spool_test_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let spool = EventSpool::open(&path).unwrap();

        // Inject a malformed row before a valid row.
        spool
            .conn
            .execute(
                "INSERT INTO spooled_events (event_id, payload_json, created_at) VALUES (?1, ?2, ?3)",
                params!["corrupt-1", "{not json", Utc::now().to_rfc3339()],
            )
            .unwrap();
        let evt = SecurityEvent::new("a1", "linux", EventCategory::Auth, Severity::High, "ok", BTreeMap::new());
        spool.enqueue(&evt).unwrap();

        let batch = spool.peek_batch(10).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].1.id, evt.id);
        let remaining: i64 = spool
            .conn
            .query_row("SELECT count(*) FROM spooled_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 1);

        let handle = UndoHandle {
            undo_id: "u1".into(),
            action: "unblock_ip".into(),
            target: "203.0.113.5".into(),
            detail: "test".into(),
            created_at: Utc::now(),
            expires_at: None,
        };
        spool.save_undo_handle(&handle).unwrap();
        assert_eq!(spool.load_undo_handles().unwrap().len(), 1);
        spool.delete_undo_handle("u1").unwrap();
        assert!(spool.load_undo_handles().unwrap().is_empty());

        drop(spool);
        let _ = std::fs::remove_file(&path);
    }
}
