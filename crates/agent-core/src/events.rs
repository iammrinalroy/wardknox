use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Health,
    Inventory,
    Process,
    Network,
    Auth,
    Fim,
    Log,
    Posture,
    RuleMatch,
    ActionAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: String,
    pub agent_id: String,
    pub timestamp: DateTime<Utc>,
    pub platform: String,
    pub category: EventCategory,
    pub severity: Severity,
    pub summary: String,
    pub fields: BTreeMap<String, String>,
}

impl SecurityEvent {
    pub fn new(
        agent_id: impl Into<String>,
        platform: impl Into<String>,
        category: EventCategory,
        severity: Severity,
        summary: impl Into<String>,
        fields: BTreeMap<String, String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            agent_id: agent_id.into(),
            timestamp: Utc::now(),
            platform: platform.into(),
            category,
            severity,
            summary: summary.into(),
            fields,
        }
    }

    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|s| s.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub cpu_percent: f32,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub memory_percent: f32,
    pub disk_percent: f32,
    pub uptime_secs: u64,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventorySnapshot {
    pub open_ports: Vec<String>,
    pub local_users: Vec<String>,
    pub running_services_count: usize,
    pub package_count: usize,
    pub scheduled_tasks_count: usize,
}
