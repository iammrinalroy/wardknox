use agent_core::{EventCategory, SecurityEvent, Severity};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default = "default_status")]
    pub status: String, // "alert_only" | "enforce" | "disabled"
    #[serde(default)]
    pub response_level: u8,
    #[serde(default = "default_action")]
    pub default_action: String,
    #[serde(default)]
    pub mitre_attack: Vec<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub description: String,
    pub detection: DetectionSpec,
    #[serde(default)]
    pub safety: Option<RuleSafety>,
    #[serde(default)]
    pub remediation: String,
}

fn default_status() -> String {
    "alert_only".into()
}
fn default_action() -> String {
    "observe".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSafety {
    pub block_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionSpec {
    pub category: EventCategory,
    #[serde(rename = "match")]
    pub matcher: MatchGroup,
    #[serde(default)]
    pub rate: Option<RateSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MatchGroup {
    #[serde(default)]
    pub all: Vec<Condition>,
    #[serde(default)]
    pub any: Vec<Condition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    #[serde(default)]
    pub equals: Option<String>,
    #[serde(default)]
    pub contains: Option<String>,
    #[serde(default, rename = "in")]
    pub one_of: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateSpec {
    pub group_by: String,
    pub threshold: usize,
    pub window_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub enforce: bool,
    pub response_level: u8,
    pub default_action: String,
    pub mitre_attack: Vec<String>,
    pub block_ttl_secs: Option<u64>,
    pub remediation: String,
    pub matched_event_id: String,
    pub group_key: Option<String>,
}

/// Deterministic Sigma-subset evaluator with sliding-window rate tracking.
/// Runs locally on every server in microseconds—never calls an LLM.
pub struct RuleEngine {
    rules: Vec<Rule>,
    /// Map of (rule_id, group_value) -> timestamps of recent matching events.
    rate_windows: HashMap<(String, String), VecDeque<DateTime<Utc>>>,
}

impl RuleEngine {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            rate_windows: HashMap::new(),
        }
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let mut rules = Vec::new();
        if !dir.exists() {
            tracing::warn!("rules directory {:?} does not exist; running with 0 rules", dir);
            return Ok(Self::new(rules));
        }
        for entry in fs::read_dir(dir).with_context(|| format!("reading rules dir {:?}", dir))? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("yaml") | Some("yml")
                )
            {
                let content = fs::read_to_string(&path)
                    .with_context(|| format!("reading rule {:?}", path))?;
                let rule: Rule = serde_yaml::from_str(&content)
                    .with_context(|| format!("parsing rule {:?}", path))?;
                rules.push(rule);
            }
        }
        tracing::info!("loaded {} detection rules from {:?}", rules.len(), dir);
        Ok(Self::new(rules))
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Hot-reload the active rule set without restarting the agent.
    /// Keeps sliding-window rate counters only for rules that still exist.
    pub fn replace_rules(&mut self, rules: Vec<Rule>) {
        let active_ids: std::collections::HashSet<&str> =
            rules.iter().map(|r| r.id.as_str()).collect();
        self.rate_windows
            .retain(|(rule_id, _), _| active_ids.contains(rule_id.as_str()));
        self.rules = rules;
    }

    pub fn parse_yaml_rule(yaml: &str) -> Result<Rule> {
        Ok(serde_yaml::from_str(yaml)?)
    }

    pub fn evaluate(&mut self, event: &SecurityEvent) -> Vec<RuleMatch> {
        let mut matches = Vec::new();
        for rule in &self.rules {
            if rule.status == "disabled" {
                continue;
            }
            if !rule.platforms.is_empty()
                && !rule
                    .platforms
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&event.platform))
            {
                continue;
            }
            if rule.detection.category != event.category {
                continue;
            }
            if !matches_group(&rule.detection.matcher, event) {
                continue;
            }

            let group_key = if let Some(rate) = &rule.detection.rate {
                let value = event
                    .field(&rate.group_by)
                    .unwrap_or("unknown")
                    .to_string();
                let key = (rule.id.clone(), value.clone());
                let window = self.rate_windows.entry(key).or_default();
                let cutoff = event.timestamp - Duration::seconds(rate.window_secs);
                while let Some(front) = window.front() {
                    if *front < cutoff {
                        window.pop_front();
                    } else {
                        break;
                    }
                }
                window.push_back(event.timestamp);
                if window.len() < rate.threshold {
                    continue;
                }
                // Reset after alert so we don't spam on every subsequent packet in the same burst.
                window.clear();
                Some(value)
            } else {
                None
            };

            matches.push(RuleMatch {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity,
                enforce: rule.status == "enforce",
                response_level: rule.response_level,
                default_action: rule.default_action.clone(),
                mitre_attack: rule.mitre_attack.clone(),
                block_ttl_secs: rule.safety.as_ref().and_then(|s| s.block_ttl_secs),
                remediation: rule.remediation.clone(),
                matched_event_id: event.id.clone(),
                group_key,
            });
        }
        matches
    }
}

fn matches_group(group: &MatchGroup, event: &SecurityEvent) -> bool {
    let all_ok = group.all.is_empty() || group.all.iter().all(|c| matches_condition(c, event));
    let any_ok = group.any.is_empty() || group.any.iter().any(|c| matches_condition(c, event));
    all_ok && any_ok
}

fn matches_condition(cond: &Condition, event: &SecurityEvent) -> bool {
    let val = if cond.field == "summary" {
        Some(event.summary.as_str())
    } else {
        event.field(&cond.field)
    };
    let Some(actual) = val else {
        return false;
    };
    let actual_lc = actual.to_ascii_lowercase();

    if let Some(eq) = &cond.equals {
        if !actual.eq_ignore_ascii_case(eq) {
            return false;
        }
    }
    if let Some(sub) = &cond.contains {
        if !actual_lc.contains(&sub.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(list) = &cond.one_of {
        if !list.iter().any(|item| item.eq_ignore_ascii_case(actual)) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn detects_web_shell_and_ignores_benign() {
        let yaml = r#"
id: web-shell-rce
title: Web server spawns shell
severity: critical
status: alert_only
response_level: 2
default_action: kill_process
platforms: [linux, windows]
detection:
  category: process
  match:
    all:
      - field: parent_name
        in: [nginx, w3wp.exe]
      - field: process_name
        in: [sh, bash, powershell.exe]
"#;
        let rule: Rule = serde_yaml::from_str(yaml).unwrap();
        let mut engine = RuleEngine::new(vec![rule]);

        let mut bad = BTreeMap::new();
        bad.insert("parent_name".into(), "nginx".into());
        bad.insert("process_name".into(), "sh".into());
        let evt = SecurityEvent::new("a1", "linux", EventCategory::Process, Severity::Critical, "spawn", bad);
        assert_eq!(engine.evaluate(&evt).len(), 1);

        let mut good = BTreeMap::new();
        good.insert("parent_name".into(), "systemd".into());
        good.insert("process_name".into(), "cron".into());
        let evt2 = SecurityEvent::new("a1", "linux", EventCategory::Process, Severity::Info, "cron", good);
        assert!(engine.evaluate(&evt2).is_empty());
    }

    #[test]
    fn rate_rule_triggers_at_threshold() {
        let yaml = r#"
id: brute-force
title: SSH brute force
severity: high
status: alert_only
response_level: 1
default_action: block_ip
platforms: [linux]
detection:
  category: auth
  match:
    all:
      - field: outcome
        equals: failure
  rate:
    group_by: src_ip
    threshold: 3
    window_secs: 60
"#;
        let rule: Rule = serde_yaml::from_str(yaml).unwrap();
        let mut engine = RuleEngine::new(vec![rule]);

        for i in 1..=3 {
            let mut f = BTreeMap::new();
            f.insert("outcome".into(), "failure".into());
            f.insert("src_ip".into(), "203.0.113.7".into());
            let evt = SecurityEvent::new("a1", "linux", EventCategory::Auth, Severity::Medium, "fail", f);
            let res = engine.evaluate(&evt);
            if i < 3 {
                assert!(res.is_empty());
            } else {
                assert_eq!(res.len(), 1);
                assert_eq!(res[0].group_key.as_deref(), Some("203.0.113.7"));
            }
        }
    }
}
