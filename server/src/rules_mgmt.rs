//! Full UI-managed Detection Rules CRUD with PostgreSQL persistence & automatic YAML sync.
//!
//! - Auto-migrates `rules_state` with structured detection columns on startup.
//! - Seeds built-in rules from `rules_dir` (`ON CONFLICT DO NOTHING`) so `/rules` is populated immediately.
//! - Generates valid Sigma-subset YAML (matching `crates/rules::Rule`) whenever a rule is created/updated
//!   from the UI and syncs it to `rules_dir` so `/install/rules` always serves fresh rules to agents.

use crate::config_store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::fs;
use std::path::PathBuf;

const VALID_SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];
const VALID_STATUSES: &[&str] = &["alert_only", "enforce", "disabled"];
const VALID_ACTIONS: &[&str] = &[
    "observe",
    "block_ip",
    "kill_process",
    "quarantine_file",
    "isolate_host",
    "disable_user",
    "stop_service",
];
const VALID_CATEGORIES: &[&str] = &[
    "auth",
    "process",
    "network",
    "fim",
    "log",
    "file",
    "posture",
    "rule_match",
];
const VALID_OPS: &[&str] = &[
    "equals",
    "contains",
    "starts_with",
    "ends_with",
    "regex",
    "in",
    "gt",
    "gte",
    "lt",
    "lte",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCondition {
    pub field: String,
    pub op: String, // "equals" | "contains" | "in"
    /// Single string for equals/contains, or comma-separated values for `in`
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleUpsertInput {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub response_level: i32,
    #[serde(default = "default_action")]
    pub default_action: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_platforms")]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub mitre_attack: Vec<String>,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_match_mode")]
    pub match_mode: String, // "all" | "any"
    #[serde(default)]
    pub conditions: Vec<RuleCondition>,
    pub rate_group_by: Option<String>,
    pub rate_threshold: Option<i32>,
    pub rate_window_secs: Option<i32>,
    pub block_ttl_secs: Option<i32>,
    #[serde(default)]
    pub remediation: String,
}

fn default_status() -> String {
    "alert_only".into()
}
fn default_action() -> String {
    "observe".into()
}
fn default_platforms() -> Vec<String> {
    vec!["linux".into(), "windows".into()]
}
fn default_category() -> String {
    "auth".into()
}
fn default_match_mode() -> String {
    "all".into()
}

pub fn validate_rule_id(id: &str) -> bool {
    let len = id.len();
    (2..=64).contains(&len)
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn normalize_and_validate(mut input: RuleUpsertInput) -> anyhow::Result<RuleUpsertInput> {
    input.rule_id = input.rule_id.trim().to_ascii_lowercase();
    if !validate_rule_id(&input.rule_id) {
        anyhow::bail!(
            "rule_id must be 2–64 chars of lowercase letters, digits, '-' or '_' (starting with letter/digit)"
        );
    }
    input.title = input.title.trim().to_string();
    if input.title.is_empty() {
        anyhow::bail!("title is required");
    }
    input.severity = input.severity.trim().to_ascii_lowercase();
    if !VALID_SEVERITIES.contains(&input.severity.as_str()) {
        anyhow::bail!("invalid severity '{}'", input.severity);
    }
    input.status = input.status.trim().to_ascii_lowercase();
    if !VALID_STATUSES.contains(&input.status.as_str()) {
        anyhow::bail!("invalid status '{}'", input.status);
    }
    if !(0..=3).contains(&input.response_level) {
        anyhow::bail!("response_level must be between 0 and 3");
    }
    input.default_action = input.default_action.trim().to_ascii_lowercase();
    if !VALID_ACTIONS.contains(&input.default_action.as_str()) {
        anyhow::bail!("invalid default_action '{}'", input.default_action);
    }
    input.category = input.category.trim().to_ascii_lowercase();
    if !VALID_CATEGORIES.contains(&input.category.as_str()) {
        anyhow::bail!("invalid category '{}'", input.category);
    }
    input.match_mode = input.match_mode.trim().to_ascii_lowercase();
    if input.match_mode != "all" && input.match_mode != "any" {
        anyhow::bail!("match_mode must be 'all' or 'any'");
    }
    input.platforms = input
        .platforms
        .into_iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| p == "linux" || p == "windows")
        .collect();
    if input.platforms.is_empty() {
        input.platforms = default_platforms();
    }
    input.mitre_attack = input
        .mitre_attack
        .into_iter()
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty())
        .collect();

    let mut clean_conds = Vec::new();
    for c in input.conditions {
        let field = c.field.trim().to_string();
        let op = c.op.trim().to_ascii_lowercase();
        let value = c.value.trim().to_string();
        if field.is_empty() && value.is_empty() {
            continue;
        }
        if field.is_empty() || value.is_empty() {
            anyhow::bail!("each detection condition requires both field and value");
        }
        if !VALID_OPS.contains(&op.as_str()) {
            anyhow::bail!(
                "invalid condition operator '{op}' (use equals, contains, starts_with, ends_with, regex, in, gt, gte, lt, or lte)"
            );
        }
        clean_conds.push(RuleCondition { field, op, value });
    }
    if clean_conds.is_empty() {
        anyhow::bail!("at least one detection condition (field + operator + value) is required");
    }
    input.conditions = clean_conds;

    input.rate_group_by = input
        .rate_group_by
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if input.rate_group_by.is_some() {
        let thr = input.rate_threshold.unwrap_or(1);
        let win = input.rate_window_secs.unwrap_or(60);
        if thr < 1 || win < 1 {
            anyhow::bail!("rate threshold and window_secs must be positive integers");
        }
        input.rate_threshold = Some(thr);
        input.rate_window_secs = Some(win);
    } else {
        input.rate_threshold = None;
        input.rate_window_secs = None;
    }

    if let Some(ttl) = input.block_ttl_secs {
        if ttl < 60 {
            anyhow::bail!("block_ttl_secs must be at least 60 seconds");
        }
    }
    Ok(input)
}

/// Generate Sigma-subset YAML matching `crates/rules::Rule`.
pub fn generate_rule_yaml(rule: &RuleUpsertInput) -> anyhow::Result<String> {
    let mut cond_values: Vec<serde_yaml::Value> = Vec::new();
    for c in &rule.conditions {
        let mut m = serde_yaml::Mapping::new();
        m.insert("field".into(), serde_yaml::Value::String(c.field.clone()));
        match c.op.as_str() {
            "equals" | "contains" | "starts_with" | "ends_with" | "regex" => {
                m.insert(
                    serde_yaml::Value::String(c.op.clone()),
                    serde_yaml::Value::String(c.value.clone()),
                );
            }
            "gt" | "gte" | "lt" | "lte" => {
                let num = c
                    .value
                    .parse::<f64>()
                    .map_err(|_| anyhow::anyhow!("operator '{}' requires a numeric value", c.op))?;
                m.insert(
                    serde_yaml::Value::String(c.op.clone()),
                    serde_yaml::to_value(num)?,
                );
            }
            "in" => {
                let items: Vec<serde_yaml::Value> = c
                    .value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| serde_yaml::Value::String(s.to_string()))
                    .collect();
                m.insert("in".into(), serde_yaml::Value::Sequence(items));
            }
            _ => {}
        }
        cond_values.push(serde_yaml::Value::Mapping(m));
    }

    let mut match_map = serde_yaml::Mapping::new();
    match_map.insert(
        serde_yaml::Value::String(rule.match_mode.clone()),
        serde_yaml::Value::Sequence(cond_values),
    );

    let mut detection_map = serde_yaml::Mapping::new();
    detection_map.insert(
        "category".into(),
        serde_yaml::Value::String(rule.category.clone()),
    );
    detection_map.insert("match".into(), serde_yaml::Value::Mapping(match_map));
    if let (Some(group_by), Some(threshold), Some(window_secs)) = (
        rule.rate_group_by.as_ref(),
        rule.rate_threshold,
        rule.rate_window_secs,
    ) {
        let mut rate_map = serde_yaml::Mapping::new();
        rate_map.insert("group_by".into(), serde_yaml::Value::String(group_by.clone()));
        rate_map.insert("threshold".into(), serde_yaml::Value::Number(threshold.into()));
        rate_map.insert(
            "window_secs".into(),
            serde_yaml::Value::Number(window_secs.into()),
        );
        detection_map.insert("rate".into(), serde_yaml::Value::Mapping(rate_map));
    }

    let mut root = serde_yaml::Mapping::new();
    root.insert("id".into(), serde_yaml::Value::String(rule.rule_id.clone()));
    root.insert("title".into(), serde_yaml::Value::String(rule.title.clone()));
    root.insert(
        "severity".into(),
        serde_yaml::Value::String(rule.severity.clone()),
    );
    root.insert(
        "status".into(),
        serde_yaml::Value::String(rule.status.clone()),
    );
    root.insert(
        "response_level".into(),
        serde_yaml::Value::Number(rule.response_level.into()),
    );
    root.insert(
        "default_action".into(),
        serde_yaml::Value::String(rule.default_action.clone()),
    );
    root.insert(
        "mitre_attack".into(),
        serde_yaml::Value::Sequence(
            rule.mitre_attack
                .iter()
                .map(|s| serde_yaml::Value::String(s.clone()))
                .collect(),
        ),
    );
    root.insert(
        "platforms".into(),
        serde_yaml::Value::Sequence(
            rule.platforms
                .iter()
                .map(|s| serde_yaml::Value::String(s.clone()))
                .collect(),
        ),
    );
    root.insert(
        "description".into(),
        serde_yaml::Value::String(rule.description.clone()),
    );
    root.insert("detection".into(), serde_yaml::Value::Mapping(detection_map));
    if let Some(ttl) = rule.block_ttl_secs {
        let mut safety = serde_yaml::Mapping::new();
        safety.insert("block_ttl_secs".into(), serde_yaml::Value::Number(ttl.into()));
        root.insert("safety".into(), serde_yaml::Value::Mapping(safety));
    }
    if !rule.remediation.trim().is_empty() {
        root.insert(
            "remediation".into(),
            serde_yaml::Value::String(rule.remediation.trim().to_string()),
        );
    }

    Ok(serde_yaml::to_string(&serde_yaml::Value::Mapping(root))?)
}

fn rules_dir() -> PathBuf {
    PathBuf::from(config_store::load_effective_config().rules_dir)
}

pub fn write_rule_yaml_to_disk(rule_id: &str, yaml: &str) -> anyhow::Result<()> {
    if !validate_rule_id(rule_id) {
        anyhow::bail!("invalid rule_id");
    }
    let dir = rules_dir();
    fs::create_dir_all(&dir)?;
    let target = dir.join(format!("{rule_id}.yaml"));
    let tmp = dir.join(format!(".{rule_id}.yaml.tmp"));
    fs::write(&tmp, yaml)?;
    fs::rename(&tmp, &target)?;
    Ok(())
}

pub fn delete_rule_yaml_from_disk(rule_id: &str) {
    if !validate_rule_id(rule_id) {
        return;
    }
    let target = rules_dir().join(format!("{rule_id}.yaml"));
    let _ = fs::remove_file(target);
}

fn parse_yaml_to_rule(yaml_text: &str) -> Option<RuleUpsertInput> {
    let val: serde_yaml::Value = serde_yaml::from_str(yaml_text).ok()?;
    let map = val.as_mapping()?;
    let get_str = |k: &str| {
        map.get(serde_yaml::Value::String(k.into()))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    let rule_id = get_str("id")?;
    let title = get_str("title").unwrap_or_else(|| rule_id.clone());
    let severity = get_str("severity").unwrap_or_else(|| "medium".into());
    let status = get_str("status").unwrap_or_else(default_status);
    let response_level = map
        .get("response_level")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let default_action = get_str("default_action").unwrap_or_else(default_action);
    let description = get_str("description").unwrap_or_default();
    let remediation = get_str("remediation").unwrap_or_default();

    let platforms = map
        .get("platforms")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(default_platforms);

    let mitre_attack = map
        .get("mitre_attack")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let det = map.get("detection").and_then(|v| v.as_mapping());
    let category = det
        .and_then(|d| d.get("category"))
        .and_then(|v| v.as_str())
        .unwrap_or("auth")
        .to_string();

    let match_map = det.and_then(|d| d.get("match")).and_then(|v| v.as_mapping());
    let (match_mode, seq_opt) = if let Some(m) = match_map {
        if let Some(s) = m.get("any").and_then(|v| v.as_sequence()) {
            ("any".to_string(), Some(s))
        } else {
            ("all".to_string(), m.get("all").and_then(|v| v.as_sequence()))
        }
    } else {
        ("all".to_string(), None)
    };

    let mut conditions = Vec::new();
    if let Some(seq) = seq_opt {
        for item in seq {
            let Some(cm) = item.as_mapping() else { continue };
            let Some(field) = cm.get("field").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some(eq) = cm.get("equals").and_then(|v| v.as_str()) {
                conditions.push(RuleCondition {
                    field: field.into(),
                    op: "equals".into(),
                    value: eq.into(),
                });
            } else if let Some(ct) = cm.get("contains").and_then(|v| v.as_str()) {
                conditions.push(RuleCondition {
                    field: field.into(),
                    op: "contains".into(),
                    value: ct.into(),
                });
            } else if let Some(sw) = cm.get("starts_with").and_then(|v| v.as_str()) {
                conditions.push(RuleCondition {
                    field: field.into(),
                    op: "starts_with".into(),
                    value: sw.into(),
                });
            } else if let Some(ew) = cm.get("ends_with").and_then(|v| v.as_str()) {
                conditions.push(RuleCondition {
                    field: field.into(),
                    op: "ends_with".into(),
                    value: ew.into(),
                });
            } else if let Some(rx) = cm.get("regex").and_then(|v| v.as_str()) {
                conditions.push(RuleCondition {
                    field: field.into(),
                    op: "regex".into(),
                    value: rx.into(),
                });
            } else if let Some(arr) = cm.get("in").and_then(|v| v.as_sequence()) {
                let joined = arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                conditions.push(RuleCondition {
                    field: field.into(),
                    op: "in".into(),
                    value: joined,
                });
            } else {
                for num_op in ["gt", "gte", "lt", "lte"] {
                    if let Some(n) = cm.get(num_op).and_then(|v| v.as_f64()) {
                        conditions.push(RuleCondition {
                            field: field.into(),
                            op: num_op.into(),
                            value: n.to_string(),
                        });
                        break;
                    }
                }
            }
        }
    }

    let rate = det.and_then(|d| d.get("rate")).and_then(|v| v.as_mapping());
    let rate_group_by = rate
        .and_then(|r| r.get("group_by"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let rate_threshold = rate
        .and_then(|r| r.get("threshold"))
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);
    let rate_window_secs = rate
        .and_then(|r| r.get("window_secs"))
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);

    let block_ttl_secs = map
        .get("safety")
        .and_then(|s| s.get("block_ttl_secs"))
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);

    Some(RuleUpsertInput {
        rule_id,
        title,
        severity,
        status,
        response_level,
        default_action,
        description,
        platforms,
        mitre_attack,
        category,
        match_mode,
        conditions,
        rate_group_by,
        rate_threshold,
        rate_window_secs,
        block_ttl_secs,
        remediation,
    })
}

/// Idempotent schema migration + auto-seed from `rules-content/*.yaml`.
pub async fn ensure_schema_and_seed(pool: &PgPool) -> anyhow::Result<()> {
    let alters = [
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS platforms JSONB NOT NULL DEFAULT '[\"linux\",\"windows\"]'::jsonb",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS mitre_attack JSONB NOT NULL DEFAULT '[]'::jsonb",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'auth'",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS match_mode TEXT NOT NULL DEFAULT 'all'",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS conditions JSONB NOT NULL DEFAULT '[]'::jsonb",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS rate_group_by TEXT",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS rate_threshold INT",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS rate_window_secs INT",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS block_ttl_secs INT",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS remediation TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS yaml_content TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE rules_state ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'builtin'",
    ];
    for stmt in alters {
        sqlx::query(stmt).execute(pool).await?;
    }

    let primary_dir = rules_dir();
    let fallback_dir = PathBuf::from("rules-content");
    let seed_dir = {
        let primary_has_yaml = fs::read_dir(&primary_dir)
            .map(|it| {
                it.flatten()
                    .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("yaml"))
            })
            .unwrap_or(false);
        if primary_has_yaml {
            primary_dir.clone()
        } else if fallback_dir != primary_dir && fallback_dir.exists() {
            tracing::warn!(
                "WARDKNOX_RULES_DIR ({:?}) is missing or empty; seeding built-in rules from {:?}",
                primary_dir,
                fallback_dir
            );
            fallback_dir
        } else {
            primary_dir.clone()
        }
    };

    if let Ok(entries) = fs::read_dir(&seed_dir) {
        let mut seeded = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            let Ok(raw_yaml) = fs::read_to_string(&p) else {
                continue;
            };
            let Some(rule) = parse_yaml_to_rule(&raw_yaml) else {
                tracing::warn!("skipped unparseable built-in rule {:?}", p);
                continue;
            };
            let res = sqlx::query(
                "INSERT INTO rules_state
                 (rule_id, title, severity, status, response_level, default_action, description, platforms, mitre_attack, category, match_mode, conditions, rate_group_by, rate_threshold, rate_window_secs, block_ttl_secs, remediation, yaml_content, source)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,'builtin')
                 ON CONFLICT (rule_id) DO NOTHING",
            )
            .bind(&rule.rule_id)
            .bind(&rule.title)
            .bind(&rule.severity)
            .bind(&rule.status)
            .bind(rule.response_level)
            .bind(&rule.default_action)
            .bind(&rule.description)
            .bind(json!(rule.platforms))
            .bind(json!(rule.mitre_attack))
            .bind(&rule.category)
            .bind(&rule.match_mode)
            .bind(json!(rule.conditions))
            .bind(&rule.rate_group_by)
            .bind(rule.rate_threshold)
            .bind(rule.rate_window_secs)
            .bind(rule.block_ttl_secs)
            .bind(&rule.remediation)
            .bind(&raw_yaml)
            .execute(pool)
            .await;
            match res {
                Ok(done) if done.rows_affected() > 0 => {
                    seeded += 1;
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!("failed to seed rule '{}': {err}", rule.rule_id);
                }
            }
        }
        if seeded > 0 {
            tracing::info!("Seeded {seeded} built-in detection rules into rules_state from {:?}", seed_dir);
        }
    } else {
        tracing::warn!("Could not read rules directory {:?} for built-in seeding", seed_dir);
    }
    Ok(())
}

pub async fn fetch_all_rules(pool: &PgPool) -> Vec<Value> {
    let rows = sqlx::query(
        "SELECT rule_id, title, severity, status, response_level, default_action, description, platforms, mitre_attack, category, match_mode, conditions, rate_group_by, rate_threshold, rate_window_secs, block_ttl_secs, remediation, yaml_content, source, updated_at
         FROM rules_state ORDER BY rule_id ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(|r| {
            json!({
                "rule_id": r.get::<String, _>(0),
                "title": r.get::<String, _>(1),
                "severity": r.get::<String, _>(2),
                "status": r.get::<String, _>(3),
                "response_level": r.get::<i32, _>(4),
                "default_action": r.get::<String, _>(5),
                "description": r.get::<String, _>(6),
                "platforms": r.get::<Value, _>(7),
                "mitre_attack": r.get::<Value, _>(8),
                "category": r.get::<String, _>(9),
                "match_mode": r.get::<String, _>(10),
                "conditions": r.get::<Value, _>(11),
                "rate_group_by": r.get::<Option<String>, _>(12),
                "rate_threshold": r.get::<Option<i32>, _>(13),
                "rate_window_secs": r.get::<Option<i32>, _>(14),
                "block_ttl_secs": r.get::<Option<i32>, _>(15),
                "remediation": r.get::<String, _>(16),
                "yaml_content": r.get::<String, _>(17),
                "source": r.get::<String, _>(18),
                "updated_at": r.get::<chrono::DateTime<chrono::Utc>, _>(19),
            })
        })
        .collect()
}

pub async fn upsert_rule_in_db(
    pool: &PgPool,
    rule: &RuleUpsertInput,
    is_create: bool,
) -> anyhow::Result<Value> {
    let yaml = generate_rule_yaml(rule)?;
    if is_create {
        sqlx::query(
            "INSERT INTO rules_state
             (rule_id, title, severity, status, response_level, default_action, description, platforms, mitre_attack, category, match_mode, conditions, rate_group_by, rate_threshold, rate_window_secs, block_ttl_secs, remediation, yaml_content, source, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,'ui',now())",
        )
        .bind(&rule.rule_id)
        .bind(&rule.title)
        .bind(&rule.severity)
        .bind(&rule.status)
        .bind(rule.response_level)
        .bind(&rule.default_action)
        .bind(&rule.description)
        .bind(json!(rule.platforms))
        .bind(json!(rule.mitre_attack))
        .bind(&rule.category)
        .bind(&rule.match_mode)
        .bind(json!(rule.conditions))
        .bind(&rule.rate_group_by)
        .bind(rule.rate_threshold)
        .bind(rule.rate_window_secs)
        .bind(rule.block_ttl_secs)
        .bind(&rule.remediation)
        .bind(&yaml)
        .execute(pool)
        .await?;
    } else {
        let done = sqlx::query(
            "UPDATE rules_state
             SET title=$2, severity=$3, status=$4, response_level=$5, default_action=$6, description=$7,
                 platforms=$8, mitre_attack=$9, category=$10, match_mode=$11, conditions=$12,
                 rate_group_by=$13, rate_threshold=$14, rate_window_secs=$15, block_ttl_secs=$16,
                 remediation=$17, yaml_content=$18, source='ui', updated_at=now()
             WHERE rule_id=$1",
        )
        .bind(&rule.rule_id)
        .bind(&rule.title)
        .bind(&rule.severity)
        .bind(&rule.status)
        .bind(rule.response_level)
        .bind(&rule.default_action)
        .bind(&rule.description)
        .bind(json!(rule.platforms))
        .bind(json!(rule.mitre_attack))
        .bind(&rule.category)
        .bind(&rule.match_mode)
        .bind(json!(rule.conditions))
        .bind(&rule.rate_group_by)
        .bind(rule.rate_threshold)
        .bind(rule.rate_window_secs)
        .bind(rule.block_ttl_secs)
        .bind(&rule.remediation)
        .bind(&yaml)
        .execute(pool)
        .await?;
        if done.rows_affected() == 0 {
            anyhow::bail!("rule '{}' not found", rule.rule_id);
        }
    }

    // Sync to disk so `/install/rules` immediately serves the updated YAML to agents.
    write_rule_yaml_to_disk(&rule.rule_id, &yaml)?;
    Ok(json!({ "ok": true, "rule_id": rule.rule_id, "yaml_content": yaml }))
}

pub async fn sync_status_change_to_yaml(pool: &PgPool, rule_id: &str, new_status: &str) {
    let row = sqlx::query("SELECT yaml_content FROM rules_state WHERE rule_id=$1")
        .bind(rule_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    let Some(r) = row else { return };
    let existing: String = r.get(0);
    if let Some(mut parsed) = parse_yaml_to_rule(&existing) {
        parsed.status = new_status.to_string();
        if let Ok(updated_yaml) = generate_rule_yaml(&parsed) {
            let _ = sqlx::query("UPDATE rules_state SET yaml_content=$1 WHERE rule_id=$2")
                .bind(&updated_yaml)
                .bind(rule_id)
                .execute(pool)
                .await;
            let _ = write_rule_yaml_to_disk(rule_id, &updated_yaml);
        }
    }
}
