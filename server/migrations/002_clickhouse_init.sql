-- High-volume security event storage (ClickHouse)
-- DPDP Rules 2025 Rule 8 mandates a MINIMUM of 1 year (365 days) retention for
-- system, access, and security logs to support incident detection and forensics.
-- Increase INTERVAL if sector regulations (RBI/SEBI) require longer retention.

CREATE DATABASE IF NOT EXISTS wardknox;

CREATE TABLE IF NOT EXISTS wardknox.events (
    event_id String,
    tenant_id LowCardinality(String),
    agent_id String,
    platform LowCardinality(String),
    category LowCardinality(String),
    severity LowCardinality(String),
    summary String,
    fields_json String,
    redacted_fields_count UInt32 DEFAULT 0,
    residency_region LowCardinality(String) DEFAULT 'IN',
    event_time DateTime64(3, 'UTC')
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_time)
ORDER BY (tenant_id, agent_id, category, event_time)
TTL toDateTime(event_time) + INTERVAL 365 DAY;
