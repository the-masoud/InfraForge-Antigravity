-- Migration 0015: Autonomous Incident Response & Shadow Mode

ALTER TABLE servers ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'off' CHECK(autonomy_mode IN ('off', 'shadow', 'active'));
ALTER TABLE servers ADD COLUMN autonomy_suspended_until TIMESTAMP;

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    resource TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    state TEXT NOT NULL CHECK(state IN ('open', 'investigating', 'action_proposed', 'remediating', 'verifying', 'resolved', 'escalated', 'closed')),
    opened_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    closed_at TIMESTAMP,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    related_action_ids_json TEXT NOT NULL DEFAULT '[]',
    escalation_reason TEXT,
    autonomous_attempt_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_server_state ON incidents(server_id, state);
CREATE INDEX IF NOT EXISTS idx_incidents_resource ON incidents(server_id, resource, incident_type);

CREATE TABLE IF NOT EXISTS incident_timeline (
    event_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK(actor_type IN ('system', 'user', 'ai', 'autonomous')),
    details_json TEXT NOT NULL DEFAULT '{}',
    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_incident_timeline ON incident_timeline(incident_id, timestamp);

CREATE TABLE IF NOT EXISTS autonomous_decisions (
    decision_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    autonomy_mode TEXT NOT NULL CHECK(autonomy_mode IN ('off', 'shadow', 'active')),
    decision_code TEXT NOT NULL CHECK(decision_code IN ('DENY', 'SHADOW_ONLY', 'ALLOW_ACTIVE')),
    reason_code TEXT NOT NULL,
    reason_summary TEXT NOT NULL,
    proposed_action_type TEXT NOT NULL,
    would_execute INTEGER NOT NULL DEFAULT 0 CHECK(would_execute IN (0, 1)),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_autonomous_decisions ON autonomous_decisions(server_id, created_at);

CREATE TABLE IF NOT EXISTS trigger_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    proposed_action_type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
