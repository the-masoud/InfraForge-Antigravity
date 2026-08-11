-- Migration 0016: Operational Control Plane Indexing & Suspension Tracking

CREATE INDEX IF NOT EXISTS idx_servers_autonomy ON servers(autonomy_mode, autonomy_suspended_until);
CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at, state);
CREATE INDEX IF NOT EXISTS idx_autonomous_decisions_code ON autonomous_decisions(decision_code, created_at);
