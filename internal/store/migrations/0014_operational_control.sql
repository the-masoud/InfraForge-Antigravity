-- Migration 0014: Operational Control & Action Management

CREATE TABLE IF NOT EXISTS action_catalog_entries (
    action_type TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('READ_ONLY', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    autonomous_eligible INTEGER NOT NULL DEFAULT 0 CHECK(autonomous_eligible IN (0, 1)),
    requires_maintenance INTEGER NOT NULL DEFAULT 0 CHECK(requires_maintenance IN (0, 1)),
    verification_strategy TEXT NOT NULL,
    default_timeout_seconds INTEGER NOT NULL DEFAULT 60
);

INSERT OR IGNORE INTO action_catalog_entries (action_type, display_name, description, risk_level, autonomous_eligible, requires_maintenance, verification_strategy, default_timeout_seconds) VALUES
('service_status', 'Check Service Status', 'Queries systemd active status for a target service', 'READ_ONLY', 1, 0, 'systemctl_is_active', 10),
('collect_diagnostics', 'Collect Diagnostics', 'Collects bounded system facts and recent journal logs', 'READ_ONLY', 1, 0, 'facts_collected', 30),
('restart_service', 'Restart Service', 'Restarts a systemd service (systemctl restart)', 'MEDIUM', 1, 0, 'systemctl_is_active', 60),
('start_service', 'Start Service', 'Starts an inactive systemd service (systemctl start)', 'MEDIUM', 1, 0, 'systemctl_is_active', 60),
('stop_service', 'Stop Service', 'Stops an active systemd service (systemctl stop)', 'HIGH', 0, 1, 'systemctl_is_inactive', 60),
('reload_service', 'Reload Service Configuration', 'Reloads systemd service configuration (systemctl reload)', 'LOW', 1, 0, 'systemctl_is_active', 30),
('enable_service', 'Enable Service Autostart', 'Enables systemd service autostart on boot (systemctl enable)', 'MEDIUM', 0, 0, 'systemctl_is_enabled', 30),
('disable_service', 'Disable Service Autostart', 'Disables systemd service autostart on boot (systemctl disable)', 'HIGH', 0, 1, 'systemctl_is_disabled', 30);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    window_id TEXT PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_maintenance_windows_server ON maintenance_windows(server_id, enabled);

CREATE TABLE IF NOT EXISTS action_previews (
    preview_id TEXT PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    action_type TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    dry_run_summary TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE action_requests ADD COLUMN rejection_reason TEXT;
ALTER TABLE action_requests ADD COLUMN rejected_by TEXT;
