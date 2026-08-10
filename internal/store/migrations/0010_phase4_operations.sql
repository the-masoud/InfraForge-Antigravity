-- Phase 4 completes the existing administration, OAuth and controlled
-- scheduling foundations. This migration is additive to the Phase 3 schema.

CREATE TABLE oauth_consents (
	user_id INTEGER NOT NULL,
	client_id TEXT NOT NULL,
	scope TEXT NOT NULL,
	granted_at TEXT NOT NULL,
	revoked_at TEXT,
	PRIMARY KEY(user_id, client_id),
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
	FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

ALTER TABLE oauth_tokens ADD COLUMN rotated_at TEXT;
ALTER TABLE oauth_tokens ADD COLUMN replaced_by_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_oauth_tokens_refresh ON oauth_tokens(refresh_hash);

ALTER TABLE webhook_endpoints ADD COLUMN destination_type TEXT NOT NULL DEFAULT 'generic' CHECK(destination_type IN ('generic', 'slack'));
ALTER TABLE webhook_endpoints ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;

CREATE TABLE credential_profiles (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	auth_type TEXT NOT NULL CHECK(auth_type IN ('password', 'private_key', 'ssh_agent', 'ssh_certificate')),
	credential_ciphertext TEXT NOT NULL,
	passphrase_ciphertext TEXT NOT NULL DEFAULT '',
	certificate_ciphertext TEXT NOT NULL DEFAULT '',
	source_type TEXT NOT NULL DEFAULT 'encrypted' CHECK(source_type IN ('encrypted', 'ssh_agent', 'environment', 'protected_file')),
	source_ref TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE server_credential_profiles (
	server_id INTEGER PRIMARY KEY,
	profile_id INTEGER NOT NULL,
	assigned_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE,
	FOREIGN KEY(profile_id) REFERENCES credential_profiles(id) ON DELETE RESTRICT
);
CREATE INDEX idx_server_credential_profile ON server_credential_profiles(profile_id, server_id);

ALTER TABLE job_versions ADD COLUMN approved_until TEXT;
ALTER TABLE job_versions ADD COLUMN approval_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE job_versions ADD COLUMN approved_max_runs INTEGER NOT NULL DEFAULT 0 CHECK(approved_max_runs >= 0);
ALTER TABLE job_versions ADD COLUMN approved_runs INTEGER NOT NULL DEFAULT 0 CHECK(approved_runs >= 0);
ALTER TABLE job_versions ADD COLUMN canary_count INTEGER NOT NULL DEFAULT 0 CHECK(canary_count >= 0);
ALTER TABLE job_versions ADD COLUMN batch_size INTEGER NOT NULL DEFAULT 1 CHECK(batch_size >= 1 AND batch_size <= 100);
ALTER TABLE job_versions ADD COLUMN stop_on_failure INTEGER NOT NULL DEFAULT 1;
ALTER TABLE job_runs ADD COLUMN execution_key TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_job_runs_execution ON job_runs(execution_key, status, id);

CREATE TABLE job_run_targets (
	run_id INTEGER NOT NULL,
	server_id INTEGER NOT NULL,
	ordinal INTEGER NOT NULL,
	batch_number INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','succeeded','failed','cancelled','skipped','outcome_unknown')),
	PRIMARY KEY(run_id, server_id),
	UNIQUE(run_id, ordinal),
	FOREIGN KEY(run_id) REFERENCES job_runs(id) ON DELETE CASCADE,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_job_run_targets_batch ON job_run_targets(run_id, batch_number, ordinal);

CREATE TABLE job_version_targets (
	job_id INTEGER NOT NULL,
	job_version INTEGER NOT NULL,
	server_id INTEGER NOT NULL,
	ordinal INTEGER NOT NULL,
	batch_number INTEGER NOT NULL,
	PRIMARY KEY(job_id, job_version, server_id),
	UNIQUE(job_id, job_version, ordinal),
	FOREIGN KEY(job_id, job_version) REFERENCES job_versions(job_id, version) ON DELETE CASCADE,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_job_version_targets_batch ON job_version_targets(job_id, job_version, batch_number, ordinal);

CREATE INDEX idx_users_cursor ON users(id);
CREATE INDEX idx_roles_cursor ON roles(id);
CREATE INDEX idx_groups_cursor ON server_groups(id);
CREATE INDEX idx_policies_cursor ON policies(id);
CREATE INDEX idx_approvals_cursor ON approval_requests(id);
CREATE INDEX idx_monitors_cursor ON monitors(id);
CREATE INDEX idx_alert_events_cursor ON alert_events(id);
CREATE INDEX idx_webhook_destinations ON webhook_endpoints(destination_type, enabled, id);
CREATE INDEX idx_audit_cursor ON audit_events(id);
