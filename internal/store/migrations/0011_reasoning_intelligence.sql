-- Phase 5 persists only operator-safe reasoning outcomes and evidence
-- references. Provider credentials, prompts, raw provider responses, and
-- chain-of-thought are never stored.

CREATE TABLE reasoning_runs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER NOT NULL,
	requester TEXT NOT NULL,
	objective TEXT NOT NULL,
	provider TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('running','succeeded','failed','cancelled')),
	context_digest TEXT NOT NULL,
	result_json TEXT,
	error_code TEXT,
	error_summary TEXT,
	started_at TEXT NOT NULL,
	completed_at TEXT,
	created_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_reasoning_runs_server_cursor ON reasoning_runs(server_id, id DESC);
CREATE INDEX idx_reasoning_runs_status ON reasoning_runs(status, id DESC);

CREATE TABLE reasoning_run_evidence (
	run_id INTEGER NOT NULL,
	ordinal INTEGER NOT NULL,
	kind TEXT NOT NULL,
	reference TEXT NOT NULL,
	summary TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(run_id, ordinal),
	FOREIGN KEY(run_id) REFERENCES reasoning_runs(id) ON DELETE CASCADE
);
CREATE INDEX idx_reasoning_evidence_reference ON reasoning_run_evidence(kind, reference, run_id);

INSERT OR IGNORE INTO permissions(name, description) VALUES
	('reasoning.read', 'View bounded model-assisted infrastructure analyses'),
	('reasoning.run', 'Request bounded model-assisted infrastructure analysis');

INSERT OR IGNORE INTO role_permissions(role_id, permission)
	SELECT id, 'reasoning.read' FROM roles WHERE name IN ('administrator','operator','viewer','auditor');
INSERT OR IGNORE INTO role_permissions(role_id, permission)
	SELECT id, 'reasoning.run' FROM roles WHERE name IN ('administrator','operator');
