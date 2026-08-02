CREATE TABLE monitors (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	target_type TEXT NOT NULL CHECK(target_type IN ('server', 'group')),
	target_id INTEGER NOT NULL,
	schedule_kind TEXT NOT NULL CHECK(schedule_kind IN ('interval', 'cron')),
	schedule_value TEXT NOT NULL,
	timezone TEXT NOT NULL DEFAULT 'UTC',
	timeout_seconds INTEGER NOT NULL DEFAULT 30,
	enabled INTEGER NOT NULL DEFAULT 1,
	consecutive_failures INTEGER NOT NULL DEFAULT 0,
	last_state TEXT NOT NULL DEFAULT 'unknown',
	last_transition_at TEXT,
	next_run_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_monitors_due ON monitors(enabled, next_run_at);

CREATE TABLE monitoring_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	monitor_id INTEGER,
	server_id INTEGER NOT NULL,
	state TEXT NOT NULL,
	latency_ms INTEGER NOT NULL DEFAULT 0,
	disk_percent REAL,
	hostname TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL DEFAULT '',
	kernel TEXT NOT NULL DEFAULT '',
	error_code TEXT NOT NULL DEFAULT '',
	error_summary TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL,
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE SET NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_monitoring_server_time ON monitoring_history(server_id, checked_at DESC);

CREATE TABLE jobs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	job_type TEXT NOT NULL CHECK(job_type IN ('health_check', 'command')),
	target_type TEXT NOT NULL CHECK(target_type IN ('server', 'group')),
	target_id INTEGER NOT NULL,
	schedule_kind TEXT NOT NULL CHECK(schedule_kind IN ('manual', 'interval', 'cron')),
	schedule_value TEXT NOT NULL DEFAULT '',
	timezone TEXT NOT NULL DEFAULT 'UTC',
	enabled INTEGER NOT NULL DEFAULT 1,
	current_version INTEGER NOT NULL DEFAULT 1,
	next_run_at TEXT,
	created_by INTEGER,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1,
	FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX idx_jobs_due ON jobs(enabled, next_run_at);

CREATE TABLE job_versions (
	job_id INTEGER NOT NULL,
	version INTEGER NOT NULL,
	executable TEXT NOT NULL DEFAULT '',
	arguments_json TEXT NOT NULL DEFAULT '[]',
	working_directory TEXT NOT NULL DEFAULT '',
	timeout_seconds INTEGER NOT NULL DEFAULT 60,
	max_retries INTEGER NOT NULL DEFAULT 0,
	risk TEXT NOT NULL DEFAULT 'read' CHECK(risk IN ('read', 'change', 'destructive')),
	target_cidrs TEXT NOT NULL DEFAULT '',
	payload_digest TEXT NOT NULL,
	approval_id INTEGER,
	created_by INTEGER,
	created_at TEXT NOT NULL,
	PRIMARY KEY(job_id, version),
	FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE CASCADE,
	FOREIGN KEY(approval_id) REFERENCES approval_requests(id) ON DELETE SET NULL,
	FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE job_runs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id INTEGER,
	job_version INTEGER NOT NULL,
	server_id INTEGER NOT NULL,
	trigger_type TEXT NOT NULL CHECK(trigger_type IN ('schedule', 'manual', 'mcp', 'monitor')),
	status TEXT NOT NULL CHECK(status IN ('queued', 'approval_required', 'running', 'succeeded', 'failed', 'cancelled', 'outcome_unknown')),
	attempt INTEGER NOT NULL DEFAULT 0,
	requested_by_type TEXT NOT NULL DEFAULT 'system',
	requested_by_id INTEGER,
	lease_owner TEXT NOT NULL DEFAULT '',
	lease_expires_at TEXT,
	cancel_requested INTEGER NOT NULL DEFAULT 0,
	exit_code INTEGER,
	stdout_ciphertext TEXT NOT NULL DEFAULT '',
	stderr_ciphertext TEXT NOT NULL DEFAULT '',
	output_truncated INTEGER NOT NULL DEFAULT 0,
	error_code TEXT NOT NULL DEFAULT '',
	error_summary TEXT NOT NULL DEFAULT '',
	queued_at TEXT NOT NULL,
	started_at TEXT,
	finished_at TEXT,
	retain_until TEXT NOT NULL,
	FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE SET NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_job_runs_queue ON job_runs(status, queued_at);
CREATE INDEX idx_job_runs_job ON job_runs(job_id, id DESC);

CREATE TABLE alert_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	monitor_id INTEGER,
	kind TEXT NOT NULL CHECK(kind IN ('state_change', 'latency', 'disk', 'failures')),
	threshold REAL,
	failure_count INTEGER NOT NULL DEFAULT 1,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);

CREATE TABLE webhook_endpoints (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	url TEXT NOT NULL,
	secret_ciphertext TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE alert_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	rule_id INTEGER,
	monitor_id INTEGER,
	server_id INTEGER,
	dedupe_key TEXT NOT NULL,
	state TEXT NOT NULL,
	summary TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('open', 'acknowledged', 'resolved')),
	delivery_attempts INTEGER NOT NULL DEFAULT 0,
	next_delivery_at TEXT,
	created_at TEXT NOT NULL,
	resolved_at TEXT,
	UNIQUE(dedupe_key, status),
	FOREIGN KEY(rule_id) REFERENCES alert_rules(id) ON DELETE SET NULL,
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE SET NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE SET NULL
);

CREATE TABLE scheduler_leases (
	name TEXT PRIMARY KEY,
	owner TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
