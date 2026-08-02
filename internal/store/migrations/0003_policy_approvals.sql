CREATE TABLE policies (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	effect TEXT NOT NULL CHECK(effect IN ('allow', 'deny')),
	actor_scope TEXT NOT NULL DEFAULT '*',
	server_scope TEXT NOT NULL DEFAULT '*',
	operation TEXT NOT NULL,
	executable TEXT NOT NULL DEFAULT '',
	argument_pattern TEXT NOT NULL DEFAULT '',
	path_prefix TEXT NOT NULL DEFAULT '',
	target_cidrs TEXT NOT NULL DEFAULT '',
	risk TEXT NOT NULL DEFAULT 'change' CHECK(risk IN ('read', 'change', 'destructive')),
	approval_required INTEGER NOT NULL DEFAULT 1,
	enabled INTEGER NOT NULL DEFAULT 1,
	priority INTEGER NOT NULL DEFAULT 100,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_policies_operation ON policies(operation, enabled, priority);

CREATE TABLE approval_requests (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	requester_type TEXT NOT NULL,
	requester_id INTEGER,
	operation TEXT NOT NULL,
	server_scope TEXT NOT NULL,
	payload_digest TEXT NOT NULL,
	payload_ciphertext TEXT NOT NULL,
	risk TEXT NOT NULL CHECK(risk IN ('change', 'destructive')),
	status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'denied', 'expired', 'consumed', 'cancelled')),
	reason TEXT NOT NULL DEFAULT '',
	max_runs INTEGER NOT NULL DEFAULT 1,
	used_runs INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX idx_approvals_status ON approval_requests(status, expires_at);

CREATE TABLE approval_decisions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	approval_id INTEGER NOT NULL,
	approver_user_id INTEGER NOT NULL,
	decision TEXT NOT NULL CHECK(decision IN ('approve', 'deny')),
	comment TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	UNIQUE(approval_id, approver_user_id),
	FOREIGN KEY(approval_id) REFERENCES approval_requests(id) ON DELETE CASCADE,
	FOREIGN KEY(approver_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE operation_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	request_id TEXT NOT NULL UNIQUE,
	actor_type TEXT NOT NULL,
	actor_id INTEGER,
	server_id INTEGER,
	operation TEXT NOT NULL,
	payload_digest TEXT NOT NULL,
	policy_decision TEXT NOT NULL,
	approval_id INTEGER,
	status TEXT NOT NULL,
	outcome TEXT NOT NULL DEFAULT '',
	error_code TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	finished_at TEXT,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE SET NULL,
	FOREIGN KEY(approval_id) REFERENCES approval_requests(id) ON DELETE SET NULL
);
