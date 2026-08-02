CREATE TABLE servers (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	host TEXT NOT NULL,
	port INTEGER NOT NULL DEFAULT 22 CHECK(port BETWEEN 1 AND 65535),
	username TEXT NOT NULL,
	auth_type TEXT NOT NULL CHECK(auth_type IN ('password', 'private_key')),
	credential_ciphertext TEXT NOT NULL,
	passphrase_ciphertext TEXT NOT NULL DEFAULT '',
	tags TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	host_fingerprint TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	last_checked_at TEXT,
	last_status TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_servers_name ON servers(name);

CREATE TABLE audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER,
	action TEXT NOT NULL,
	status TEXT NOT NULL,
	summary TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE SET NULL
);

CREATE INDEX idx_audit_created ON audit_events(created_at DESC);
