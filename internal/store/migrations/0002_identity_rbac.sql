ALTER TABLE servers ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE servers ADD COLUMN archived_at TEXT;
CREATE UNIQUE INDEX idx_servers_name_nocase ON servers(name COLLATE NOCASE);

ALTER TABLE audit_events ADD COLUMN actor_type TEXT NOT NULL DEFAULT 'system';
ALTER TABLE audit_events ADD COLUMN actor_id INTEGER;
ALTER TABLE audit_events ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN source_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN policy_decision TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN approval_id INTEGER;
ALTER TABLE audit_events ADD COLUMN payload_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN outcome TEXT NOT NULL DEFAULT '';

CREATE TABLE users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL COLLATE NOCASE UNIQUE,
	display_name TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	mfa_required INTEGER NOT NULL DEFAULT 0,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	locked_until TEXT,
	last_login_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE roles (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	builtin INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);

CREATE TABLE permissions (
	name TEXT PRIMARY KEY,
	description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE role_permissions (
	role_id INTEGER NOT NULL,
	permission TEXT NOT NULL,
	PRIMARY KEY(role_id, permission),
	FOREIGN KEY(role_id) REFERENCES roles(id) ON DELETE CASCADE,
	FOREIGN KEY(permission) REFERENCES permissions(name) ON DELETE CASCADE
);

CREATE TABLE user_roles (
	user_id INTEGER NOT NULL,
	role_id INTEGER NOT NULL,
	PRIMARY KEY(user_id, role_id),
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
	FOREIGN KEY(role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE sessions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	csrf_hash TEXT NOT NULL,
	source_ip TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	mfa_verified INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	revoked_at TEXT,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_sessions_user ON sessions(user_id, expires_at);

CREATE TABLE mfa_factors (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	kind TEXT NOT NULL CHECK(kind IN ('totp', 'recovery')),
	secret_ciphertext TEXT NOT NULL DEFAULT '',
	code_hash TEXT NOT NULL DEFAULT '',
	confirmed_at TEXT,
	used_at TEXT,
	created_at TEXT NOT NULL,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE service_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	token_prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	user_id INTEGER,
	permissions TEXT NOT NULL DEFAULT '',
	server_scope TEXT NOT NULL DEFAULT '',
	source_cidrs TEXT NOT NULL DEFAULT '',
	max_concurrency INTEGER NOT NULL DEFAULT 4,
	expires_at TEXT,
	last_used_at TEXT,
	revoked_at TEXT,
	legacy INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX idx_service_tokens_prefix ON service_tokens(token_prefix);

CREATE TABLE server_groups (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL COLLATE NOCASE UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revision INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE server_group_members (
	group_id INTEGER NOT NULL,
	server_id INTEGER NOT NULL,
	PRIMARY KEY(group_id, server_id),
	FOREIGN KEY(group_id) REFERENCES server_groups(id) ON DELETE CASCADE,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE TABLE oauth_clients (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	client_id TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	redirect_uris TEXT NOT NULL,
	created_at TEXT NOT NULL,
	revoked_at TEXT
);

CREATE TABLE oauth_codes (
	code_hash TEXT PRIMARY KEY,
	client_id TEXT NOT NULL,
	user_id INTEGER NOT NULL,
	redirect_uri TEXT NOT NULL,
	code_challenge TEXT NOT NULL,
	scope TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	used_at TEXT,
	FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE oauth_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	access_hash TEXT NOT NULL UNIQUE,
	refresh_hash TEXT NOT NULL UNIQUE,
	client_id TEXT NOT NULL,
	user_id INTEGER NOT NULL,
	scope TEXT NOT NULL,
	access_expires_at TEXT NOT NULL,
	refresh_expires_at TEXT NOT NULL,
	revoked_at TEXT,
	created_at TEXT NOT NULL,
	FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

INSERT INTO permissions(name, description) VALUES
	('servers.read', 'View servers and status'),
	('servers.manage', 'Create, edit, archive, and delete servers'),
	('credentials.manage', 'Replace SSH credentials'),
	('operations.read', 'Run health checks and read remote data'),
	('operations.write', 'Request remote changes'),
	('operations.approve', 'Approve remote changes'),
	('jobs.read', 'View monitors, jobs, and run history'),
	('jobs.manage', 'Create and edit monitors and jobs'),
	('jobs.run', 'Start and cancel jobs'),
	('users.manage', 'Manage users, roles, and service tokens'),
	('policies.manage', 'Manage policies and server groups'),
	('audit.read', 'View audit history'),
	('system.manage', 'Manage system configuration and backups');

INSERT INTO roles(name, description, builtin, created_at) VALUES
	('administrator', 'Full InfraForge administration', 1, strftime('%Y-%m-%dT%H:%M:%fZ','now')),
	('operator', 'Operate servers, jobs, and approvals', 1, strftime('%Y-%m-%dT%H:%M:%fZ','now')),
	('viewer', 'Read-only inventory and monitoring access', 1, strftime('%Y-%m-%dT%H:%M:%fZ','now')),
	('auditor', 'Read-only monitoring and audit access', 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));

INSERT INTO role_permissions(role_id, permission)
SELECT r.id, p.name FROM roles r CROSS JOIN permissions p WHERE r.name='administrator';
INSERT INTO role_permissions(role_id, permission)
SELECT r.id, p.name FROM roles r JOIN permissions p ON p.name IN
	('servers.read','operations.read','operations.write','operations.approve','jobs.read','jobs.manage','jobs.run','audit.read')
WHERE r.name='operator';
INSERT INTO role_permissions(role_id, permission)
SELECT r.id, p.name FROM roles r JOIN permissions p ON p.name IN
	('servers.read','operations.read','jobs.read')
WHERE r.name='viewer';
INSERT INTO role_permissions(role_id, permission)
SELECT r.id, p.name FROM roles r JOIN permissions p ON p.name IN
	('servers.read','jobs.read','audit.read')
WHERE r.name='auditor';
