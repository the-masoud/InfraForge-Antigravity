CREATE TABLE server_facts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER NOT NULL,
	category TEXT NOT NULL CHECK(length(trim(category)) BETWEEN 1 AND 64),
	name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 128),
	value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 65536),
	value_type TEXT NOT NULL CHECK(value_type IN ('string', 'number', 'boolean', 'json')),
	version TEXT NOT NULL DEFAULT '' CHECK(length(version) <= 256),
	source TEXT NOT NULL DEFAULT '' CHECK(length(source) <= 128),
	metadata TEXT NOT NULL DEFAULT '' CHECK(length(metadata) <= 16384),
	collected_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX idx_server_facts_server_id
	ON server_facts(server_id);

CREATE INDEX idx_server_facts_server_category
	ON server_facts(server_id, category);

CREATE UNIQUE INDEX idx_server_facts_server_category_name
	ON server_facts(server_id, category, name);

CREATE INDEX idx_server_facts_category_name
	ON server_facts(category, name, server_id);
