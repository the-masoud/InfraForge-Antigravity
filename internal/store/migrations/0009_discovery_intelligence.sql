CREATE TABLE discovery_inventory_baselines (
	server_id INTEGER NOT NULL,
	scope TEXT NOT NULL,
	producer TEXT NOT NULL,
	collected_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	PRIMARY KEY(server_id, scope, producer),
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE TABLE discovery_inventory_items (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER NOT NULL,
	scope TEXT NOT NULL,
	producer TEXT NOT NULL,
	identity TEXT NOT NULL,
	attributes_json TEXT NOT NULL,
	collected_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE,
	FOREIGN KEY(server_id, scope, producer)
		REFERENCES discovery_inventory_baselines(server_id, scope, producer) ON DELETE CASCADE
);

CREATE UNIQUE INDEX idx_discovery_inventory_identity
	ON discovery_inventory_items(server_id, scope, producer, identity);
CREATE INDEX idx_discovery_inventory_list
	ON discovery_inventory_items(server_id, scope, identity, id);

CREATE TABLE discovery_runs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER NOT NULL,
	source TEXT NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT,
	overall_outcome TEXT NOT NULL,
	system_outcome TEXT NOT NULL,
	hardware_outcome TEXT NOT NULL,
	services_outcome TEXT NOT NULL,
	packages_outcome TEXT NOT NULL,
	runtime_outcome TEXT NOT NULL DEFAULT 'not_collected',
	logs_outcome TEXT NOT NULL DEFAULT 'not_collected',
	failure_code TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX idx_discovery_runs_server
	ON discovery_runs(server_id, started_at DESC, id DESC);

CREATE TABLE infrastructure_findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER NOT NULL,
	kind TEXT NOT NULL,
	severity TEXT NOT NULL,
	summary TEXT NOT NULL,
	explanation TEXT NOT NULL,
	recommendation TEXT NOT NULL,
	evidence_json TEXT NOT NULL,
	observed_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX idx_infrastructure_findings_server
	ON infrastructure_findings(server_id, observed_at DESC, id DESC);
