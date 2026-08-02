CREATE TABLE metrics_samples (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	server_id INTEGER NOT NULL,
	timestamp TEXT NOT NULL,
	cpu_usage REAL NOT NULL DEFAULT 0,
	memory_used INTEGER NOT NULL DEFAULT 0,
	memory_total INTEGER NOT NULL DEFAULT 0,
	swap_used INTEGER NOT NULL DEFAULT 0,
	load_1m REAL NOT NULL DEFAULT 0,
	load_5m REAL NOT NULL DEFAULT 0,
	load_15m REAL NOT NULL DEFAULT 0,
	disk_usage REAL NOT NULL DEFAULT 0,
	network_rx INTEGER NOT NULL DEFAULT 0,
	network_tx INTEGER NOT NULL DEFAULT 0,
	failed_services INTEGER NOT NULL DEFAULT 0,
	latency_ms INTEGER NOT NULL DEFAULT 0,
	FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX idx_metrics_samples_server_time
	ON metrics_samples(server_id, timestamp DESC);
