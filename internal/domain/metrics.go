package domain

import "time"

type MetricSample struct {
	ID             int64     `json:"id"`
	ServerID       int64     `json:"serverId"`
	Timestamp      time.Time `json:"timestamp"`
	CPUUsage       float64   `json:"cpuUsage"`
	MemoryUsed     uint64    `json:"memoryUsed"`
	MemoryTotal    uint64    `json:"memoryTotal"`
	SwapUsed       uint64    `json:"swapUsed"`
	Load1M         float64   `json:"load1m"`
	Load5M         float64   `json:"load5m"`
	Load15M        float64   `json:"load15m"`
	DiskUsage      float64   `json:"diskUsage"`
	NetworkRX      uint64    `json:"networkRx"`
	NetworkTX      uint64    `json:"networkTx"`
	FailedServices int       `json:"failedServices"`
	LatencyMS      int64     `json:"latencyMs"`
}

type MetricHistoryPoint struct {
	Timestamp               time.Time `json:"timestamp"`
	CPUPercent              float64   `json:"cpuPercent"`
	CPUMinPercent           float64   `json:"cpuMinPercent"`
	CPUMaxPercent           float64   `json:"cpuMaxPercent"`
	MemoryUsedBytes         uint64    `json:"memoryUsedBytes"`
	MemoryTotalBytes        uint64    `json:"memoryTotalBytes"`
	DiskUsagePercent        float64   `json:"diskUsagePercent"`
	DiskMinPercent          float64   `json:"diskMinPercent"`
	DiskMaxPercent          float64   `json:"diskMaxPercent"`
	Load1                   float64   `json:"load1"`
	Load5                   float64   `json:"load5"`
	Load15                  float64   `json:"load15"`
	FailedServices          int       `json:"failedServices"`
	LatencyMS               int64     `json:"latencyMs"`
	LatencyMinMS            int64     `json:"latencyMinMs"`
	LatencyMaxMS            int64     `json:"latencyMaxMs"`
	NetworkRXBytesPerSecond *float64  `json:"networkRxBytesPerSecond"`
	NetworkTXBytesPerSecond *float64  `json:"networkTxBytesPerSecond"`
}

type MetricHistory struct {
	ServerID       int64                `json:"serverId"`
	Range          string               `json:"range"`
	From           time.Time            `json:"from"`
	To             time.Time            `json:"to"`
	BucketSeconds  int64                `json:"bucketSeconds"`
	Points         []MetricHistoryPoint `json:"points"`
	Units          map[string]string    `json:"units"`
	Aggregation    map[string]string    `json:"aggregation"`
	RawSampleCount int                  `json:"rawSampleCount"`
}
