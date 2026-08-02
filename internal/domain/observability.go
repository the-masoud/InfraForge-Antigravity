package domain

import "time"

type ServerStatus struct {
	CollectedAt        time.Time          `json:"collectedAt"`
	Hostname           string             `json:"hostname"`
	OS                 string             `json:"os"`
	Kernel             string             `json:"kernel"`
	Uptime             string             `json:"uptime"`
	LatencyMS          int64              `json:"latencyMs"`
	CPU                CPUStatus          `json:"cpu"`
	Load               LoadAverage        `json:"load"`
	Memory             MemoryStatus       `json:"memory"`
	Swap               MemoryUsage        `json:"swap"`
	RootDisk           *FilesystemUsage   `json:"rootDisk,omitempty"`
	Filesystems        []FilesystemUsage  `json:"filesystems"`
	BlockDevices       []BlockDevice      `json:"blockDevices"`
	NetworkInterfaces  []NetworkInterface `json:"networkInterfaces"`
	ProcessCount       int                `json:"processCount"`
	TopCPUProcesses    []ProcessStatus    `json:"topCPUProcesses"`
	TopMemoryProcesses []ProcessStatus    `json:"topMemoryProcesses"`
}

type CPUStatus struct {
	Model        string   `json:"model"`
	Vendor       string   `json:"vendor"`
	Architecture string   `json:"architecture"`
	Cores        int      `json:"cores"`
	Threads      int      `json:"threads"`
	UsedPercent  float64  `json:"usedPercent"`
	TemperatureC *float64 `json:"temperatureC,omitempty"`
}

type ProcessStatus struct {
	PID           int     `json:"pid"`
	User          string  `json:"user"`
	Name          string  `json:"name"`
	CPUPercent    float64 `json:"cpuPercent"`
	MemoryPercent float64 `json:"memoryPercent"`
	RSSBytes      uint64  `json:"rssBytes"`
}

type LoadAverage struct {
	OneMinute      float64 `json:"oneMinute"`
	FiveMinutes    float64 `json:"fiveMinutes"`
	FifteenMinutes float64 `json:"fifteenMinutes"`
}

type MemoryStatus struct {
	TotalBytes     uint64  `json:"totalBytes"`
	UsedBytes      uint64  `json:"usedBytes"`
	AvailableBytes uint64  `json:"availableBytes"`
	CachedBytes    uint64  `json:"cachedBytes,omitempty"`
	UsedPercent    float64 `json:"usedPercent"`
}

type MemoryUsage struct {
	TotalBytes  uint64  `json:"totalBytes"`
	UsedBytes   uint64  `json:"usedBytes"`
	FreeBytes   uint64  `json:"freeBytes"`
	UsedPercent float64 `json:"usedPercent"`
}

type FilesystemUsage struct {
	Filesystem     string  `json:"filesystem"`
	Type           string  `json:"type,omitempty"`
	Mountpoint     string  `json:"mountpoint"`
	TotalBytes     uint64  `json:"totalBytes"`
	UsedBytes      uint64  `json:"usedBytes"`
	AvailableBytes uint64  `json:"availableBytes"`
	UsedPercent    float64 `json:"usedPercent"`
}

type BlockDevice struct {
	Name        string   `json:"name"`
	Parent      string   `json:"parent,omitempty"`
	Type        string   `json:"type"`
	SizeBytes   uint64   `json:"sizeBytes"`
	Filesystem  string   `json:"filesystem,omitempty"`
	Mountpoints []string `json:"mountpoints,omitempty"`
	Model       string   `json:"model,omitempty"`
}

type NetworkInterface struct {
	Name      string           `json:"name"`
	State     string           `json:"state"`
	MAC       string           `json:"mac,omitempty"`
	Addresses []NetworkAddress `json:"addresses"`
	RXBytes   uint64           `json:"rxBytes,omitempty"`
	TXBytes   uint64           `json:"txBytes,omitempty"`
}

type NetworkAddress struct {
	Family    string `json:"family"`
	Address   string `json:"address"`
	PrefixLen int    `json:"prefixLength"`
	Scope     string `json:"scope,omitempty"`
}

type ServiceStatus struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	LoadState    string `json:"loadState"`
	ActiveState  string `json:"activeState"`
	SubState     string `json:"subState"`
	EnabledState string `json:"enabledState"`
	Category     string `json:"category"`
}

type JournalEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Service   string    `json:"service,omitempty"`
	Priority  string    `json:"priority,omitempty"`
	Message   string    `json:"message"`
}

type ServerReport struct {
	GeneratedAt time.Time             `json:"generatedAt"`
	Server      ReportServer          `json:"server"`
	Overview    ReportOverview        `json:"overview"`
	Hardware    ReportHardware        `json:"hardware"`
	Storage     ReportStorage         `json:"storage"`
	Network     ReportNetwork         `json:"network"`
	Services    ReportServicesSummary `json:"services"`
	RecentLogs  ReportLogsSummary     `json:"recentLogs"`
	Security    ReportSecurity        `json:"security"`
}

type ReportOverview struct {
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	Kernel        string    `json:"kernel"`
	Uptime        string    `json:"uptime"`
	LatencyMS     int64     `json:"latencyMs"`
	LastCheckedAt time.Time `json:"lastCheckedAt,omitempty"`
	LastStatus    string    `json:"lastStatus,omitempty"`
}

type ReportHardware struct {
	CPU                CPUStatus       `json:"cpu"`
	Load               LoadAverage     `json:"load"`
	Memory             MemoryStatus    `json:"memory"`
	Swap               MemoryUsage     `json:"swap"`
	ProcessCount       int             `json:"processCount"`
	TopCPUProcesses    []ProcessStatus `json:"topCPUProcesses"`
	TopMemoryProcesses []ProcessStatus `json:"topMemoryProcesses"`
}

type ReportStorage struct {
	RootDisk     *FilesystemUsage  `json:"rootDisk,omitempty"`
	Filesystems  []FilesystemUsage `json:"filesystems"`
	BlockDevices []BlockDevice     `json:"blockDevices"`
}

type ReportNetwork struct {
	Interfaces []NetworkInterface `json:"interfaces"`
}

type ReportServicesSummary struct {
	Total      int             `json:"total"`
	Running    int             `json:"running"`
	Failed     int             `json:"failed"`
	Enabled    int             `json:"enabled"`
	Categories map[string]int  `json:"categories"`
	FailedList []ServiceStatus `json:"failedList"`
}

type ReportLogsSummary struct {
	Scope    string         `json:"scope"`
	Count    int            `json:"count"`
	Severity map[string]int `json:"severity"`
	Entries  []JournalEntry `json:"entries"`
}

type ReportSecurity struct {
	RedactionApplied          bool `json:"redactionApplied"`
	SafeMode                  bool `json:"safeMode"`
	AuthenticationLogsBlocked bool `json:"authenticationLogsBlocked"`
	HTTPAccessDumpsExcluded   bool `json:"httpAccessDumpsExcluded"`
	MaximumLogLines           int  `json:"maximumLogLines"`
	MaximumLogRangeMinutes    int  `json:"maximumLogRangeMinutes"`
	MaximumMessageBytes       int  `json:"maximumMessageBytes"`
}

type ReportServer struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	Username      string    `json:"username"`
	Tags          string    `json:"tags,omitempty"`
	LastCheckedAt time.Time `json:"lastCheckedAt,omitempty"`
	LastStatus    string    `json:"lastStatus,omitempty"`
	Hostname      string    `json:"hostname,omitempty"`
	OS            string    `json:"os,omitempty"`
	Kernel        string    `json:"kernel,omitempty"`
	Uptime        string    `json:"uptime,omitempty"`
	LatencyMS     int64     `json:"latencyMs"`
}
