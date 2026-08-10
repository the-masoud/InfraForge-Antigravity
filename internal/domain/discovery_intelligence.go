package domain

import "time"

type DiscoveryRun struct {
	ID              int64                    `json:"id"`
	ServerID        int64                    `json:"serverId"`
	Source          DiscoverySource          `json:"source"`
	StartedAt       time.Time                `json:"startedAt"`
	FinishedAt      time.Time                `json:"finishedAt,omitempty"`
	OverallOutcome  string                   `json:"overallOutcome"`
	SystemOutcome   DiscoveryCapabilityState `json:"systemOutcome"`
	HardwareOutcome DiscoveryCapabilityState `json:"hardwareOutcome"`
	ServicesOutcome DiscoveryCapabilityState `json:"servicesOutcome"`
	PackagesOutcome DiscoveryCapabilityState `json:"packagesOutcome"`
	RuntimeOutcome  string                   `json:"runtimeOutcome"`
	LogsOutcome     string                   `json:"logsOutcome"`
	FailureCode     string                   `json:"failureCode,omitempty"`
	CreatedAt       time.Time                `json:"createdAt"`
}

type InventoryItem struct {
	ID          int64               `json:"id"`
	ServerID    int64               `json:"serverId"`
	Scope       DiscoveryCapability `json:"scope"`
	Producer    DiscoverySource     `json:"producer"`
	Identity    string              `json:"identity"`
	Attributes  map[string]string   `json:"attributes"`
	CollectedAt time.Time           `json:"collectedAt"`
}

type InfrastructureFinding struct {
	ID             int64               `json:"id"`
	ServerID       int64               `json:"serverId"`
	Kind           string              `json:"kind"`
	Severity       string              `json:"severity"`
	Summary        string              `json:"summary"`
	Explanation    string              `json:"explanation"`
	Recommendation string              `json:"recommendation"`
	Evidence       []EvidenceReference `json:"evidence"`
	ObservedAt     time.Time           `json:"observedAt"`
	CreatedAt      time.Time           `json:"createdAt"`
}

type ServerIntelligence struct {
	Server            Server                       `json:"server"`
	Facts             []ServerFact                 `json:"facts"`
	Services          []InventoryItem              `json:"services"`
	Packages          []InventoryItem              `json:"packages"`
	LatestRun         *DiscoveryRun                `json:"latestRun,omitempty"`
	Findings          []InfrastructureFinding      `json:"findings"`
	LogEvidence       []PersistentLogEvidence      `json:"logEvidence,omitempty"`
	Relationships     []InfrastructureRelationship `json:"relationships,omitempty"`
	DiscoverySchedule *DiscoverySchedule           `json:"discoverySchedule,omitempty"`
	GeneratedAt       time.Time                    `json:"generatedAt"`
}
