package domain

import "time"

type Actor struct {
	Type        string          `json:"type"`
	ID          int64           `json:"id"`
	Username    string          `json:"username,omitempty"`
	Permissions map[string]bool `json:"permissions,omitempty"`
	ServerIDs   map[int64]bool  `json:"-"`
	MFAVerified bool            `json:"mfaVerified"`
	TokenID     int64           `json:"tokenId,omitempty"`
	SourceIP    string          `json:"-"`
	RequestID   string          `json:"-"`
}

func (a Actor) Can(permission string) bool {
	return a.Permissions["*"] || a.Permissions[permission]
}

func (a Actor) CanServer(serverID int64) bool {
	return len(a.ServerIDs) == 0 || a.ServerIDs[serverID]
}

type User struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"displayName"`
	Enabled     bool      `json:"enabled"`
	MFARequired bool      `json:"mfaRequired"`
	Roles       []string  `json:"roles"`
	LastLoginAt time.Time `json:"lastLoginAt,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	Revision    int64     `json:"revision"`
}

type ServiceToken struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	Prefix         string    `json:"prefix"`
	Permissions    []string  `json:"permissions"`
	ServerIDs      []int64   `json:"serverIds"`
	SourceCIDRs    []string  `json:"sourceCidrs"`
	MaxConcurrency int       `json:"maxConcurrency"`
	ExpiresAt      time.Time `json:"expiresAt,omitempty"`
	LastUsedAt     time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt      time.Time `json:"revokedAt,omitempty"`
	Legacy         bool      `json:"legacy"`
	CreatedAt      time.Time `json:"createdAt"`
}

type Policy struct {
	ID               int64     `json:"id"`
	Name             string    `json:"name"`
	Description      string    `json:"description"`
	Effect           string    `json:"effect"`
	ActorScope       string    `json:"actorScope"`
	ServerScope      string    `json:"serverScope"`
	Operation        string    `json:"operation"`
	Executable       string    `json:"executable"`
	ArgumentPattern  string    `json:"argumentPattern"`
	PathPrefix       string    `json:"pathPrefix"`
	TargetCIDRs      string    `json:"targetCidrs"`
	Risk             string    `json:"risk"`
	ApprovalRequired bool      `json:"approvalRequired"`
	Enabled          bool      `json:"enabled"`
	Priority         int       `json:"priority"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
	Revision         int64     `json:"revision"`
}

type Approval struct {
	ID            int64     `json:"id"`
	RequesterType string    `json:"requesterType"`
	RequesterID   int64     `json:"requesterId,omitempty"`
	Operation     string    `json:"operation"`
	ServerScope   string    `json:"serverScope"`
	PayloadDigest string    `json:"payloadDigest"`
	Risk          string    `json:"risk"`
	Status        string    `json:"status"`
	Reason        string    `json:"reason"`
	MaxRuns       int       `json:"maxRuns"`
	UsedRuns      int       `json:"usedRuns"`
	ExpiresAt     time.Time `json:"expiresAt"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

type Monitor struct {
	ID                  int64     `json:"id"`
	Name                string    `json:"name"`
	TargetType          string    `json:"targetType"`
	TargetID            int64     `json:"targetId"`
	ScheduleKind        string    `json:"scheduleKind"`
	ScheduleValue       string    `json:"scheduleValue"`
	Timezone            string    `json:"timezone"`
	TimeoutSeconds      int       `json:"timeoutSeconds"`
	Enabled             bool      `json:"enabled"`
	ConsecutiveFailures int       `json:"consecutiveFailures"`
	LastState           string    `json:"lastState"`
	LastTransitionAt    time.Time `json:"lastTransitionAt,omitempty"`
	NextRunAt           time.Time `json:"nextRunAt,omitempty"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
	Revision            int64     `json:"revision"`
}

type MonitoringPoint struct {
	ID           int64     `json:"id"`
	MonitorID    int64     `json:"monitorId,omitempty"`
	ServerID     int64     `json:"serverId"`
	State        string    `json:"state"`
	LatencyMS    int64     `json:"latencyMs"`
	DiskPercent  float64   `json:"diskPercent,omitempty"`
	Hostname     string    `json:"hostname,omitempty"`
	OS           string    `json:"os,omitempty"`
	Kernel       string    `json:"kernel,omitempty"`
	ErrorCode    string    `json:"errorCode,omitempty"`
	ErrorSummary string    `json:"errorSummary,omitempty"`
	CheckedAt    time.Time `json:"checkedAt"`
}

type Job struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	JobType        string    `json:"jobType"`
	TargetType     string    `json:"targetType"`
	TargetID       int64     `json:"targetId"`
	ScheduleKind   string    `json:"scheduleKind"`
	ScheduleValue  string    `json:"scheduleValue"`
	Timezone       string    `json:"timezone"`
	Enabled        bool      `json:"enabled"`
	CurrentVersion int       `json:"currentVersion"`
	NextRunAt      time.Time `json:"nextRunAt,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
	Revision       int64     `json:"revision"`
}

type JobSpec struct {
	Executable       string   `json:"executable"`
	Arguments        []string `json:"arguments"`
	WorkingDirectory string   `json:"workingDirectory,omitempty"`
	TimeoutSeconds   int      `json:"timeoutSeconds"`
	MaxRetries       int      `json:"maxRetries"`
	Risk             string   `json:"risk"`
	TargetCIDRs      string   `json:"-"`
	ApprovalID       int64    `json:"-"`
}

type JobRun struct {
	ID              int64     `json:"id"`
	JobID           int64     `json:"jobId,omitempty"`
	JobVersion      int       `json:"jobVersion"`
	ServerID        int64     `json:"serverId"`
	TriggerType     string    `json:"triggerType"`
	Status          string    `json:"status"`
	Attempt         int       `json:"attempt"`
	ExitCode        int       `json:"exitCode,omitempty"`
	OutputTruncated bool      `json:"outputTruncated"`
	ErrorCode       string    `json:"errorCode,omitempty"`
	ErrorSummary    string    `json:"errorSummary,omitempty"`
	QueuedAt        time.Time `json:"queuedAt"`
	StartedAt       time.Time `json:"startedAt,omitempty"`
	FinishedAt      time.Time `json:"finishedAt,omitempty"`
}

type Alert struct {
	ID               int64     `json:"id"`
	RuleID           int64     `json:"ruleId,omitempty"`
	MonitorID        int64     `json:"monitorId,omitempty"`
	ServerID         int64     `json:"serverId,omitempty"`
	DedupeKey        string    `json:"dedupeKey"`
	State            string    `json:"state"`
	Summary          string    `json:"summary"`
	Status           string    `json:"status"`
	DeliveryAttempts int       `json:"deliveryAttempts"`
	CreatedAt        time.Time `json:"createdAt"`
	ResolvedAt       time.Time `json:"resolvedAt,omitempty"`
}

type Webhook struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	URL       string    `json:"url"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
	Revision  int64     `json:"revision"`
}

type Role struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Builtin     bool      `json:"builtin"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"createdAt"`
}

type ServerGroup struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	ServerIDs   []int64   `json:"serverIds"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	Revision    int64     `json:"revision"`
}

type CredentialProfile struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	AuthType    string    `json:"authType"`
	SourceType  string    `json:"sourceType"`
	SourceRef   string    `json:"sourceRef,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	Revision    int64     `json:"revision"`
}

type OAuthClient struct {
	ID           int64     `json:"id"`
	ClientID     string    `json:"clientId"`
	Name         string    `json:"name"`
	RedirectURIs []string  `json:"redirectUris"`
	CreatedAt    time.Time `json:"createdAt"`
	RevokedAt    time.Time `json:"revokedAt,omitempty"`
}

type JobVersionControls struct {
	ApprovedUntil   time.Time `json:"approvedUntil,omitempty"`
	ApprovedMaxRuns int       `json:"approvedMaxRuns"`
	ApprovedRuns    int       `json:"approvedRuns"`
	CanaryCount     int       `json:"canaryCount"`
	BatchSize       int       `json:"batchSize"`
	StopOnFailure   bool      `json:"stopOnFailure"`
}

type JobPlan struct {
	Name           string             `json:"name"`
	JobType        string             `json:"jobType"`
	TargetType     string             `json:"targetType"`
	TargetID       int64              `json:"targetId"`
	Spec           JobSpec            `json:"spec"`
	ScheduleKind   string             `json:"scheduleKind"`
	ScheduleValue  string             `json:"scheduleValue"`
	Timezone       string             `json:"timezone"`
	Controls       JobVersionControls `json:"controls"`
	ApprovalID     int64              `json:"approvalId,omitempty"`
	ApprovalDigest string             `json:"-"`
}
