package domain

import "time"

const (
	AuthPassword   = "password"
	AuthPrivateKey = "private_key"
	AuthSSHAgent   = "ssh_agent"
	AuthSSHCert    = "ssh_certificate"
)

type Server struct {
	ID              int64     `json:"id"`
	Name            string    `json:"name"`
	Host            string    `json:"host"`
	Port            int       `json:"port"`
	Username        string    `json:"username"`
	AuthType        string    `json:"authType"`
	Tags            string    `json:"tags"`
	Notes           string    `json:"notes"`
	Enabled         bool      `json:"enabled"`
	HostFingerprint string    `json:"hostFingerprint,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
	LastCheckedAt   time.Time `json:"lastCheckedAt,omitempty"`
	LastStatus      string    `json:"lastStatus,omitempty"`
	LastError       string    `json:"lastError,omitempty"`
	Revision        int64     `json:"revision"`
	ArchivedAt      time.Time `json:"archivedAt,omitempty"`
}

type ServerSecret struct {
	Server
	Credential    string
	KeyPassphrase string
	Certificate   string
}

type ServerInput struct {
	Name            string `json:"name"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	AuthType        string `json:"authType"`
	Password        string `json:"password"`
	PrivateKey      string `json:"privateKey"`
	KeyPassphrase   string `json:"keyPassphrase"`
	Tags            string `json:"tags"`
	Notes           string `json:"notes"`
	Enabled         *bool  `json:"enabled"`
	ForgetHostKey   bool   `json:"forgetHostKey"`
	KeepCredentials bool   `json:"keepCredentials"`
	Revision        int64  `json:"revision"`
}

type CheckResult struct {
	OK          bool          `json:"ok"`
	Latency     time.Duration `json:"-"`
	LatencyMS   int64         `json:"latencyMs"`
	Hostname    string        `json:"hostname,omitempty"`
	Kernel      string        `json:"kernel,omitempty"`
	OS          string        `json:"os,omitempty"`
	Uptime      string        `json:"uptime,omitempty"`
	Disk        string        `json:"disk,omitempty"`
	Status      *ServerStatus `json:"status,omitempty"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	Error       string        `json:"error,omitempty"`
}

type AuditEvent struct {
	ID             int64     `json:"id"`
	ServerID       *int64    `json:"serverId,omitempty"`
	Action         string    `json:"action"`
	Status         string    `json:"status"`
	Summary        string    `json:"summary"`
	CreatedAt      time.Time `json:"createdAt"`
	ActorType      string    `json:"actorType,omitempty"`
	ActorID        *int64    `json:"actorId,omitempty"`
	RequestID      string    `json:"requestId,omitempty"`
	SourceIP       string    `json:"sourceIp,omitempty"`
	PolicyDecision string    `json:"policyDecision,omitempty"`
	ApprovalID     *int64    `json:"approvalId,omitempty"`
	PayloadDigest  string    `json:"payloadDigest,omitempty"`
	Outcome        string    `json:"outcome,omitempty"`
}
