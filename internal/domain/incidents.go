package domain

import (
	"errors"
	"time"
)

type AutonomyMode string

const (
	AutonomyOff    AutonomyMode = "off"
	AutonomyShadow AutonomyMode = "shadow"
	AutonomyActive AutonomyMode = "active"
)

func (m AutonomyMode) IsValid() bool {
	return m == AutonomyOff || m == AutonomyShadow || m == AutonomyActive
}

type IncidentSeverity string

const (
	SeverityLow      IncidentSeverity = "LOW"
	SeverityMedium   IncidentSeverity = "MEDIUM"
	SeverityHigh     IncidentSeverity = "HIGH"
	SeverityCritical IncidentSeverity = "CRITICAL"
)

type IncidentState string

const (
	IncidentOpen           IncidentState = "open"
	IncidentInvestigating  IncidentState = "investigating"
	IncidentActionProposed IncidentState = "action_proposed"
	IncidentRemediating    IncidentState = "remediating"
	IncidentVerifying      IncidentState = "verifying"
	IncidentResolved       IncidentState = "resolved"
	IncidentEscalated      IncidentState = "escalated"
	IncidentClosed         IncidentState = "closed"
)

type Incident struct {
	IncidentID             string           `json:"incident_id"`
	ServerID               int64            `json:"server_id"`
	Resource               string           `json:"resource"`
	IncidentType           string           `json:"incident_type"`
	Severity               IncidentSeverity `json:"severity"`
	State                  IncidentState    `json:"state"`
	OpenedAt               time.Time        `json:"opened_at"`
	UpdatedAt              time.Time        `json:"updated_at"`
	ClosedAt               *time.Time       `json:"closed_at,omitempty"`
	Evidence               []string         `json:"evidence"`
	RelatedActionIDs       []string         `json:"related_action_ids"`
	EscalationReason       string           `json:"escalation_reason,omitempty"`
	AutonomousAttemptCount int              `json:"autonomous_attempt_count"`
}

type TimelineEvent struct {
	EventID     string    `json:"event_id"`
	IncidentID  string    `json:"incident_id"`
	EventType   string    `json:"event_type"`
	Summary     string    `json:"summary"`
	ActorType   string    `json:"actor_type"` // system, user, ai, autonomous
	DetailsJSON string    `json:"details_json"`
	Timestamp   time.Time `json:"timestamp"`
}

type AutonomousDecisionCode string

const (
	DecisionDeny        AutonomousDecisionCode = "DENY"
	DecisionShadowOnly  AutonomousDecisionCode = "SHADOW_ONLY"
	DecisionAllowActive AutonomousDecisionCode = "ALLOW_ACTIVE"
)

type AutonomousDecision struct {
	DecisionID         string                 `json:"decision_id"`
	IncidentID         string                 `json:"incident_id"`
	ServerID           int64                  `json:"server_id"`
	AutonomyMode       AutonomyMode           `json:"autonomy_mode"`
	DecisionCode       AutonomousDecisionCode `json:"decision_code"`
	ReasonCode         string                 `json:"reason_code"`
	ReasonSummary      string                 `json:"reason_summary"`
	ProposedActionType string                 `json:"proposed_action_type"`
	WouldExecute       bool                   `json:"would_execute"`
	CreatedAt          time.Time              `json:"created_at"`
}

type TriggerRule struct {
	RuleID             string    `json:"rule_id"`
	Name               string    `json:"name"`
	IncidentType       string    `json:"incident_type"`
	ProposedActionType string    `json:"proposed_action_type"`
	Enabled            bool      `json:"enabled"`
	CreatedAt          time.Time `json:"created_at"`
}

var ErrIncidentNotFound = errors.New("incident not found")
