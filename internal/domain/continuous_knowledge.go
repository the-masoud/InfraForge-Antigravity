package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	MaxPersistentLogMessage = 2048
	MaxLogEvidencePage      = 100
	MaxRelationshipPage     = 200
	MinDiscoveryInterval    = 5 * time.Minute
	MaxDiscoveryInterval    = 30 * 24 * time.Hour
)

type KnowledgeState string

const (
	KnowledgeCurrent KnowledgeState = "current"
	KnowledgeStale   KnowledgeState = "stale"
	KnowledgeRemoved KnowledgeState = "removed"
	KnowledgeExpired KnowledgeState = "expired"
)

type PersistentLogEvidence struct {
	ID              int64                   `json:"id"`
	ServerID        int64                   `json:"serverId"`
	Source          LogIntelligenceSource   `json:"source"`
	Service         string                  `json:"service,omitempty"`
	Signature       string                  `json:"signature"`
	WindowStart     time.Time               `json:"windowStart"`
	FirstObserved   time.Time               `json:"firstObserved"`
	LastObserved    time.Time               `json:"lastObserved"`
	OccurrenceCount int64                   `json:"occurrenceCount"`
	Severity        LogIntelligenceSeverity `json:"severity"`
	Message         string                  `json:"message"`
	Provenance      string                  `json:"provenance"`
	CollectedAt     time.Time               `json:"collectedAt"`
	Truncated       bool                    `json:"truncated"`
	State           KnowledgeState          `json:"state"`
	CreatedAt       time.Time               `json:"createdAt"`
	UpdatedAt       time.Time               `json:"updatedAt"`
}

func ValidatePersistentLogEvidence(v PersistentLogEvidence) error {
	if v.ServerID < 1 {
		return errors.New("log evidence requires a valid server_id")
	}
	if v.Source != LogSourceSystem && v.Source != LogSourceApplication {
		return errors.New("log evidence source is invalid")
	}
	if len(v.Service) > 256 || strings.ContainsAny(v.Service, "\r\n") {
		return errors.New("log evidence service is invalid")
	}
	if len(v.Signature) != 64 {
		return errors.New("log evidence signature must be a SHA-256 hex digest")
	}
	if v.WindowStart.IsZero() || v.FirstObserved.IsZero() || v.LastObserved.IsZero() || v.CollectedAt.IsZero() || v.LastObserved.Before(v.FirstObserved) {
		return errors.New("log evidence timestamps are invalid")
	}
	if v.OccurrenceCount < 1 {
		return errors.New("log evidence occurrence count is invalid")
	}
	if v.Severity != LogSeverityInfo && v.Severity != LogSeverityWarn && v.Severity != LogSeverityError && v.Severity != LogSeverityCritical {
		return errors.New("log evidence severity is invalid")
	}
	if strings.TrimSpace(v.Message) == "" || len(v.Message) > MaxPersistentLogMessage {
		return errors.New("log evidence message is empty or oversized")
	}
	if strings.TrimSpace(v.Provenance) == "" || len(v.Provenance) > 128 {
		return errors.New("log evidence provenance is invalid")
	}
	if v.State != KnowledgeCurrent && v.State != KnowledgeStale {
		return errors.New("log evidence state is invalid")
	}
	return nil
}

type RelationshipClass string

const (
	RelationshipObserved RelationshipClass = "observed"
	RelationshipInferred RelationshipClass = "inferred"
)

type InfrastructureRelationship struct {
	ID               int64               `json:"id"`
	ServerID         int64               `json:"serverId"`
	StableKey        string              `json:"stableKey"`
	Class            RelationshipClass   `json:"class"`
	SourceKind       string              `json:"sourceKind"`
	SourceIdentifier string              `json:"sourceIdentifier"`
	Type             string              `json:"type"`
	TargetKind       string              `json:"targetKind"`
	TargetIdentifier string              `json:"targetIdentifier"`
	Producer         string              `json:"producer"`
	Provenance       string              `json:"provenance"`
	Evidence         []EvidenceReference `json:"evidence,omitempty"`
	ReasoningRunID   *int64              `json:"reasoningRunId,omitempty"`
	Confidence       *float64            `json:"confidence,omitempty"`
	ObservedAt       time.Time           `json:"observedAt"`
	ExpiresAt        *time.Time          `json:"expiresAt,omitempty"`
	State            KnowledgeState      `json:"state"`
	CreatedAt        time.Time           `json:"createdAt"`
	UpdatedAt        time.Time           `json:"updatedAt"`
}

func RelationshipStableKey(serverID int64, class RelationshipClass, sourceKind, sourceIdentifier, relationshipType, targetKind, targetIdentifier, producer string) string {
	canonical := fmt.Sprintf("%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", serverID, class, sourceKind, sourceIdentifier, relationshipType, targetKind, targetIdentifier, producer)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func ValidateInfrastructureRelationship(v InfrastructureRelationship) error {
	if v.ServerID < 1 || v.StableKey != RelationshipStableKey(v.ServerID, v.Class, v.SourceKind, v.SourceIdentifier, v.Type, v.TargetKind, v.TargetIdentifier, v.Producer) {
		return errors.New("relationship identity is invalid")
	}
	if v.Class != RelationshipObserved && v.Class != RelationshipInferred {
		return errors.New("relationship class is invalid")
	}
	for n, s := range map[string]string{"source kind": v.SourceKind, "source identifier": v.SourceIdentifier, "type": v.Type, "target kind": v.TargetKind, "target identifier": v.TargetIdentifier, "producer": v.Producer, "provenance": v.Provenance} {
		if strings.TrimSpace(s) == "" || len(s) > 256 || strings.ContainsAny(s, "\r\n") {
			return fmt.Errorf("relationship %s is invalid", n)
		}
	}
	allowed := map[string]bool{"runs_service": true, "contains_package": true, "hosts_container": true, "belongs_to_environment": true, "connects_to_resource": true, "depends_on": true, "hosted_on": true, "listens_on": true}
	if !allowed[v.Type] {
		return errors.New("relationship type is invalid")
	}
	allowedKinds := map[string]bool{"server": true, "service": true, "package": true, "container": true, "environment": true, "network": true, "resource": true}
	if !allowedKinds[v.SourceKind] || !allowedKinds[v.TargetKind] {
		return errors.New("relationship resource kind is invalid")
	}
	validShape := map[string]bool{
		"server\x00runs_service\x00service":               true,
		"server\x00contains_package\x00package":           true,
		"server\x00hosts_container\x00container":          true,
		"server\x00belongs_to_environment\x00environment": true,
		"server\x00connects_to_resource\x00network":       true,
		"server\x00connects_to_resource\x00resource":      true,
		"service\x00depends_on\x00service":                true,
		"service\x00depends_on\x00resource":               true,
		"container\x00depends_on\x00service":              true,
		"container\x00depends_on\x00resource":             true,
		"service\x00hosted_on\x00server":                  true,
		"container\x00hosted_on\x00server":                true,
		"service\x00listens_on\x00network":                true,
	}
	if !validShape[v.SourceKind+"\x00"+v.Type+"\x00"+v.TargetKind] {
		return errors.New("relationship resource combination is invalid")
	}
	if v.SourceKind == "server" && v.SourceIdentifier != fmt.Sprint(v.ServerID) {
		return errors.New("relationship source crosses server scope")
	}
	if v.TargetKind == "server" && v.TargetIdentifier != fmt.Sprint(v.ServerID) {
		return errors.New("relationship target crosses server scope")
	}
	if v.ObservedAt.IsZero() {
		return errors.New("relationship observed_at is required")
	}
	if v.State != KnowledgeCurrent && v.State != KnowledgeStale && v.State != KnowledgeRemoved && v.State != KnowledgeExpired {
		return errors.New("relationship state is invalid")
	}
	if len(v.Evidence) > MaxActionEvidence {
		return errors.New("relationship evidence exceeds its bound")
	}
	for _, e := range v.Evidence {
		if err := ValidateEvidenceReference(e); err != nil {
			return err
		}
	}
	if v.Class == RelationshipObserved {
		if v.Confidence != nil || v.ReasoningRunID != nil || v.ExpiresAt != nil {
			return errors.New("observed relationship cannot carry inference fields")
		}
	} else {
		if v.Confidence == nil || math.IsNaN(*v.Confidence) || math.IsInf(*v.Confidence, 0) || *v.Confidence < 0 || *v.Confidence > 1 || len(v.Evidence) == 0 || v.ExpiresAt == nil || !v.ExpiresAt.After(v.ObservedAt) {
			return errors.New("inferred relationship requires bounded evidence, confidence, and expiry")
		}
	}
	return nil
}

type DiscoverySchedule struct {
	ServerID         int64      `json:"serverId"`
	Enabled          bool       `json:"enabled"`
	IntervalSeconds  int64      `json:"intervalSeconds"`
	LastAttemptedAt  *time.Time `json:"lastAttemptedAt,omitempty"`
	LastSuccessfulAt *time.Time `json:"lastSuccessfulAt,omitempty"`
	NextRunAt        *time.Time `json:"nextRunAt,omitempty"`
	State            string     `json:"state"`
	FailureCode      string     `json:"failureCode,omitempty"`
	Revision         int64      `json:"revision"`
	CreatedAt        time.Time  `json:"createdAt"`
	UpdatedAt        time.Time  `json:"updatedAt"`
}

func ValidateDiscoverySchedule(v DiscoverySchedule) error {
	if v.ServerID < 1 {
		return errors.New("discovery schedule requires a valid server_id")
	}
	d := time.Duration(v.IntervalSeconds) * time.Second
	if d < MinDiscoveryInterval || d > MaxDiscoveryInterval {
		return fmt.Errorf("discovery interval must be between %s and %s", MinDiscoveryInterval, MaxDiscoveryInterval)
	}
	if v.Enabled && v.NextRunAt == nil {
		return errors.New("enabled discovery schedule requires next_run_at")
	}
	if !v.Enabled && v.NextRunAt != nil {
		return errors.New("disabled discovery schedule cannot have next_run_at")
	}
	if v.State != "disabled" && v.State != "scheduled" && v.State != "running" && v.State != "failed" {
		return errors.New("discovery schedule state is invalid")
	}
	if len(v.FailureCode) > 128 || v.Revision < 0 {
		return errors.New("discovery schedule failure or revision is invalid")
	}
	return nil
}
