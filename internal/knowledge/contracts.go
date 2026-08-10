// Package knowledge defines ephemeral, approved infrastructure-context read
// contracts. It contains no assembler implementation or persistence.
package knowledge

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type ContextSection string

const (
	ContextSectionIdentity      ContextSection = "identity"
	ContextSectionFacts         ContextSection = "facts"
	ContextSectionMonitoring    ContextSection = "monitoring"
	ContextSectionAlerts        ContextSection = "alerts"
	ContextSectionLogs          ContextSection = "logs"
	ContextSectionIncidents     ContextSection = "incidents"
	ContextSectionRelationships ContextSection = "relationships"
	ContextSectionFindings      ContextSection = "findings"
	MaxContextSections                         = 8
	MaxContextFacts                            = 128
	MaxContextAlerts                           = 128
	MaxContextIncidents                        = 64
	MaxContextRelationships                    = 256
)

type ContextRequest struct {
	ServerID int64
	Sections []ContextSection
	AsOf     time.Time
}

type ServerIdentity struct {
	ID   int64
	Name string
}

type KnowledgeFreshness string

const (
	KnowledgeFreshnessCurrent KnowledgeFreshness = "current"
	KnowledgeFreshnessStale   KnowledgeFreshness = "stale"
	KnowledgeFreshnessUnknown KnowledgeFreshness = "unknown"
)

type KnowledgeScope string

const (
	KnowledgeScopeCurrent    KnowledgeScope = "current"
	KnowledgeScopeHistorical KnowledgeScope = "historical"
)

// FactContext is an ephemeral view over authoritative facts. Confidence and
// freshness are read-time assessments and are not additional stored facts.
type FactContext struct {
	ID          int64
	Category    string
	Name        string
	Value       string
	ValueType   domain.FactValueType
	Version     string
	Source      domain.DiscoverySource
	CollectedAt time.Time
	Freshness   KnowledgeFreshness
	Confidence  *float64
	Scope       KnowledgeScope
}

type MonitoringContext struct {
	ID         int64
	State      string
	ObservedAt time.Time
	Freshness  KnowledgeFreshness
	Metrics    *MetricContext
}

type MetricContext struct {
	ID             int64
	ObservedAt     time.Time
	Freshness      KnowledgeFreshness
	CPUPercent     float64
	MemoryUsed     uint64
	MemoryTotal    uint64
	DiskPercent    float64
	Load1M         float64
	FailedServices int
	LatencyMS      int64
}

type AlertContext struct {
	ID        int64
	Severity  domain.AlertSeverity
	State     domain.AlertState
	UpdatedAt time.Time
}

type FindingContext struct {
	ID             int64
	Kind           string
	Severity       string
	Summary        string
	Explanation    string
	Recommendation string
	Evidence       []domain.EvidenceReference
	ObservedAt     time.Time
}

// IncidentContext references an authoritative incident record without copying
// incident history into the knowledge layer.
type IncidentContext struct {
	Reference string
	Summary   string
	State     string
	StartedAt time.Time
	EndedAt   *time.Time
}

type ContextSectionState string

const (
	ContextSectionAvailable   ContextSectionState = "available"
	ContextSectionPartial     ContextSectionState = "partial"
	ContextSectionUnavailable ContextSectionState = "unavailable"
	ContextSectionDenied      ContextSectionState = "denied"
)

// ContextSectionResult prevents source/query failure from being represented as
// an authoritative empty section.
type ContextSectionResult struct {
	Section ContextSection
	State   ContextSectionState
	Reason  string
}

type RelationshipType string

const (
	RelationshipRunsService          RelationshipType = "runs_service"
	RelationshipContainsPackage      RelationshipType = "contains_package"
	RelationshipHostsContainer       RelationshipType = "hosts_container"
	RelationshipBelongsToEnvironment RelationshipType = "belongs_to_environment"
	RelationshipConnectsToResource   RelationshipType = "connects_to_resource"
	RelationshipDependsOn            RelationshipType = "depends_on"
	RelationshipHostedOn             RelationshipType = "hosted_on"
	RelationshipListensOn            RelationshipType = "listens_on"
)

type InfrastructureResource struct {
	Kind       string
	Identifier string
}

// InfrastructureRelationship is a future, non-persistent context concept.
type InfrastructureRelationship struct {
	ID         int64
	ServerID   int64
	Class      domain.RelationshipClass
	Source     InfrastructureResource
	Type       RelationshipType
	Target     InfrastructureResource
	Provenance domain.DiscoverySource
	Confidence *float64
	ObservedAt time.Time
	State      domain.KnowledgeState
}

// InfrastructureContext is assembled on demand from authoritative systems. It
// contains no credentials, command material, database handles, or raw output.
type InfrastructureContext struct {
	Server         ServerIdentity
	Facts          []FactContext
	Monitoring     *MonitoringContext
	Alerts         []AlertContext
	Logs           []domain.LogEvidence
	Incidents      []IncidentContext
	Relationships  []InfrastructureRelationship
	Findings       []FindingContext
	SectionResults []ContextSectionResult
	AssembledAt    time.Time
}

// ApprovedContextReader is the only intended AI/MCP-facing knowledge contract.
// Implementations must receive an already authorized, visibility-scoped request.
type ApprovedContextReader interface {
	ReadApprovedContext(context.Context, ContextRequest) (InfrastructureContext, error)
}

func ValidateContextRequest(request ContextRequest) error {
	if request.ServerID < 1 {
		return errors.New("infrastructure context requires a valid server_id")
	}
	if len(request.Sections) == 0 || len(request.Sections) > MaxContextSections {
		return fmt.Errorf("infrastructure context must request 1 to %d sections", MaxContextSections)
	}
	seen := make(map[ContextSection]struct{}, len(request.Sections))
	for _, section := range request.Sections {
		switch section {
		case ContextSectionIdentity, ContextSectionFacts, ContextSectionMonitoring,
			ContextSectionAlerts, ContextSectionLogs, ContextSectionIncidents,
			ContextSectionRelationships, ContextSectionFindings:
		default:
			return fmt.Errorf("infrastructure context section %q is invalid", section)
		}
		if _, exists := seen[section]; exists {
			return fmt.Errorf("infrastructure context section %q is duplicated", section)
		}
		seen[section] = struct{}{}
	}
	if request.AsOf.IsZero() {
		return errors.New("infrastructure context as_of time is required")
	}
	return nil
}

func ValidateConfidence(value *float64) error {
	if value == nil {
		return nil
	}
	if math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0 || *value > 1 {
		return errors.New("infrastructure knowledge confidence must be between 0 and 1")
	}
	return nil
}

func ValidateInfrastructureContext(value InfrastructureContext) error {
	if value.Server.ID < 1 || value.Server.Name == "" || len(value.Server.Name) > 256 {
		return errors.New("infrastructure context server identity is invalid")
	}
	if value.AssembledAt.IsZero() {
		return errors.New("infrastructure context assembly time is required")
	}
	if len(value.Facts) > MaxContextFacts || len(value.Alerts) > MaxContextAlerts ||
		len(value.Logs) > domain.MaxLogEvidence || len(value.Incidents) > MaxContextIncidents ||
		len(value.Relationships) > MaxContextRelationships || len(value.Findings) > 50 || len(value.SectionResults) > MaxContextSections {
		return errors.New("infrastructure context exceeds a collection bound")
	}
	for _, fact := range value.Facts {
		if fact.ID < 1 || len(fact.Value) > 1024 {
			return errors.New("infrastructure context fact value exceeds its AI-context bound")
		}
		if err := domain.ValidateServerFact(domain.ServerFact{
			ServerID: value.Server.ID, Category: fact.Category, Name: fact.Name, Value: fact.Value,
			ValueType: fact.ValueType, Version: fact.Version, Source: string(fact.Source), CollectedAt: fact.CollectedAt,
		}); err != nil {
			return fmt.Errorf("validate infrastructure context fact: %w", err)
		}
		if err := ValidateConfidence(fact.Confidence); err != nil {
			return err
		}
		if fact.Freshness != KnowledgeFreshnessCurrent && fact.Freshness != KnowledgeFreshnessStale &&
			fact.Freshness != KnowledgeFreshnessUnknown {
			return errors.New("infrastructure context fact freshness is invalid")
		}
		if fact.Scope != KnowledgeScopeCurrent && fact.Scope != KnowledgeScopeHistorical {
			return errors.New("infrastructure context fact scope is invalid")
		}
	}
	if value.Monitoring != nil && (value.Monitoring.ID < 1 || value.Monitoring.State == "" || len(value.Monitoring.State) > 64 || value.Monitoring.ObservedAt.IsZero() || !validFreshness(value.Monitoring.Freshness)) {
		return errors.New("infrastructure context monitoring state is invalid")
	}
	if value.Monitoring != nil && value.Monitoring.Metrics != nil {
		metric := value.Monitoring.Metrics
		if metric.ID < 1 || metric.ObservedAt.IsZero() || !validFreshness(metric.Freshness) || metric.MemoryUsed > metric.MemoryTotal ||
			math.IsNaN(metric.CPUPercent) || math.IsInf(metric.CPUPercent, 0) ||
			math.IsNaN(metric.DiskPercent) || math.IsInf(metric.DiskPercent, 0) {
			return errors.New("infrastructure context metric summary is invalid")
		}
	}
	for _, alert := range value.Alerts {
		if alert.ID < 1 || !domain.ValidAlertSeverity(alert.Severity) ||
			!domain.ValidAlertState(alert.State) || alert.UpdatedAt.IsZero() {
			return errors.New("infrastructure context contains an invalid alert")
		}
	}
	if len(value.Logs) > 0 {
		if err := domain.ValidateLogAnalysisResult(domain.LogAnalysisResult{
			ServerID: value.Server.ID, Evidence: value.Logs, AnalyzedAt: value.AssembledAt,
		}); err != nil {
			return err
		}
	}
	for _, incident := range value.Incidents {
		if incident.Reference == "" || len(incident.Reference) > 256 ||
			incident.Summary == "" || len(incident.Summary) > domain.MaxIntelligenceTextLength ||
			incident.State == "" || len(incident.State) > 64 || incident.StartedAt.IsZero() {
			return errors.New("infrastructure context contains an invalid incident")
		}
		if incident.EndedAt != nil && incident.EndedAt.Before(incident.StartedAt) {
			return errors.New("infrastructure context incident timestamps are invalid")
		}
	}
	for _, relationship := range value.Relationships {
		if relationship.ID < 1 || relationship.ServerID != value.Server.ID || (relationship.Class != domain.RelationshipObserved && relationship.Class != domain.RelationshipInferred) || relationship.ObservedAt.IsZero() || relationship.Source.Kind == "" ||
			len(relationship.Source.Kind) > 64 || relationship.Source.Identifier == "" ||
			len(relationship.Source.Identifier) > 256 || relationship.Target.Kind == "" ||
			len(relationship.Target.Kind) > 64 || relationship.Target.Identifier == "" ||
			len(relationship.Target.Identifier) > 256 {
			return errors.New("infrastructure context contains an invalid relationship")
		}
		switch relationship.Type {
		case RelationshipRunsService, RelationshipContainsPackage, RelationshipHostsContainer,
			RelationshipBelongsToEnvironment, RelationshipConnectsToResource, RelationshipDependsOn,
			RelationshipHostedOn, RelationshipListensOn:
		default:
			return errors.New("infrastructure context relationship type is invalid")
		}
		if err := ValidateConfidence(relationship.Confidence); err != nil {
			return err
		}
		if relationship.State != domain.KnowledgeCurrent && relationship.State != domain.KnowledgeStale {
			return errors.New("infrastructure context relationship state is invalid")
		}
	}
	for _, finding := range value.Findings {
		if finding.ID < 1 || finding.Kind == "" || len(finding.Kind) > 128 || finding.Severity == "" ||
			finding.Summary == "" || len(finding.Summary) > domain.MaxIntelligenceTextLength ||
			len(finding.Explanation) > domain.MaxIntelligenceTextLength || len(finding.Recommendation) > domain.MaxIntelligenceTextLength ||
			finding.ObservedAt.IsZero() || len(finding.Evidence) > domain.MaxActionEvidence {
			return errors.New("infrastructure context contains an invalid deterministic finding")
		}
		for _, evidence := range finding.Evidence {
			if err := domain.ValidateEvidenceReference(evidence); err != nil {
				return err
			}
		}
	}
	if len(value.SectionResults) == 0 {
		return errors.New("infrastructure context requires explicit section results")
	}
	seenSections := make(map[ContextSection]struct{}, len(value.SectionResults))
	for _, result := range value.SectionResults {
		if _, exists := seenSections[result.Section]; exists {
			return errors.New("infrastructure context contains a duplicate section result")
		}
		seenSections[result.Section] = struct{}{}
		switch result.Section {
		case ContextSectionIdentity, ContextSectionFacts, ContextSectionMonitoring, ContextSectionAlerts,
			ContextSectionLogs, ContextSectionIncidents, ContextSectionRelationships, ContextSectionFindings:
		default:
			return errors.New("infrastructure context section result is invalid")
		}
		switch result.State {
		case ContextSectionAvailable, ContextSectionPartial, ContextSectionUnavailable, ContextSectionDenied:
		default:
			return errors.New("infrastructure context section result state is invalid")
		}
		if len(result.Reason) > 256 {
			return errors.New("infrastructure context section result reason is oversized")
		}
	}
	return nil
}

func validFreshness(value KnowledgeFreshness) bool {
	return value == KnowledgeFreshnessCurrent || value == KnowledgeFreshnessStale || value == KnowledgeFreshnessUnknown
}
