package knowledge

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

const contextInventoryLimit = 64

type Repository interface {
	ServerReasoningIntelligence(context.Context, int64, int, int) (domain.ServerIntelligence, bool, error)
	ListMetricSamples(context.Context, int64, int64, int) ([]domain.MetricSample, error)
	MonitoringHistory(context.Context, int64, int64, int) ([]domain.MonitoringPoint, error)
	ListCurrentAlertEvidence(context.Context, int64, int) ([]domain.CurrentAlertEvidence, error)
}

type Assembler struct{ repository Repository }

func NewAssembler(repository Repository) *Assembler { return &Assembler{repository: repository} }

func (a *Assembler) ReadApprovedContext(ctx context.Context, request ContextRequest) (InfrastructureContext, error) {
	if err := ValidateContextRequest(request); err != nil {
		return InfrastructureContext{}, err
	}
	if a == nil || a.repository == nil {
		return InfrastructureContext{}, fmt.Errorf("infrastructure context repository is unavailable")
	}
	intelligence, factsMore, err := a.repository.ServerReasoningIntelligence(ctx, request.ServerID, MaxContextFacts, contextInventoryLimit)
	if err != nil {
		return InfrastructureContext{}, fmt.Errorf("load server intelligence: %w", err)
	}
	result := InfrastructureContext{
		Server:      ServerIdentity{ID: intelligence.Server.ID, Name: intelligence.Server.Name},
		AssembledAt: request.AsOf.UTC(),
	}
	for _, section := range request.Sections {
		state := ContextSectionResult{Section: section, State: ContextSectionAvailable}
		switch section {
		case ContextSectionIdentity:
		case ContextSectionFacts:
			for _, fact := range intelligence.Facts {
				if len(fact.Value) > 1024 {
					state.State, state.Reason = ContextSectionPartial, "oversized_facts_omitted"
					continue
				}
				if len(result.Facts) == MaxContextFacts {
					state.State, state.Reason = ContextSectionPartial, "fact_limit_reached"
					break
				}
				result.Facts = append(result.Facts, FactContext{ID: fact.ID, Category: fact.Category, Name: fact.Name, Value: fact.Value, ValueType: fact.ValueType, Version: fact.Version, Source: domain.DiscoverySource(fact.Source), CollectedAt: fact.CollectedAt, Freshness: factFreshness(fact.CollectedAt, request.AsOf), Scope: KnowledgeScopeCurrent})
			}
			if factsMore {
				state.State, state.Reason = ContextSectionPartial, "fact_limit_reached"
			}
			if len(result.Facts) == 0 && intelligence.LatestRun == nil {
				state.State, state.Reason = ContextSectionUnavailable, "discovery_has_not_run"
			}
		case ContextSectionMonitoring:
			points, pointErr := a.repository.MonitoringHistory(ctx, request.ServerID, 0, 1)
			if pointErr != nil {
				state.State, state.Reason = ContextSectionUnavailable, "monitoring_query_failed"
				break
			}
			metrics, metricErr := a.repository.ListMetricSamples(ctx, request.ServerID, 0, 1)
			if metricErr != nil {
				state.State, state.Reason = ContextSectionPartial, "metrics_query_failed"
			}
			if len(points) > 0 {
				result.Monitoring = &MonitoringContext{ID: points[0].ID, State: points[0].State, ObservedAt: points[0].CheckedAt, Freshness: factFreshness(points[0].CheckedAt, request.AsOf)}
				if len(metrics) > 0 {
					m := metrics[0]
					result.Monitoring.Metrics = &MetricContext{ID: m.ID, ObservedAt: m.Timestamp, Freshness: factFreshness(m.Timestamp, request.AsOf), CPUPercent: m.CPUUsage, MemoryUsed: m.MemoryUsed, MemoryTotal: m.MemoryTotal, DiskPercent: m.DiskUsage, Load1M: m.Load1M, FailedServices: m.FailedServices, LatencyMS: m.LatencyMS}
				}
			} else if len(metrics) > 0 {
				m := metrics[0]
				result.Monitoring = &MonitoringContext{ID: m.ID, State: "metrics_only", ObservedAt: m.Timestamp, Freshness: factFreshness(m.Timestamp, request.AsOf), Metrics: &MetricContext{ID: m.ID, ObservedAt: m.Timestamp, Freshness: factFreshness(m.Timestamp, request.AsOf), CPUPercent: m.CPUUsage, MemoryUsed: m.MemoryUsed, MemoryTotal: m.MemoryTotal, DiskPercent: m.DiskUsage, Load1M: m.Load1M, FailedServices: m.FailedServices, LatencyMS: m.LatencyMS}}
			} else {
				state.State, state.Reason = ContextSectionUnavailable, "no_monitoring_evidence"
			}
		case ContextSectionAlerts:
			alerts, alertErr := a.repository.ListCurrentAlertEvidence(ctx, request.ServerID, MaxContextAlerts)
			if alertErr != nil {
				state.State, state.Reason = ContextSectionUnavailable, "alert_query_failed"
				break
			}
			for _, alert := range alerts {
				result.Alerts = append(result.Alerts, AlertContext{ID: alert.ID, Severity: alert.Severity, State: alert.State, UpdatedAt: alert.UpdatedAt})
			}
		case ContextSectionFindings:
			for _, finding := range intelligence.Findings {
				result.Findings = append(result.Findings, FindingContext{ID: finding.ID, Kind: finding.Kind, Severity: finding.Severity, Summary: finding.Summary, Explanation: finding.Explanation, Recommendation: finding.Recommendation, Evidence: finding.Evidence, ObservedAt: finding.ObservedAt})
			}
			if intelligence.LatestRun == nil {
				state.State, state.Reason = ContextSectionUnavailable, "discovery_has_not_run"
			}
		case ContextSectionRelationships:
			if source, ok := a.repository.(interface {
				ListRelationships(context.Context, int64, int64, int, bool) ([]domain.InfrastructureRelationship, bool, error)
			}); ok {
				stored, more, relationshipErr := source.ListRelationships(ctx, request.ServerID, 0, MaxContextRelationships, false)
				if relationshipErr != nil {
					state.State, state.Reason = ContextSectionUnavailable, "relationship_query_failed"
				} else {
					for _, item := range stored {
						result.Relationships = append(result.Relationships, InfrastructureRelationship{ID: item.ID, ServerID: item.ServerID, Class: item.Class, Source: InfrastructureResource{Kind: item.SourceKind, Identifier: item.SourceIdentifier}, Type: RelationshipType(item.Type), Target: InfrastructureResource{Kind: item.TargetKind, Identifier: item.TargetIdentifier}, Provenance: domain.DiscoverySource(item.Provenance), Confidence: item.Confidence, ObservedAt: item.ObservedAt, State: item.State})
						if item.State == domain.KnowledgeStale {
							state.State, state.Reason = ContextSectionPartial, "stale_relationship_evidence"
						}
					}
					if more {
						state.State, state.Reason = ContextSectionPartial, "relationship_limit_reached"
					}
				}
			} else {
				result.Relationships = inventoryRelationships(intelligence)
			}
			if intelligence.LatestRun == nil {
				if len(result.Relationships) == 0 {
					state.State, state.Reason = ContextSectionUnavailable, "discovery_has_not_run"
				}
			} else if intelligence.LatestRun.ServicesOutcome != domain.DiscoveryStateAvailable || intelligence.LatestRun.PackagesOutcome != domain.DiscoveryStateAvailable {
				state.State, state.Reason = ContextSectionPartial, "latest_inventory_discovery_incomplete"
			}
		case ContextSectionLogs:
			if source, ok := a.repository.(interface {
				ListLogEvidence(context.Context, int64, int64, int) ([]domain.PersistentLogEvidence, bool, error)
			}); ok {
				stored, more, logErr := source.ListLogEvidence(ctx, request.ServerID, 0, domain.MaxLogEvidence)
				if logErr != nil {
					state.State, state.Reason = ContextSectionUnavailable, "log_intelligence_query_failed"
				} else {
					for _, item := range stored {
						result.Logs = append(result.Logs, domain.LogEvidence{Source: item.Source, Severity: item.Severity, ResourceType: "server", Resource: fmt.Sprint(item.ServerID), Service: item.Service, Message: item.Message, Classification: "normalized_operational_evidence", Reference: fmt.Sprintf("log:%d", item.ID), ObservedAt: item.LastObserved})
						if item.State == domain.KnowledgeStale {
							state.State, state.Reason = ContextSectionPartial, "stale_log_evidence"
						}
					}
					if len(stored) == 0 {
						state.State, state.Reason = ContextSectionUnavailable, "no_persistent_log_evidence"
					} else if more {
						state.State, state.Reason = ContextSectionPartial, "log_evidence_limit_reached"
					}
				}
			} else {
				state.State, state.Reason = ContextSectionUnavailable, "persistent_log_intelligence_not_available"
			}
		case ContextSectionIncidents:
			state.State, state.Reason = ContextSectionUnavailable, "incident_history_not_available"
		}
		result.SectionResults = append(result.SectionResults, state)
	}
	if err := ValidateInfrastructureContext(result); err != nil {
		return InfrastructureContext{}, err
	}
	return result, nil
}

func factFreshness(collected, asOf time.Time) KnowledgeFreshness {
	if collected.IsZero() || collected.After(asOf) {
		return KnowledgeFreshnessUnknown
	}
	if asOf.Sub(collected) > 24*time.Hour {
		return KnowledgeFreshnessStale
	}
	return KnowledgeFreshnessCurrent
}

func inventoryRelationships(value domain.ServerIntelligence) []InfrastructureRelationship {
	items := make([]InfrastructureRelationship, 0, len(value.Services)+len(value.Packages))
	server := InfrastructureResource{Kind: "server", Identifier: fmt.Sprintf("%d", value.Server.ID)}
	for _, item := range value.Services {
		items = append(items, InfrastructureRelationship{ID: item.ID, ServerID: value.Server.ID, Class: domain.RelationshipObserved, Source: server, Type: RelationshipRunsService, Target: InfrastructureResource{Kind: "service", Identifier: item.Identity}, Provenance: item.Producer, ObservedAt: item.CollectedAt, State: domain.KnowledgeCurrent})
	}
	for _, item := range value.Packages {
		items = append(items, InfrastructureRelationship{ID: item.ID, ServerID: value.Server.ID, Class: domain.RelationshipObserved, Source: server, Type: RelationshipContainsPackage, Target: InfrastructureResource{Kind: "package", Identifier: item.Identity}, Provenance: item.Producer, ObservedAt: item.CollectedAt, State: domain.KnowledgeCurrent})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Type == items[j].Type {
			return items[i].Target.Identifier < items[j].Target.Identifier
		}
		return items[i].Type < items[j].Type
	})
	if len(items) > MaxContextRelationships {
		items = items[:MaxContextRelationships]
	}
	return items
}
