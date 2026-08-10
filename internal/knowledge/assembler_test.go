package knowledge

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type assemblerRepository struct{ intelligence domain.ServerIntelligence }

func (r assemblerRepository) ServerReasoningIntelligence(context.Context, int64, int, int) (domain.ServerIntelligence, bool, error) {
	return r.intelligence, false, nil
}
func (assemblerRepository) ListMetricSamples(context.Context, int64, int64, int) ([]domain.MetricSample, error) {
	return nil, nil
}
func (assemblerRepository) MonitoringHistory(context.Context, int64, int64, int) ([]domain.MonitoringPoint, error) {
	return nil, nil
}
func (assemblerRepository) ListCurrentAlertEvidence(context.Context, int64, int) ([]domain.CurrentAlertEvidence, error) {
	return nil, nil
}

func TestAssemblerBoundsAuthoritativeKnowledgeAndMarksUnavailableSources(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	repository := assemblerRepository{intelligence: domain.ServerIntelligence{Server: domain.Server{ID: 9, Name: "api"}, Facts: []domain.ServerFact{{ID: 3, ServerID: 9, Category: "system", Name: "os", Value: "Linux", ValueType: domain.FactValueString, Source: "linux_ssh", CollectedAt: now}}, Services: []domain.InventoryItem{{ID: 1, ServerID: 9, Identity: "nginx.service", Producer: domain.DiscoverySourceLinuxSSH, CollectedAt: now}}, Findings: []domain.InfrastructureFinding{{ID: 8, ServerID: 9, Kind: "package", Severity: "warning", Summary: "Update available", ObservedAt: now}}, LatestRun: &domain.DiscoveryRun{ID: 1, ServerID: 9, ServicesOutcome: domain.DiscoveryStateAvailable, PackagesOutcome: domain.DiscoveryStateAvailable}}}
	assembler := NewAssembler(repository)
	result, err := assembler.ReadApprovedContext(context.Background(), ContextRequest{ServerID: 9, Sections: []ContextSection{ContextSectionIdentity, ContextSectionFacts, ContextSectionMonitoring, ContextSectionRelationships, ContextSectionLogs}, AsOf: now})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Facts) != 1 || len(result.Relationships) != 1 || result.Relationships[0].Target.Identifier != "nginx.service" {
		t.Fatalf("result=%+v", result)
	}
	states := map[ContextSection]ContextSectionState{}
	for _, section := range result.SectionResults {
		states[section.Section] = section.State
	}
	if states[ContextSectionMonitoring] != ContextSectionUnavailable || states[ContextSectionLogs] != ContextSectionUnavailable {
		t.Fatalf("states=%+v", states)
	}
}
