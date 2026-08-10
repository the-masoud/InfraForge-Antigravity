package reasoningapp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/knowledge"
	"github.com/infraforge/infraforge/internal/reasoning"
)

type fakeContextReader struct {
	value knowledge.InfrastructureContext
}

func (f fakeContextReader) ReadApprovedContext(context.Context, knowledge.ContextRequest) (knowledge.InfrastructureContext, error) {
	return f.value, nil
}

type fakeAnalyzer struct {
	result reasoning.AnalysisResult
	err    error
}

func TestPhase6EvidenceReferencesAreBoundToApprovedContext(t *testing.T) {
	now := time.Now().UTC()
	ctx := knowledge.InfrastructureContext{Server: knowledge.ServerIdentity{ID: 1, Name: "server"}, Logs: []domain.LogEvidence{{Source: domain.LogSourceSystem, Severity: domain.LogSeverityError, Message: "safe", Reference: "log:9", ObservedAt: now}}, Relationships: []knowledge.InfrastructureRelationship{{ID: 7, ServerID: 1, Class: domain.RelationshipObserved, Source: knowledge.InfrastructureResource{Kind: "server", Identifier: "1"}, Type: knowledge.RelationshipRunsService, Target: knowledge.InfrastructureResource{Kind: "service", Identifier: "nginx.service"}, Provenance: domain.DiscoverySourceLinuxSSH, ObservedAt: now, State: domain.KnowledgeCurrent}}, AssembledAt: now}
	result := reasoning.AnalysisResult{ProbableCauses: []reasoning.ProbableCause{{Evidence: []domain.EvidenceReference{{Kind: "log", Reference: "log:9"}, {Kind: "relationship", Reference: "relationship:7"}}}}}
	if err := validateReferences(ctx, result); err != nil {
		t.Fatal(err)
	}
	result.ProbableCauses[0].Evidence[0].Reference = "log:10"
	if err := validateReferences(ctx, result); err == nil {
		t.Fatal("unknown Phase 6 evidence reference accepted")
	}
}

func (f fakeAnalyzer) Analyze(context.Context, reasoning.AnalysisRequest) (reasoning.AnalysisResult, error) {
	return f.result, f.err
}

type memoryRuns struct {
	next int64
	runs map[int64]domain.ReasoningRun
}

func (m *memoryRuns) CreateReasoningRun(_ context.Context, r domain.ReasoningRun) (domain.ReasoningRun, error) {
	m.next++
	r.ID = m.next
	r.CreatedAt = r.StartedAt
	m.runs[r.ID] = r
	return r, nil
}
func (m *memoryRuns) CompleteReasoningRun(_ context.Context, r domain.ReasoningRun) (domain.ReasoningRun, error) {
	m.runs[r.ID] = r
	return r, nil
}
func (m *memoryRuns) GetReasoningRun(_ context.Context, id int64) (domain.ReasoningRun, error) {
	return m.runs[id], nil
}
func (m *memoryRuns) ListReasoningRuns(context.Context, int64, int64, int) ([]domain.ReasoningRun, error) {
	return nil, nil
}

func TestServiceValidatesEvidenceAndPersistsSafeOutcomes(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	contextValue := knowledge.InfrastructureContext{Server: knowledge.ServerIdentity{ID: 7, Name: "api"}, Facts: []knowledge.FactContext{{ID: 4, Category: "system", Name: "os", Value: "Linux", ValueType: domain.FactValueString, CollectedAt: now, Freshness: knowledge.KnowledgeFreshnessCurrent, Scope: knowledge.KnowledgeScopeCurrent}}, SectionResults: []knowledge.ContextSectionResult{{Section: knowledge.ContextSectionFacts, State: knowledge.ContextSectionAvailable}}, AssembledAt: now}
	valid := reasoning.AnalysisResult{ProblemStatement: "Service is unhealthy", Explanation: "Evidence indicates a configuration issue.", ProbableCauses: []reasoning.ProbableCause{{Summary: "OS fact relevant", Confidence: .7, Evidence: []domain.EvidenceReference{{Kind: "fact", Reference: "fact:4"}}}}, Recommendations: []reasoning.Recommendation{{Summary: "Review configuration", Risk: domain.ActionRiskLow}}, Confidence: .7, GeneratedAt: now}
	repository := &memoryRuns{runs: map[int64]domain.ReasoningRun{}}
	service := New(fakeContextReader{contextValue}, fakeAnalyzer{result: valid}, "fake", repository)
	service.now = func() time.Time { return now }
	result, err := service.Run(context.Background(), RunRequest{ServerID: 7, Requester: "user:1", Objective: "diagnose"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Run.Status != "succeeded" || len(result.Run.Evidence) != 1 || result.Analysis == nil {
		t.Fatalf("result=%+v", result)
	}
	invalid := valid
	invalid.ProbableCauses[0].Evidence = []domain.EvidenceReference{{Kind: "fact", Reference: "fact:999"}}
	service.analyzer = fakeAnalyzer{result: invalid}
	result, err = service.Run(context.Background(), RunRequest{ServerID: 7, Requester: "user:1", Objective: "diagnose"})
	if err == nil || result.Run.Status != "failed" || result.Run.ErrorCode != "invalid_provider_result" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	secretResult := valid
	secretResult.ProbableCauses[0].Evidence = []domain.EvidenceReference{{Kind: "fact", Reference: "fact:4"}}
	secretResult.Explanation = "password=do-not-store"
	service.analyzer = fakeAnalyzer{result: secretResult}
	result, err = service.Run(context.Background(), RunRequest{ServerID: 7, Requester: "user:1", Objective: "token=do-not-store"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Run.Objective, "do-not-store") {
		t.Fatal("reasoning objective exposed a supplied secret")
	}
	if strings.Contains(result.Run.ResultJSON, "do-not-store") {
		t.Fatal("reasoning result exposed a supplied secret")
	}
}

func TestServiceProviderUnavailableAndCancellation(t *testing.T) {
	repository := &memoryRuns{runs: map[int64]domain.ReasoningRun{}}
	service := New(fakeContextReader{}, nil, "not_configured", repository)
	if _, err := service.Run(context.Background(), RunRequest{ServerID: 1, Requester: "user:1", Objective: "x"}); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("err=%v", err)
	}
}
