package reasoning

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/knowledge"
)

type contractAnalyzer struct{}

func (contractAnalyzer) Analyze(context.Context, AnalysisRequest) (AnalysisResult, error) {
	return AnalysisResult{}, nil
}

func TestAnalysisContracts(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	request := AnalysisRequest{
		Context: knowledge.InfrastructureContext{
			Server: knowledge.ServerIdentity{ID: 1, Name: "api"},
			SectionResults: []knowledge.ContextSectionResult{{Section: knowledge.ContextSectionIdentity,
				State: knowledge.ContextSectionAvailable}},
			AssembledAt: now,
		},
		Objective:   "explain the service failure",
		RequestedAt: now,
	}
	if err := ValidateAnalysisRequest(request); err != nil {
		t.Fatal(err)
	}
	result := AnalysisResult{ProblemStatement: "The API is unavailable.",
		Explanation: "A dependency is unavailable.", Uncertainty: "Database evidence is incomplete.",
		EvidenceGaps: []EvidenceGap{{Description: "Database health is unknown", SuggestedEvidence: "collect database health"}},
		Confidence:   0.7, GeneratedAt: now}
	if err := ValidateAnalysisResult(result); err != nil {
		t.Fatal(err)
	}
	var analyzer Analyzer = contractAnalyzer{}
	if analyzer == nil {
		t.Fatal("analyzer contract is nil")
	}
}

func TestAnalysisCanRepresentInsufficientEvidenceWithoutAction(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	result := AnalysisResult{ProblemStatement: "Service health is unknown.",
		Explanation: "Insufficient evidence to determine a cause.", Uncertainty: "Monitoring data is unavailable.",
		EvidenceGaps: []EvidenceGap{{Description: "Current health is missing", SuggestedEvidence: "collect diagnostics"}},
		Confidence:   0.1, GeneratedAt: now}
	if err := ValidateAnalysisResult(result); err != nil {
		t.Fatal(err)
	}
	if len(result.Recommendations) != 0 {
		t.Fatal("insufficient evidence unexpectedly required an action")
	}
}
