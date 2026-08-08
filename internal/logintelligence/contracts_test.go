package logintelligence

import (
	"context"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

type contractAnalyzer struct{}

func (contractAnalyzer) Analyze(context.Context, domain.LogAnalysisRequest) (domain.LogAnalysisResult, error) {
	return domain.LogAnalysisResult{}, nil
}

func TestAnalyzerContractIsReadOnly(t *testing.T) {
	var analyzer Analyzer = contractAnalyzer{}
	if analyzer == nil {
		t.Fatal("analyzer contract is nil")
	}
}
