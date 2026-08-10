// Package reasoning defines contracts for future AI-assisted infrastructure
// analysis. It contains no model client, prompt runner, or action execution.
package reasoning

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/knowledge"
)

const (
	MaxProbableCauses  = 16
	MaxRecommendations = 16
	MaxEvidenceGaps    = 16
)

type AnalysisRequest struct {
	Context     knowledge.InfrastructureContext `json:"context"`
	Objective   string                          `json:"objective"`
	RequestedAt time.Time                       `json:"requestedAt"`
}

type ProbableCause struct {
	Summary    string                     `json:"summary"`
	Confidence float64                    `json:"confidence"`
	Evidence   []domain.EvidenceReference `json:"evidence"`
}

type EvidenceGap struct {
	Description       string `json:"description"`
	SuggestedEvidence string `json:"suggestedEvidence"`
}

// Recommendation is advisory. ProposedAction remains an untrusted request and
// cannot be passed to the controlled Executor without policy and authorization.
type Recommendation struct {
	Summary        string                `json:"summary"`
	Risk           domain.ActionRisk     `json:"risk"`
	ProposedAction *domain.ActionRequest `json:"proposedAction,omitempty"`
}

type AnalysisResult struct {
	ProblemStatement string           `json:"problemStatement"`
	Explanation      string           `json:"explanation"`
	ProbableCauses   []ProbableCause  `json:"probableCauses"`
	Uncertainty      string           `json:"uncertainty"`
	EvidenceGaps     []EvidenceGap    `json:"evidenceGaps"`
	Recommendations  []Recommendation `json:"recommendations"`
	Confidence       float64          `json:"confidence"`
	GeneratedAt      time.Time        `json:"generatedAt"`
}

type Analyzer interface {
	Analyze(context.Context, AnalysisRequest) (AnalysisResult, error)
}

func ValidateAnalysisRequest(request AnalysisRequest) error {
	if err := knowledge.ValidateInfrastructureContext(request.Context); err != nil {
		return fmt.Errorf("validate reasoning context: %w", err)
	}
	if strings.TrimSpace(request.Objective) == "" || len(request.Objective) > domain.MaxIntelligenceTextLength {
		return fmt.Errorf("reasoning objective is required and must not exceed %d characters", domain.MaxIntelligenceTextLength)
	}
	if request.RequestedAt.IsZero() || request.RequestedAt.Before(request.Context.AssembledAt) {
		return errors.New("reasoning request time is invalid")
	}
	return nil
}

func ValidateAnalysisResult(result AnalysisResult) error {
	if strings.TrimSpace(result.ProblemStatement) == "" || len(result.ProblemStatement) > domain.MaxIntelligenceTextLength {
		return fmt.Errorf("reasoning problem statement is required and must not exceed %d characters", domain.MaxIntelligenceTextLength)
	}
	if strings.TrimSpace(result.Explanation) == "" || len(result.Explanation) > domain.MaxIntelligenceTextLength {
		return fmt.Errorf("reasoning explanation is required and must not exceed %d characters", domain.MaxIntelligenceTextLength)
	}
	if invalidConfidence(result.Confidence) {
		return errors.New("reasoning confidence must be between 0 and 1")
	}
	if len(result.ProbableCauses) > MaxProbableCauses || len(result.Recommendations) > MaxRecommendations ||
		len(result.EvidenceGaps) > MaxEvidenceGaps {
		return errors.New("reasoning result exceeds its bounded item limits")
	}
	for _, cause := range result.ProbableCauses {
		if strings.TrimSpace(cause.Summary) == "" || len(cause.Summary) > domain.MaxIntelligenceTextLength ||
			invalidConfidence(cause.Confidence) || len(cause.Evidence) > domain.MaxActionEvidence {
			return errors.New("reasoning probable cause is invalid")
		}
		for _, evidence := range cause.Evidence {
			if err := domain.ValidateEvidenceReference(evidence); err != nil {
				return fmt.Errorf("validate probable-cause evidence: %w", err)
			}
		}
	}
	if len(result.Uncertainty) > domain.MaxIntelligenceTextLength {
		return errors.New("reasoning uncertainty is oversized")
	}
	for _, gap := range result.EvidenceGaps {
		if strings.TrimSpace(gap.Description) == "" || len(gap.Description) > domain.MaxIntelligenceTextLength ||
			len(gap.SuggestedEvidence) > domain.MaxIntelligenceTextLength {
			return errors.New("reasoning evidence gap is invalid")
		}
	}
	for _, recommendation := range result.Recommendations {
		if strings.TrimSpace(recommendation.Summary) == "" || len(recommendation.Summary) > domain.MaxIntelligenceTextLength ||
			!validRecommendationRisk(recommendation.Risk) {
			return errors.New("reasoning recommendation is invalid")
		}
		if recommendation.ProposedAction != nil {
			if err := domain.ValidateActionRequest(*recommendation.ProposedAction); err != nil {
				return fmt.Errorf("validate proposed action: %w", err)
			}
		}
	}
	if result.GeneratedAt.IsZero() {
		return errors.New("reasoning result generation time is required")
	}
	return nil
}

func validRecommendationRisk(risk domain.ActionRisk) bool {
	switch risk {
	case domain.ActionRiskLow, domain.ActionRiskModerate, domain.ActionRiskHigh, domain.ActionRiskCritical:
		return true
	default:
		return false
	}
}

func invalidConfidence(value float64) bool {
	return math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1
}
