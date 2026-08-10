package reasoningapp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/knowledge"
	"github.com/infraforge/infraforge/internal/logsafe"
	"github.com/infraforge/infraforge/internal/reasoning"
)

var ErrProviderUnavailable = errors.New("reasoning provider is not configured")

type Repository interface {
	CreateReasoningRun(context.Context, domain.ReasoningRun) (domain.ReasoningRun, error)
	CompleteReasoningRun(context.Context, domain.ReasoningRun) (domain.ReasoningRun, error)
	GetReasoningRun(context.Context, int64) (domain.ReasoningRun, error)
	ListReasoningRuns(context.Context, int64, int64, int) ([]domain.ReasoningRun, error)
}

type Service struct {
	contexts knowledge.ApprovedContextReader
	analyzer reasoning.Analyzer
	provider string
	store    Repository
	now      func() time.Time
}

func New(contexts knowledge.ApprovedContextReader, analyzer reasoning.Analyzer, provider string, repository Repository) *Service {
	return &Service{contexts: contexts, analyzer: analyzer, provider: provider, store: repository, now: func() time.Time { return time.Now().UTC() }}
}

type RunRequest struct {
	ServerID             int64
	Requester, Objective string
	AllowLogEvidence     bool
	AllowRelationships   bool
}
type RunResult struct {
	Run      domain.ReasoningRun       `json:"run"`
	Analysis *reasoning.AnalysisResult `json:"analysis,omitempty"`
}

func (s *Service) Run(ctx context.Context, request RunRequest) (RunResult, error) {
	if s == nil || s.contexts == nil || s.store == nil {
		return RunResult{}, errors.New("reasoning service is unavailable")
	}
	if request.ServerID < 1 || strings.TrimSpace(request.Requester) == "" || strings.TrimSpace(request.Objective) == "" || len(request.Objective) > domain.MaxIntelligenceTextLength {
		return RunResult{}, errors.New("reasoning request is invalid")
	}
	if s.analyzer == nil {
		return RunResult{}, ErrProviderUnavailable
	}
	now := s.now()
	request.Objective = logsafe.RedactText(request.Objective)
	sections := []knowledge.ContextSection{knowledge.ContextSectionIdentity, knowledge.ContextSectionFacts, knowledge.ContextSectionMonitoring, knowledge.ContextSectionAlerts, knowledge.ContextSectionFindings, knowledge.ContextSectionIncidents}
	if request.AllowRelationships {
		sections = append(sections, knowledge.ContextSectionRelationships)
	}
	if request.AllowLogEvidence {
		sections = append(sections, knowledge.ContextSectionLogs)
	}
	contextValue, err := s.contexts.ReadApprovedContext(ctx, knowledge.ContextRequest{ServerID: request.ServerID, Sections: sections, AsOf: now})
	if err != nil {
		return RunResult{}, fmt.Errorf("assemble reasoning context: %w", err)
	}
	encodedContext, err := json.Marshal(contextValue)
	if err != nil {
		return RunResult{}, errors.New("encode reasoning context")
	}
	digest := sha256.Sum256(encodedContext)
	run, err := s.store.CreateReasoningRun(ctx, domain.ReasoningRun{ServerID: request.ServerID, Requester: request.Requester, Objective: request.Objective, Provider: s.provider, Status: "running", ContextDigest: hex.EncodeToString(digest[:]), StartedAt: now})
	if err != nil {
		return RunResult{}, fmt.Errorf("create reasoning run: %w", err)
	}
	analysis, analyzeErr := s.analyzer.Analyze(ctx, reasoning.AnalysisRequest{Context: contextValue, Objective: request.Objective, RequestedAt: now})
	completed := s.now()
	run.CompletedAt = &completed
	if analyzeErr != nil {
		run.Status, run.ErrorCode, run.ErrorSummary = failure(analyzeErr)
		stored, completeErr := s.store.CompleteReasoningRun(context.WithoutCancel(ctx), run)
		if completeErr != nil {
			return RunResult{}, fmt.Errorf("persist reasoning failure: %w", completeErr)
		}
		return RunResult{Run: stored}, analyzeErr
	}
	sanitizeAnalysis(&analysis)
	analysis.GeneratedAt = completed
	if err := reasoning.ValidateAnalysisResult(analysis); err != nil {
		return s.failInvalid(ctx, run, err)
	}
	if err := validateReferences(contextValue, analysis); err != nil {
		return s.failInvalid(ctx, run, err)
	}
	encoded, err := json.Marshal(analysis)
	if err != nil || len(encoded) > domain.MaxReasoningResultBytes {
		return s.failInvalid(ctx, run, errors.New("reasoning result is oversized"))
	}
	run.Status, run.ResultJSON = "succeeded", string(encoded)
	run.Evidence = resultEvidence(analysis)
	stored, err := s.store.CompleteReasoningRun(ctx, run)
	if err != nil {
		return RunResult{}, err
	}
	return RunResult{Run: stored, Analysis: &analysis}, nil
}

func sanitizeAnalysis(value *reasoning.AnalysisResult) {
	value.ProblemStatement = logsafe.RedactText(value.ProblemStatement)
	value.Explanation = logsafe.RedactText(value.Explanation)
	value.Uncertainty = logsafe.RedactText(value.Uncertainty)
	for i := range value.ProbableCauses {
		value.ProbableCauses[i].Summary = logsafe.RedactText(value.ProbableCauses[i].Summary)
		for j := range value.ProbableCauses[i].Evidence {
			value.ProbableCauses[i].Evidence[j].Summary = logsafe.RedactText(value.ProbableCauses[i].Evidence[j].Summary)
		}
	}
	for i := range value.EvidenceGaps {
		value.EvidenceGaps[i].Description = logsafe.RedactText(value.EvidenceGaps[i].Description)
		value.EvidenceGaps[i].SuggestedEvidence = logsafe.RedactText(value.EvidenceGaps[i].SuggestedEvidence)
	}
	for i := range value.Recommendations {
		value.Recommendations[i].Summary = logsafe.RedactText(value.Recommendations[i].Summary)
		if value.Recommendations[i].ProposedAction != nil {
			value.Recommendations[i].ProposedAction.Reason = logsafe.RedactText(value.Recommendations[i].ProposedAction.Reason)
			value.Recommendations[i].ProposedAction.ExpectedResult = logsafe.RedactText(value.Recommendations[i].ProposedAction.ExpectedResult)
		}
	}
}

func resultEvidence(result reasoning.AnalysisResult) []domain.EvidenceReference {
	seen := map[string]bool{}
	evidence := make([]domain.EvidenceReference, 0)
	for _, cause := range result.ProbableCauses {
		for _, item := range cause.Evidence {
			key := item.Kind + "\x00" + item.Reference
			if !seen[key] {
				seen[key] = true
				evidence = append(evidence, item)
			}
		}
	}
	for _, recommendation := range result.Recommendations {
		if recommendation.ProposedAction != nil {
			for _, item := range recommendation.ProposedAction.Evidence {
				key := item.Kind + "\x00" + item.Reference
				if !seen[key] {
					seen[key] = true
					evidence = append(evidence, item)
				}
			}
		}
	}
	return evidence
}

func (s *Service) failInvalid(ctx context.Context, run domain.ReasoningRun, cause error) (RunResult, error) {
	run.Status, run.ErrorCode, run.ErrorSummary = "failed", "invalid_provider_result", "provider returned an invalid structured result"
	stored, err := s.store.CompleteReasoningRun(context.WithoutCancel(ctx), run)
	if err != nil {
		return RunResult{}, err
	}
	return RunResult{Run: stored}, fmt.Errorf("%s: %w", run.ErrorCode, cause)
}

func failure(err error) (string, string, string) {
	if errors.Is(err, context.Canceled) {
		return "cancelled", "provider_cancelled", "reasoning request was cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "failed", "provider_timeout", "reasoning provider timed out"
	}
	if errors.Is(err, reasoning.ErrProviderRateLimited) {
		return "failed", "provider_rate_limited", "reasoning provider rate limited the request"
	}
	if errors.Is(err, reasoning.ErrProviderMalformed) {
		return "failed", "provider_malformed_response", "reasoning provider returned malformed output"
	}
	if errors.Is(err, reasoning.ErrProviderOversized) {
		return "failed", "provider_oversized_response", "reasoning provider response exceeded its bound"
	}
	if errors.Is(err, reasoning.ErrProviderNetwork) {
		return "failed", "provider_network_failure", "reasoning provider network request failed"
	}
	return "failed", "provider_failure", "reasoning provider request failed"
}

func validateReferences(ctx knowledge.InfrastructureContext, result reasoning.AnalysisResult) error {
	known := map[string]string{}
	resources := map[string]bool{}
	evidenceSeen := map[string]bool{}
	for _, value := range ctx.Facts {
		known[fmt.Sprintf("fact:%d", value.ID)] = "fact"
	}
	if ctx.Monitoring != nil {
		if ctx.Monitoring.State != "metrics_only" {
			known[fmt.Sprintf("monitoring:%d", ctx.Monitoring.ID)] = "monitoring"
		}
		if ctx.Monitoring.Metrics != nil {
			known[fmt.Sprintf("metric:%d", ctx.Monitoring.Metrics.ID)] = "metric"
		}
	}
	for _, value := range ctx.Alerts {
		known[fmt.Sprintf("alert:%d", value.ID)] = "alert"
	}
	for _, value := range ctx.Findings {
		known[fmt.Sprintf("finding:%d", value.ID)] = "finding"
	}
	for _, value := range ctx.Logs {
		known[value.Reference] = "log"
	}
	for _, value := range ctx.Relationships {
		known[fmt.Sprintf("relationship:%d", value.ID)] = "relationship"
		resources[value.Target.Kind+"\x00"+value.Target.Identifier] = true
	}
	for _, cause := range result.ProbableCauses {
		for _, evidence := range cause.Evidence {
			if known[evidence.Reference] != evidence.Kind {
				return fmt.Errorf("unknown evidence reference %q", evidence.Reference)
			}
			evidenceSeen[evidence.Kind+"\x00"+evidence.Reference] = true
		}
	}
	for _, item := range result.Recommendations {
		if item.ProposedAction != nil {
			if item.ProposedAction.Target.ServerID != ctx.Server.ID {
				return errors.New("proposed action targets an unauthorized server")
			}
			if item.ProposedAction.Target.Resource != "" && !resources[item.ProposedAction.Target.ResourceType+"\x00"+item.ProposedAction.Target.Resource] {
				return errors.New("proposed action references an unknown resource")
			}
			for _, evidence := range item.ProposedAction.Evidence {
				if known[evidence.Reference] != evidence.Kind {
					return errors.New("proposed action references unknown evidence")
				}
				evidenceSeen[evidence.Kind+"\x00"+evidence.Reference] = true
			}
		}
	}
	if len(evidenceSeen) > domain.MaxActionEvidence {
		return errors.New("reasoning result has too many distinct evidence references")
	}
	return nil
}

func (s *Service) History(ctx context.Context, serverID, beforeID int64, limit int) ([]RunResult, error) {
	runs, err := s.store.ListReasoningRuns(ctx, serverID, beforeID, limit)
	if err != nil {
		return nil, err
	}
	result := make([]RunResult, 0, len(runs))
	for _, run := range runs {
		item := RunResult{Run: run}
		if run.ResultJSON != "" {
			var analysis reasoning.AnalysisResult
			if err := json.Unmarshal([]byte(run.ResultJSON), &analysis); err != nil {
				return nil, errors.New("stored reasoning result is invalid")
			}
			item.Analysis = &analysis
		}
		result = append(result, item)
	}
	return result, nil
}

func (s *Service) Get(ctx context.Context, serverID, runID int64) (RunResult, error) {
	run, err := s.store.GetReasoningRun(ctx, runID)
	if err != nil {
		return RunResult{}, err
	}
	if run.ServerID != serverID {
		return RunResult{}, errors.New("reasoning run not found")
	}
	item := RunResult{Run: run}
	if run.ResultJSON != "" {
		var result reasoning.AnalysisResult
		if err := json.Unmarshal([]byte(run.ResultJSON), &result); err != nil {
			return RunResult{}, err
		}
		item.Analysis = &result
	}
	return item, nil
}
