package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	"github.com/infraforge/infraforge/internal/knowledge"
	reasoningcore "github.com/infraforge/infraforge/internal/reasoning"
	"github.com/infraforge/infraforge/internal/reasoningapp"
)

func TestReasoningHandlersEnforcePermissionAndServerScope(t *testing.T) {
	server := &Server{store: observabilityRepository{}}
	for _, actor := range []domain.Actor{{Type: "user", ID: 1, Permissions: map[string]bool{}}, {Type: "token", ID: 2, Permissions: map[string]bool{"reasoning.read": true}, ServerIDs: map[int64]bool{2: true}}} {
		request := httptest.NewRequest(http.MethodGet, "/api/servers/1/reasoning", nil)
		request.SetPathValue("id", "1")
		request = request.WithContext(identity.WithActor(request.Context(), actor))
		response := httptest.NewRecorder()
		server.reasoningHistory(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("actor=%+v status=%d", actor, response.Code)
		}
	}
}

type reasoningWebRepository struct {
	observabilityRepository
	next int64
	runs map[int64]domain.ReasoningRun
}

func (r *reasoningWebRepository) CreateReasoningRun(_ context.Context, value domain.ReasoningRun) (domain.ReasoningRun, error) {
	r.next++
	value.ID = r.next
	value.CreatedAt = value.StartedAt
	r.runs[value.ID] = value
	return value, nil
}
func (r *reasoningWebRepository) CompleteReasoningRun(_ context.Context, value domain.ReasoningRun) (domain.ReasoningRun, error) {
	r.runs[value.ID] = value
	return value, nil
}
func (r *reasoningWebRepository) GetReasoningRun(_ context.Context, id int64) (domain.ReasoningRun, error) {
	return r.runs[id], nil
}
func (r *reasoningWebRepository) ListReasoningRuns(_ context.Context, serverID, beforeID int64, limit int) ([]domain.ReasoningRun, error) {
	result := []domain.ReasoningRun{}
	for id := r.next; id > 0 && len(result) < limit; id-- {
		value := r.runs[id]
		if value.ServerID == serverID && (beforeID == 0 || id < beforeID) {
			result = append(result, value)
		}
	}
	return result, nil
}

type reasoningWebContext struct{}

func (reasoningWebContext) ReadApprovedContext(_ context.Context, request knowledge.ContextRequest) (knowledge.InfrastructureContext, error) {
	return knowledge.InfrastructureContext{Server: knowledge.ServerIdentity{ID: request.ServerID, Name: "test"}, SectionResults: []knowledge.ContextSectionResult{{Section: knowledge.ContextSectionIdentity, State: knowledge.ContextSectionAvailable}}, AssembledAt: request.AsOf}, nil
}

type reasoningWebAnalyzer struct{}

func (reasoningWebAnalyzer) Analyze(_ context.Context, request reasoningcore.AnalysisRequest) (reasoningcore.AnalysisResult, error) {
	return reasoningcore.AnalysisResult{ProblemStatement: "Safe finding", Explanation: "password=must-not-leak", Recommendations: []reasoningcore.Recommendation{{Summary: "Inspect safely", Risk: domain.ActionRiskLow}}, Confidence: .5, GeneratedAt: request.RequestedAt}, nil
}

func TestReasoningHTTPAuthorizedWorkflowAndSafePersistence(t *testing.T) {
	repository := &reasoningWebRepository{runs: map[int64]domain.ReasoningRun{}}
	service := reasoningapp.New(reasoningWebContext{}, reasoningWebAnalyzer{}, "fake-test", repository)
	server := &Server{store: repository, reasoning: service}
	actor := domain.Actor{Type: "user", ID: 4, Permissions: map[string]bool{"reasoning.run": true, "reasoning.read": true}, ServerIDs: map[int64]bool{1: true}}
	request := httptest.NewRequest(http.MethodPost, "/api/servers/1/reasoning", strings.NewReader(`{"objective":"token=must-not-leak"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("id", "1")
	request = request.WithContext(identity.WithActor(request.Context(), actor))
	response := httptest.NewRecorder()
	server.runReasoning(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "must-not-leak") {
		t.Fatal("reasoning HTTP response exposed secret")
	}
	history := httptest.NewRequest(http.MethodGet, "/api/servers/1/reasoning", nil)
	history.SetPathValue("id", "1")
	history = history.WithContext(identity.WithActor(history.Context(), actor))
	historyResponse := httptest.NewRecorder()
	server.reasoningHistory(historyResponse, history)
	if historyResponse.Code != http.StatusOK {
		t.Fatalf("history status=%d", historyResponse.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(historyResponse.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
}
