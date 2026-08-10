package reasoningapp

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/knowledge"
	"github.com/infraforge/infraforge/internal/reasoning"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
)

func TestProductIntegrationRealMigrationStoreAssemblerAndFakeProvider(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	credentialVault, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(ctx, dir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{Name: "reasoning-api", Host: "127.0.0.1", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "test-only-credential", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 10, 11, 0, 0, 0, time.UTC)
	fact, err := repository.CreateOrUpdateFact(ctx, domain.ServerFact{ServerID: server.ID, Category: "system", Name: "os", Value: "Linux", ValueType: domain.FactValueString, Source: "test", CollectedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	analysis := reasoning.AnalysisResult{ProblemStatement: "Review requested", Explanation: "The authoritative OS fact is available.", ProbableCauses: []reasoning.ProbableCause{{Summary: "Known platform", Confidence: .8, Evidence: []domain.EvidenceReference{{Kind: "fact", Reference: "fact:" + formatID(fact.ID)}}}}, Recommendations: []reasoning.Recommendation{{Summary: "Continue bounded diagnostics", Risk: domain.ActionRiskLow}}, Confidence: .8, GeneratedAt: now}
	service := New(knowledge.NewAssembler(repository), fakeAnalyzer{result: analysis}, "fake-test", repository)
	service.now = func() time.Time { return now }
	result, err := service.Run(ctx, RunRequest{ServerID: server.ID, Requester: "user:1", Objective: "Explain current evidence"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Run.Status != "succeeded" || result.Analysis == nil {
		t.Fatalf("result=%+v", result)
	}
	history, err := service.History(ctx, server.ID, 0, 10)
	if err != nil || len(history) != 1 || history[0].Analysis == nil {
		t.Fatalf("history=%+v err=%v", history, err)
	}
	loaded, err := service.Get(ctx, server.ID, result.Run.ID)
	if err != nil || len(loaded.Run.Evidence) != 1 {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	other, err := repository.CreateServer(ctx, domain.ServerInput{Name: "other", Host: "127.0.0.2", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "test-only-credential", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Get(ctx, other.ID, result.Run.ID); err == nil {
		t.Fatal("cross-server reasoning run was exposed")
	}
}

func formatID(value int64) string { return strconv.FormatInt(value, 10) }
