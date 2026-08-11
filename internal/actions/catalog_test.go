package actions

import (
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestDefaultCatalog(t *testing.T) {
	cat := DefaultCatalog()
	entries := cat.List()
	if len(entries) < 8 {
		t.Fatalf("expected at least 8 catalog entries, got %d", len(entries))
	}

	restart, err := cat.Get("restart_service")
	if err != nil || restart.RiskLevel != domain.ActionRiskModerate || !restart.AutonomousEligible {
		t.Fatalf("unexpected restart_service entry: %+v err=%v", restart, err)
	}

	stop, err := cat.Get("stop_service")
	if err != nil || stop.RiskLevel != domain.ActionRiskHigh || stop.AutonomousEligible {
		t.Fatalf("stop_service must be HIGH risk and NOT autonomous eligible: %+v err=%v", stop, err)
	}

	if _, err := cat.Get("unknown_action"); err == nil {
		t.Fatal("expected error for unknown_action, got nil")
	}
}
