package jobs

import (
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestAlertDestinationPayloads(t *testing.T) {
	alert := domain.Alert{ID: 7, State: "firing", Summary: "disk threshold exceeded"}
	generic, err := alertDestinationPayload("generic", alert)
	if err != nil || !strings.Contains(string(generic), `"event":"infraforge.alert"`) {
		t.Fatalf("generic=%s err=%v", generic, err)
	}
	slack, err := alertDestinationPayload("slack", alert)
	if err != nil || !strings.Contains(string(slack), `"text"`) || !strings.Contains(string(slack), "disk threshold exceeded") {
		t.Fatalf("slack=%s err=%v", slack, err)
	}
	if _, err := alertDestinationPayload("unknown", alert); err == nil {
		t.Fatal("unsupported destination was accepted")
	}
}
