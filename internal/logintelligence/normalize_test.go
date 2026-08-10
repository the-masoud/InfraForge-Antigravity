package logintelligence

import (
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestNormalizeSanitizesBoundsAndDeduplicates(t *testing.T) {
	now := time.Date(2026, 8, 10, 8, 0, 0, 0, time.UTC)
	entries := []domain.JournalEntry{{Timestamp: now, Service: "nginx.service", Priority: "3", Message: "request 12345 failed authorization=Bearer abc password=hunter2"}, {Timestamp: now.Add(time.Minute), Service: "nginx.service", Priority: "3", Message: "request 67890 failed authorization=Bearer xyz password=other"}}
	items, err := Normalize(7, domain.LogSourceSystem, entries, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].OccurrenceCount != 2 {
		t.Fatalf("items=%+v", items)
	}
	text := strings.ToLower(items[0].Message)
	for _, secret := range []string{"abc", "hunter2", "xyz", "other"} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret %q persisted in %q", secret, text)
		}
	}
	if len(items[0].Signature) != 64 {
		t.Fatal("missing deterministic signature")
	}
}

func TestNormalizeUsesDeterministicWindows(t *testing.T) {
	now := time.Date(2026, 8, 10, 8, 59, 0, 0, time.UTC)
	items, err := Normalize(1, domain.LogSourceSystem, []domain.JournalEntry{{Timestamp: now, Message: "failure 123"}, {Timestamp: now.Add(2 * time.Minute), Message: "failure 456"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("windows=%d", len(items))
	}
}
