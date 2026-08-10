package logintelligence

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/logsafe"
)

var variableToken = regexp.MustCompile(`\b(?:0x[0-9a-fA-F]+|\d{2,}|[0-9a-fA-F]{16,})\b`)

// Normalize converts already bounded journal entries into sanitized,
// deterministic operational evidence. Sanitization is repeated at this trust
// boundary so a future acquisition implementation cannot bypass it.
func Normalize(serverID int64, source domain.LogIntelligenceSource, entries []domain.JournalEntry, collectedAt time.Time) ([]domain.PersistentLogEvidence, error) {
	type key struct{ service, signature, window string }
	grouped := map[key]*domain.PersistentLogEvidence{}
	for _, entry := range entries {
		message := strings.TrimSpace(logsafe.RedactText(entry.Message))
		if message == "" {
			continue
		}
		truncated := false
		if len(message) > domain.MaxPersistentLogMessage {
			message = message[:domain.MaxPersistentLogMessage]
			truncated = true
		}
		signatureText := strings.ToLower(variableToken.ReplaceAllString(message, "<value>"))
		sum := sha256.Sum256([]byte(string(source) + "\x00" + entry.Service + "\x00" + signatureText))
		signature := hex.EncodeToString(sum[:])
		window := entry.Timestamp.UTC().Truncate(time.Hour)
		k := key{entry.Service, signature, window.Format(time.RFC3339Nano)}
		severity := prioritySeverity(entry.Priority)
		if current := grouped[k]; current != nil {
			current.OccurrenceCount++
			if entry.Timestamp.Before(current.FirstObserved) {
				current.FirstObserved = entry.Timestamp.UTC()
			}
			if entry.Timestamp.After(current.LastObserved) {
				current.LastObserved = entry.Timestamp.UTC()
			}
			current.Truncated = current.Truncated || truncated
			continue
		}
		v := &domain.PersistentLogEvidence{ServerID: serverID, Source: source, Service: entry.Service, Signature: signature, WindowStart: window, FirstObserved: entry.Timestamp.UTC(), LastObserved: entry.Timestamp.UTC(), OccurrenceCount: 1, Severity: severity, Message: message, Provenance: "verified_journal_v1", CollectedAt: collectedAt.UTC(), Truncated: truncated, State: domain.KnowledgeCurrent}
		if err := domain.ValidatePersistentLogEvidence(*v); err != nil {
			return nil, err
		}
		grouped[k] = v
	}
	result := make([]domain.PersistentLogEvidence, 0, len(grouped))
	for _, v := range grouped {
		result = append(result, *v)
	}
	return result, nil
}

func prioritySeverity(v string) domain.LogIntelligenceSeverity {
	switch strings.ToLower(v) {
	case "0", "1", "2", "critical", "alert", "emerg":
		return domain.LogSeverityCritical
	case "3", "error", "err":
		return domain.LogSeverityError
	case "4", "warn", "warning":
		return domain.LogSeverityWarn
	default:
		return domain.LogSeverityInfo
	}
}
