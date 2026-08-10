package domain

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const MaxReasoningResultBytes = 64 * 1024

type ReasoningRun struct {
	ID            int64               `json:"id"`
	ServerID      int64               `json:"serverId"`
	Requester     string              `json:"requester"`
	Objective     string              `json:"objective"`
	Provider      string              `json:"provider"`
	Status        string              `json:"status"`
	ContextDigest string              `json:"contextDigest"`
	ResultJSON    string              `json:"-"`
	ErrorCode     string              `json:"errorCode,omitempty"`
	ErrorSummary  string              `json:"errorSummary,omitempty"`
	StartedAt     time.Time           `json:"startedAt"`
	CompletedAt   *time.Time          `json:"completedAt,omitempty"`
	CreatedAt     time.Time           `json:"createdAt"`
	Evidence      []EvidenceReference `json:"evidence,omitempty"`
}

type CurrentAlertEvidence struct {
	ID        int64
	Severity  AlertSeverity
	State     AlertState
	UpdatedAt time.Time
}

func ValidateReasoningRun(value ReasoningRun) error {
	if value.ServerID < 1 || strings.TrimSpace(value.Requester) == "" || len(value.Requester) > 256 ||
		strings.TrimSpace(value.Objective) == "" || len(value.Objective) > MaxIntelligenceTextLength ||
		strings.TrimSpace(value.Provider) == "" || len(value.Provider) > 64 || len(value.ContextDigest) != 64 ||
		value.StartedAt.IsZero() {
		return errors.New("reasoning run is invalid")
	}
	switch value.Status {
	case "running", "succeeded", "failed", "cancelled":
	default:
		return errors.New("reasoning run status is invalid")
	}
	if len(value.ResultJSON) > MaxReasoningResultBytes || len(value.ErrorCode) > 64 || len(value.ErrorSummary) > 512 {
		return errors.New("reasoning run payload is oversized")
	}
	if _, err := hex.DecodeString(value.ContextDigest); err != nil {
		return errors.New("reasoning run context digest is invalid")
	}
	if value.ResultJSON != "" && !json.Valid([]byte(value.ResultJSON)) {
		return errors.New("reasoning run result JSON is invalid")
	}
	if len(value.Evidence) > MaxActionEvidence {
		return errors.New("reasoning run has too many evidence references")
	}
	for _, evidence := range value.Evidence {
		if err := ValidateEvidenceReference(evidence); err != nil {
			return err
		}
	}
	if value.Status == "running" && value.CompletedAt != nil {
		return errors.New("running reasoning run cannot be completed")
	}
	if value.Status != "running" && value.CompletedAt == nil {
		return errors.New("completed reasoning run requires completed_at")
	}
	if value.CompletedAt != nil && value.CompletedAt.Before(value.StartedAt) {
		return errors.New("reasoning run timestamps are invalid")
	}
	return nil
}
