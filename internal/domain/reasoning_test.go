package domain

import (
	"strings"
	"testing"
	"time"
)

func TestReasoningRunValidation(t *testing.T) {
	now := time.Now().UTC()
	completed := now.Add(time.Second)
	valid := ReasoningRun{ServerID: 1, Requester: "user:1", Objective: "diagnose", Provider: "test", Status: "succeeded", ContextDigest: strings.Repeat("a", 64), ResultJSON: `{"safe":true}`, StartedAt: now, CompletedAt: &completed, Evidence: []EvidenceReference{{Kind: "fact", Reference: "fact:1"}}}
	if err := ValidateReasoningRun(valid); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ReasoningRun){func(r *ReasoningRun) { r.ContextDigest = "not-hex" }, func(r *ReasoningRun) { r.ResultJSON = "{" }, func(r *ReasoningRun) { r.Status = "unknown" }, func(r *ReasoningRun) { r.CompletedAt = nil }} {
		candidate := valid
		mutate(&candidate)
		if err := ValidateReasoningRun(candidate); err == nil {
			t.Fatalf("invalid run accepted: %+v", candidate)
		}
	}
}
