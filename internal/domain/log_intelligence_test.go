package domain

import (
	"testing"
	"time"
)

func TestValidateLogAnalysisRequest(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	valid := LogAnalysisRequest{ServerID: 2, Sources: []LogIntelligenceSource{LogSourceSystem},
		From: now.Add(-time.Hour), To: now, MaxEvidence: 20}
	if err := ValidateLogAnalysisRequest(valid); err != nil {
		t.Fatal(err)
	}

	tests := []LogAnalysisRequest{
		{ServerID: 0, Sources: valid.Sources, From: valid.From, To: valid.To, MaxEvidence: 20},
		{ServerID: 2, Sources: []LogIntelligenceSource{"raw"}, From: valid.From, To: valid.To, MaxEvidence: 20},
		{ServerID: 2, Sources: valid.Sources, From: now, To: now.Add(-time.Hour), MaxEvidence: 20},
		{ServerID: 2, Sources: valid.Sources, From: valid.From, To: valid.To, MaxEvidence: 0},
	}
	for _, request := range tests {
		if err := ValidateLogAnalysisRequest(request); err == nil {
			t.Fatalf("invalid log analysis request accepted: %+v", request)
		}
	}
}

func TestValidateLogAnalysisResultAndSourceFailures(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	result := LogAnalysisResult{ServerID: 2, AnalyzedAt: now,
		Evidence: []LogEvidence{{Source: LogSourceSystem, Severity: LogSeverityError,
			ResourceType: "service", Resource: "nginx.service", Service: "nginx.service",
			Message: "upstream connection failed", Classification: "dependency_failure",
			CorrelationID: "incident-1", Reference: "journal:42", ObservedAt: now.Add(-time.Minute)}}}
	if err := ValidateLogAnalysisResult(result); err != nil {
		t.Fatal(err)
	}
	partial := LogAnalysisResult{ServerID: 2, AnalyzedAt: now,
		SourceFailures: []string{"application log source unavailable"}}
	if err := ValidateLogAnalysisResult(partial); err != nil {
		t.Fatal(err)
	}
	result.Evidence[0].Message = ""
	if err := ValidateLogAnalysisResult(result); err == nil {
		t.Fatal("empty log evidence summary accepted")
	}
}
