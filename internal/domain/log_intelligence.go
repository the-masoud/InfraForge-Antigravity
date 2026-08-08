package domain

import (
	"errors"
	"fmt"
	"time"
)

const (
	MaxLogEvidence        = 100
	MaxLogFailurePatterns = 32
	MaxLogSources         = 8
)

type LogIntelligenceSource string

const (
	LogSourceSystem      LogIntelligenceSource = "system"
	LogSourceApplication LogIntelligenceSource = "application"
)

type LogIntelligenceSeverity string

const (
	LogSeverityInfo     LogIntelligenceSeverity = "info"
	LogSeverityWarn     LogIntelligenceSeverity = "warn"
	LogSeverityError    LogIntelligenceSeverity = "error"
	LogSeverityCritical LogIntelligenceSeverity = "critical"
)

// LogAnalysisRequest is a bounded request to understand already approved log
// material. It contains no credential, collector, or raw command contract.
type LogAnalysisRequest struct {
	ServerID     int64
	ResourceType string
	Resource     string
	Sources      []LogIntelligenceSource
	From         time.Time
	To           time.Time
	MaxEvidence  int
}

// LogEvidence is sanitized operational context. Reference identifies evidence
// in an authoritative log system; Message is intentionally a bounded summary.
type LogEvidence struct {
	Source         LogIntelligenceSource
	Severity       LogIntelligenceSeverity
	ResourceType   string
	Resource       string
	Service        string
	Message        string
	Classification string
	CorrelationID  string
	Reference      string
	ObservedAt     time.Time
}

type LogFailurePattern struct {
	Name       string
	Summary    string
	Confidence float64
	Evidence   []EvidenceReference
}

type LogAnalysisResult struct {
	ServerID       int64
	Evidence       []LogEvidence
	Patterns       []LogFailurePattern
	SourceFailures []string
	AnalyzedAt     time.Time
}

func ValidateLogAnalysisRequest(request LogAnalysisRequest) error {
	if request.ServerID < 1 {
		return errors.New("log analysis requires a valid server_id")
	}
	if request.ResourceType != "" {
		if err := validateIntelligenceToken("log resource type", request.ResourceType, 64); err != nil {
			return err
		}
	}
	if request.Resource != "" {
		if err := validateBoundedText("log resource", request.Resource, 256, true); err != nil {
			return err
		}
	}
	if len(request.Sources) == 0 || len(request.Sources) > MaxLogSources {
		return fmt.Errorf("log analysis requires 1 to %d sources", MaxLogSources)
	}
	seen := make(map[LogIntelligenceSource]struct{}, len(request.Sources))
	for _, source := range request.Sources {
		if source != LogSourceSystem && source != LogSourceApplication {
			return fmt.Errorf("log intelligence source %q is invalid", source)
		}
		if _, exists := seen[source]; exists {
			return fmt.Errorf("log intelligence source %q is duplicated", source)
		}
		seen[source] = struct{}{}
	}
	if request.From.IsZero() || request.To.IsZero() || !request.To.After(request.From) {
		return errors.New("log analysis time range is invalid")
	}
	if request.MaxEvidence < 1 || request.MaxEvidence > MaxLogEvidence {
		return fmt.Errorf("log analysis max evidence must be between 1 and %d", MaxLogEvidence)
	}
	return nil
}

func ValidateLogAnalysisResult(result LogAnalysisResult) error {
	if result.ServerID < 1 || result.AnalyzedAt.IsZero() {
		return errors.New("log analysis result identity or timestamp is invalid")
	}
	if len(result.Evidence) > MaxLogEvidence || len(result.Patterns) > MaxLogFailurePatterns ||
		len(result.SourceFailures) > MaxLogSources {
		return errors.New("log analysis result exceeds a collection bound")
	}
	for index, evidence := range result.Evidence {
		if evidence.Source != LogSourceSystem && evidence.Source != LogSourceApplication {
			return fmt.Errorf("log evidence %d source is invalid", index)
		}
		if evidence.Severity != LogSeverityInfo && evidence.Severity != LogSeverityWarn &&
			evidence.Severity != LogSeverityError && evidence.Severity != LogSeverityCritical {
			return fmt.Errorf("log evidence %d severity is invalid", index)
		}
		for field, value := range map[string]string{
			"resource type": evidence.ResourceType, "resource": evidence.Resource, "service": evidence.Service,
			"classification": evidence.Classification, "correlation ID": evidence.CorrelationID,
		} {
			if len(value) > 256 {
				return fmt.Errorf("log evidence %d %s exceeds 256 characters", index, field)
			}
		}
		if err := validateBoundedText("log evidence summary", evidence.Message, MaxIntelligenceTextLength, true); err != nil {
			return fmt.Errorf("log evidence %d: %w", index, err)
		}
		if err := validateBoundedText("log evidence reference", evidence.Reference, 256, true); err != nil {
			return fmt.Errorf("log evidence %d: %w", index, err)
		}
		if evidence.ObservedAt.IsZero() {
			return fmt.Errorf("log evidence %d observation time is required", index)
		}
	}
	for index, pattern := range result.Patterns {
		if err := validateBoundedText("log pattern name", pattern.Name, 128, true); err != nil {
			return fmt.Errorf("log pattern %d: %w", index, err)
		}
		if err := validateBoundedText("log pattern summary", pattern.Summary, MaxIntelligenceTextLength, true); err != nil {
			return fmt.Errorf("log pattern %d: %w", index, err)
		}
		if err := validateConfidenceValue(pattern.Confidence); err != nil {
			return fmt.Errorf("log pattern %d: %w", index, err)
		}
		if len(pattern.Evidence) == 0 || len(pattern.Evidence) > MaxActionEvidence {
			return fmt.Errorf("log pattern %d evidence is unbounded or empty", index)
		}
		for _, evidence := range pattern.Evidence {
			if err := ValidateEvidenceReference(evidence); err != nil {
				return fmt.Errorf("log pattern %d: %w", index, err)
			}
		}
	}
	for _, failure := range result.SourceFailures {
		if err := validateBoundedText("log source failure", failure, 256, true); err != nil {
			return err
		}
	}
	return nil
}
