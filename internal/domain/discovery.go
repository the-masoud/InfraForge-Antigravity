package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type DiscoverySource string

const (
	DiscoverySourceLinuxSSH   DiscoverySource = "linux_ssh"
	DiscoverySourceLocalAgent DiscoverySource = "local_agent"
	DiscoverySourceCloudAPI   DiscoverySource = "cloud_api"

	MaxDiscoverySourceLength = 64
	MaxDiscoveryCapabilities = 32
	MaxDiscoveryObservations = 256
	MaxDiscoveryPayloadBytes = 1024 * 1024
	MaxDiscoveryResultBytes  = 4 * 1024 * 1024
	MaxDiscoveredFacts       = 4096
	MaxDiscoveryIssues       = 64
)

type DiscoveryCapability string

const (
	DiscoveryCapabilitySystemInformation   DiscoveryCapability = "system_information"
	DiscoveryCapabilityHardwareInformation DiscoveryCapability = "hardware_information"
	DiscoveryCapabilityInstalledPackages   DiscoveryCapability = "installed_packages"
	DiscoveryCapabilityServices            DiscoveryCapability = "services"
	DiscoveryCapabilityNetwork             DiscoveryCapability = "network"
	DiscoveryCapabilityContainers          DiscoveryCapability = "containers"
)

type DiscoveryRequest struct {
	ServerID     int64
	Source       DiscoverySource
	Capabilities []DiscoveryCapability
	RequestedAt  time.Time
}

// RawDiscoveryObservation is source-specific, bounded provider output. It is
// ephemeral input to a Normalizer and is never a ServerFact or AI context.
type RawDiscoveryObservation struct {
	Capability DiscoveryCapability
	Format     string
	Payload    []byte
}

type RawDiscoveryResult struct {
	ServerID          int64
	Source            DiscoverySource
	CollectedAt       time.Time
	Observations      []RawDiscoveryObservation
	CapabilityResults []DiscoveryCapabilityResult
}

type DiscoveryCapabilityState string

const (
	DiscoveryStateAvailable   DiscoveryCapabilityState = "available"
	DiscoveryStatePartial     DiscoveryCapabilityState = "partial"
	DiscoveryStateUnavailable DiscoveryCapabilityState = "unavailable"
	DiscoveryStateDenied      DiscoveryCapabilityState = "denied"
	DiscoveryStateUnsupported DiscoveryCapabilityState = "unsupported"
	DiscoveryStateFailed      DiscoveryCapabilityState = "failed"
)

type DiscoveryIssueCode string

const (
	DiscoveryIssueUnavailable DiscoveryIssueCode = "source_unavailable"
	DiscoveryIssuePermission  DiscoveryIssueCode = "permission_denied"
	DiscoveryIssueMalformed   DiscoveryIssueCode = "malformed_result"
	DiscoveryIssueOutputLimit DiscoveryIssueCode = "output_limit_exceeded"
	DiscoveryIssueTimeout     DiscoveryIssueCode = "operation_timeout"
	DiscoveryIssueExecutor    DiscoveryIssueCode = "executor_failure"
	DiscoveryIssueUnsupported DiscoveryIssueCode = "unsupported_capability"
)

// DiscoveryIssue contains only code-controlled identifiers. It deliberately
// excludes raw transport errors and remote output.
type DiscoveryIssue struct {
	Code      DiscoveryIssueCode
	Component string
}

type DiscoveryCapabilityResult struct {
	Capability DiscoveryCapability
	State      DiscoveryCapabilityState
	Issues     []DiscoveryIssue
}

// DiscoveredFact is normalized infrastructure knowledge produced by a provider.
// It intentionally has no persistence identity or telemetry fields.
type DiscoveredFact struct {
	Category  string
	Name      string
	Value     string
	ValueType FactValueType
	Version   string
	Metadata  string
}

type DiscoveryResult struct {
	ServerID          int64
	Source            DiscoverySource
	CollectedAt       time.Time
	Facts             []DiscoveredFact
	CapabilityResults []DiscoveryCapabilityResult
}

func ValidateDiscoveryRequest(request DiscoveryRequest) error {
	if request.ServerID < 1 {
		return errors.New("discovery request requires a valid server_id")
	}
	if err := validateDiscoveryIdentifier("source", string(request.Source), MaxDiscoverySourceLength); err != nil {
		return err
	}
	if len(request.Capabilities) == 0 || len(request.Capabilities) > MaxDiscoveryCapabilities {
		return fmt.Errorf("discovery request must contain 1 to %d capabilities", MaxDiscoveryCapabilities)
	}
	seen := make(map[DiscoveryCapability]struct{}, len(request.Capabilities))
	for _, capability := range request.Capabilities {
		if err := validateDiscoveryIdentifier("capability", string(capability), MaxFactNameLength); err != nil {
			return err
		}
		if _, exists := seen[capability]; exists {
			return fmt.Errorf("discovery capability %q is duplicated", capability)
		}
		seen[capability] = struct{}{}
	}
	if request.RequestedAt.IsZero() {
		return errors.New("discovery request time is required")
	}
	return nil
}

func ValidateRawDiscoveryResult(result RawDiscoveryResult) error {
	if result.ServerID < 1 {
		return errors.New("raw discovery result requires a valid server_id")
	}
	if err := validateDiscoveryIdentifier("source", string(result.Source), MaxDiscoverySourceLength); err != nil {
		return err
	}
	if result.CollectedAt.IsZero() {
		return errors.New("raw discovery collection time is required")
	}
	if len(result.Observations) > MaxDiscoveryObservations {
		return fmt.Errorf("raw discovery result exceeds %d observations", MaxDiscoveryObservations)
	}
	totalBytes := 0
	for index, observation := range result.Observations {
		if err := validateDiscoveryIdentifier("capability", string(observation.Capability), MaxFactNameLength); err != nil {
			return fmt.Errorf("validate raw discovery observation %d: %w", index, err)
		}
		if err := validateDiscoveryIdentifier("format", observation.Format, MaxDiscoverySourceLength); err != nil {
			return fmt.Errorf("validate raw discovery observation %d: %w", index, err)
		}
		if len(observation.Payload) == 0 || len(observation.Payload) > MaxDiscoveryPayloadBytes {
			return fmt.Errorf("raw discovery observation %d payload must contain 1 to %d bytes",
				index, MaxDiscoveryPayloadBytes)
		}
		totalBytes += len(observation.Payload)
		if totalBytes > MaxDiscoveryResultBytes {
			return fmt.Errorf("raw discovery result exceeds %d total payload bytes", MaxDiscoveryResultBytes)
		}
	}
	if err := validateDiscoveryCapabilityResults(result.CapabilityResults); err != nil {
		return err
	}
	return nil
}

func ValidateDiscoveryResult(result DiscoveryResult) error {
	if result.ServerID < 1 {
		return errors.New("discovery result requires a valid server_id")
	}
	if err := validateDiscoveryIdentifier("source", string(result.Source), MaxDiscoverySourceLength); err != nil {
		return err
	}
	if result.CollectedAt.IsZero() {
		return errors.New("discovery collection time is required")
	}
	if len(result.Facts) > MaxDiscoveredFacts {
		return fmt.Errorf("discovery result exceeds %d facts", MaxDiscoveredFacts)
	}
	for index, candidate := range result.Facts {
		fact := ServerFact{
			ServerID: result.ServerID, Category: candidate.Category, Name: candidate.Name,
			Value: candidate.Value, ValueType: candidate.ValueType, Version: candidate.Version,
			Source: string(result.Source), Metadata: candidate.Metadata, CollectedAt: result.CollectedAt,
		}
		if err := ValidateServerFact(fact); err != nil {
			return fmt.Errorf("validate discovered fact %d: %w", index, err)
		}
	}
	if err := validateDiscoveryCapabilityResults(result.CapabilityResults); err != nil {
		return err
	}
	return nil
}

func validateDiscoveryCapabilityResults(results []DiscoveryCapabilityResult) error {
	if len(results) > MaxDiscoveryCapabilities {
		return fmt.Errorf("discovery result exceeds %d capability results", MaxDiscoveryCapabilities)
	}
	seenCapabilities := make(map[DiscoveryCapability]struct{}, len(results))
	for index, result := range results {
		if err := validateDiscoveryIdentifier("capability", string(result.Capability), MaxFactNameLength); err != nil {
			return fmt.Errorf("validate discovery capability result %d: %w", index, err)
		}
		if _, exists := seenCapabilities[result.Capability]; exists {
			return fmt.Errorf("discovery capability result %q is duplicated", result.Capability)
		}
		seenCapabilities[result.Capability] = struct{}{}
		switch result.State {
		case DiscoveryStateAvailable, DiscoveryStatePartial, DiscoveryStateUnavailable,
			DiscoveryStateDenied, DiscoveryStateUnsupported, DiscoveryStateFailed:
		default:
			return fmt.Errorf("discovery capability result %q has an invalid state", result.Capability)
		}
		if len(result.Issues) > MaxDiscoveryIssues {
			return fmt.Errorf("discovery capability result %q exceeds %d issues", result.Capability, MaxDiscoveryIssues)
		}
		seenIssues := make(map[string]struct{}, len(result.Issues))
		for _, issue := range result.Issues {
			switch issue.Code {
			case DiscoveryIssueUnavailable, DiscoveryIssuePermission, DiscoveryIssueMalformed,
				DiscoveryIssueOutputLimit, DiscoveryIssueTimeout, DiscoveryIssueExecutor,
				DiscoveryIssueUnsupported:
			default:
				return fmt.Errorf("discovery capability result %q contains an invalid issue code", result.Capability)
			}
			if err := validateDiscoveryIdentifier("issue component", issue.Component, MaxFactNameLength); err != nil {
				return err
			}
			identity := string(issue.Code) + "\x00" + issue.Component
			if _, exists := seenIssues[identity]; exists {
				return fmt.Errorf("discovery capability result %q contains a duplicate issue", result.Capability)
			}
			seenIssues[identity] = struct{}{}
		}
		if result.State == DiscoveryStateAvailable && len(result.Issues) != 0 {
			return fmt.Errorf("available discovery capability result %q cannot contain issues", result.Capability)
		}
		if result.State != DiscoveryStateAvailable && len(result.Issues) == 0 {
			return fmt.Errorf("non-available discovery capability result %q requires an issue", result.Capability)
		}
		if result.State == DiscoveryStateUnsupported &&
			(len(result.Issues) != 1 || result.Issues[0].Code != DiscoveryIssueUnsupported) {
			return fmt.Errorf("unsupported discovery capability result %q requires one unsupported issue", result.Capability)
		}
		if result.State != DiscoveryStateUnsupported {
			for _, issue := range result.Issues {
				if issue.Code == DiscoveryIssueUnsupported {
					return fmt.Errorf("supported discovery capability result %q contains an unsupported issue", result.Capability)
				}
			}
		}
	}
	return nil
}

func validateDiscoveryIdentifier(field, value string, maximum int) error {
	if strings.TrimSpace(value) == "" || len(value) > maximum {
		return fmt.Errorf("discovery %s must contain 1 to %d characters", field, maximum)
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return fmt.Errorf("discovery %s contains an invalid character", field)
	}
	return nil
}
