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
	ServerID     int64
	Source       DiscoverySource
	CollectedAt  time.Time
	Observations []RawDiscoveryObservation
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
	ServerID    int64
	Source      DiscoverySource
	CollectedAt time.Time
	Facts       []DiscoveredFact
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
