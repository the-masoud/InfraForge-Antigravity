package linux

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/infraforge/infraforge/internal/domain"
)

const (
	FactCategorySystem   = "system"
	FactCategoryHardware = "hardware"

	FactSystemOSID                = "os_id"
	FactSystemOSName              = "os_name"
	FactSystemOSVersionID         = "os_version_id"
	FactSystemKernelRelease       = "kernel_release"
	FactSystemMachineArchitecture = "machine_architecture"
	FactSystemHostname            = "hostname"

	FactHardwareOnlineLogicalCPUCount = "online_logical_cpu_count"
	FactHardwareMemTotalBytes         = "mem_total_bytes"
)

func (provider *Provider) Normalize(ctx context.Context, request domain.DiscoveryRequest, raw domain.RawDiscoveryResult) (domain.DiscoveryResult, error) {
	if err := domain.ValidateDiscoveryRequest(request); err != nil {
		return domain.DiscoveryResult{}, err
	}
	if err := domain.ValidateRawDiscoveryResult(raw); err != nil {
		return domain.DiscoveryResult{}, err
	}
	if request.Source != provider.source || raw.Source != request.Source || raw.ServerID != request.ServerID {
		return domain.DiscoveryResult{}, errors.New("Linux discovery normalization ownership does not match the request")
	}
	if err := ctx.Err(); err != nil {
		return domain.DiscoveryResult{}, err
	}

	capabilities, _ := planCapabilities(request.Capabilities)
	trackers := make(map[domain.DiscoveryCapability]*capabilityTracker, len(capabilities))
	providedResults := make(map[domain.DiscoveryCapability]domain.DiscoveryCapabilityResult, len(raw.CapabilityResults))
	for _, capabilityResult := range raw.CapabilityResults {
		providedResults[capabilityResult.Capability] = capabilityResult
	}
	for _, capability := range capabilities {
		provided, exists := providedResults[capability]
		if !exists {
			return domain.DiscoveryResult{}, fmt.Errorf("Linux discovery capability result %q is missing", capability)
		}
		trackers[capability] = &capabilityTracker{capability: capability,
			supported: provided.State != domain.DiscoveryStateUnsupported,
			issues:    append([]domain.DiscoveryIssue(nil), provided.Issues...)}
	}
	if len(providedResults) != len(capabilities) {
		return domain.DiscoveryResult{}, errors.New("Linux discovery contains an unrequested capability result")
	}

	formatCounts := make(map[string]int, len(raw.Observations))
	for _, observation := range raw.Observations {
		formatCounts[observation.Format]++
	}
	for _, planned := range canonicalOperations {
		tracker, requested := trackers[planned.capability]
		if !requested {
			continue
		}
		if formatCounts[formatForOperation(planned.operation)] == 0 && !tracker.hasIssueComponent(planned.operation.String()) {
			tracker.addUniqueIssue(domain.DiscoveryIssueMalformed, planned.operation.String())
		}
	}
	facts := make([]domain.DiscoveredFact, 0, 8)
	factIdentities := make(map[string]domain.DiscoveredFact)
	for _, observation := range raw.Observations {
		if err := ctx.Err(); err != nil {
			return domain.DiscoveryResult{}, err
		}
		tracker, requested := trackers[observation.Capability]
		if !requested || !supportedCapability(observation.Capability) {
			return domain.DiscoveryResult{}, errors.New("Linux discovery observation belongs to an unsupported or unrequested capability")
		}
		operation, expectedCapability, known := operationForFormat(observation.Format)
		if !known || expectedCapability != observation.Capability {
			tracker.addUniqueIssue(domain.DiscoveryIssueMalformed, "observation_format")
			continue
		}
		if formatCounts[observation.Format] != 1 {
			tracker.addUniqueIssue(domain.DiscoveryIssueMalformed, operation.String())
			continue
		}

		operationFacts, err := normalizeOperation(operation, observation.Payload)
		if err != nil {
			tracker.addUniqueIssue(domain.DiscoveryIssueMalformed, operation.String())
			continue
		}
		tracker.successes++
		for _, fact := range operationFacts {
			if err := addNormalizedFact(&facts, factIdentities, fact); err != nil {
				return domain.DiscoveryResult{}, err
			}
		}
	}

	sort.Slice(facts, func(left, right int) bool {
		leftRank, rightRank := factCategoryRank(facts[left].Category), factCategoryRank(facts[right].Category)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return facts[left].Name < facts[right].Name
	})
	result := domain.DiscoveryResult{ServerID: raw.ServerID, Source: raw.Source,
		CollectedAt: raw.CollectedAt.UTC(), Facts: facts}
	for _, capability := range capabilities {
		result.CapabilityResults = append(result.CapabilityResults, trackers[capability].result())
	}
	if err := domain.ValidateDiscoveryResult(result); err != nil {
		return domain.DiscoveryResult{}, fmt.Errorf("validate normalized Linux discovery facts: %w", err)
	}
	return result, nil
}

func normalizeOperation(operation DiscoveryOperation, payload []byte) ([]domain.DiscoveredFact, error) {
	switch operation {
	case OperationReadOSRelease:
		values, err := parseOSRelease(payload)
		if err != nil {
			return nil, err
		}
		facts := make([]domain.DiscoveredFact, 0, 3)
		if value := values["ID"]; value != "" {
			facts = append(facts, stringFact(FactCategorySystem, FactSystemOSID, value))
		}
		name := values["PRETTY_NAME"]
		if name == "" {
			name = values["NAME"]
		}
		if name != "" {
			facts = append(facts, stringFact(FactCategorySystem, FactSystemOSName, name))
		}
		if len(facts) == 0 {
			return nil, errors.New("os-release contains no required operating-system identity")
		}
		if value := values["VERSION_ID"]; value != "" {
			facts = append(facts, stringFact(FactCategorySystem, FactSystemOSVersionID, value))
		}
		return facts, nil
	case OperationReadKernelRelease:
		value, err := parseSingleLine(payload, 256)
		if err != nil {
			return nil, err
		}
		return []domain.DiscoveredFact{stringFact(FactCategorySystem, FactSystemKernelRelease, value)}, nil
	case OperationReadMachineArchitecture:
		value, err := parseSingleLine(payload, 128)
		if err != nil {
			return nil, err
		}
		return []domain.DiscoveredFact{stringFact(FactCategorySystem, FactSystemMachineArchitecture, value)}, nil
	case OperationReadHostname:
		value, err := parseSingleLine(payload, 253)
		if err != nil {
			return nil, err
		}
		return []domain.DiscoveredFact{stringFact(FactCategorySystem, FactSystemHostname, value)}, nil
	case OperationReadOnlineCPUList:
		value, err := parseOnlineLogicalCPUCount(payload)
		if err != nil {
			return nil, err
		}
		return []domain.DiscoveredFact{numberFact(FactCategoryHardware,
			FactHardwareOnlineLogicalCPUCount, strconv.FormatUint(value, 10))}, nil
	case OperationReadMemoryInformation:
		value, err := parseMemTotalBytes(payload)
		if err != nil {
			return nil, err
		}
		return []domain.DiscoveredFact{numberFact(FactCategoryHardware,
			FactHardwareMemTotalBytes, strconv.FormatUint(value, 10))}, nil
	default:
		return nil, ErrUnknownOperation
	}
}

func stringFact(category, name, value string) domain.DiscoveredFact {
	return domain.DiscoveredFact{Category: category, Name: name, Value: value, ValueType: domain.FactValueString}
}

func numberFact(category, name, value string) domain.DiscoveredFact {
	return domain.DiscoveredFact{Category: category, Name: name, Value: value, ValueType: domain.FactValueNumber}
}

func addNormalizedFact(facts *[]domain.DiscoveredFact, identities map[string]domain.DiscoveredFact, fact domain.DiscoveredFact) error {
	identity := fact.Category + "\x00" + fact.Name
	if existing, found := identities[identity]; found {
		if existing != fact {
			return fmt.Errorf("conflicting duplicate Linux discovery fact %s.%s", fact.Category, fact.Name)
		}
		return nil
	}
	identities[identity] = fact
	*facts = append(*facts, fact)
	return nil
}

func operationForFormat(format string) (DiscoveryOperation, domain.DiscoveryCapability, bool) {
	for _, planned := range canonicalOperations {
		if formatForOperation(planned.operation) == format {
			return planned.operation, planned.capability, true
		}
	}
	return 0, "", false
}

func factCategoryRank(category string) int {
	if category == FactCategorySystem {
		return 0
	}
	if category == FactCategoryHardware {
		return 1
	}
	return 2
}

func (tracker *capabilityTracker) addUniqueIssue(code domain.DiscoveryIssueCode, component string) {
	for _, issue := range tracker.issues {
		if issue.Code == code && issue.Component == component {
			return
		}
	}
	tracker.addIssue(code, component)
}

func (tracker *capabilityTracker) hasIssueComponent(component string) bool {
	for _, issue := range tracker.issues {
		if issue.Component == component {
			return true
		}
	}
	return false
}
