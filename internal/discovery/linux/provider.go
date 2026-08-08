package linux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/infraforge/infraforge/internal/discovery"
	"github.com/infraforge/infraforge/internal/domain"
)

const defaultOperationTimeout = 5 * time.Second

type Clock func() time.Time

type ProviderOptions struct {
	Clock             Clock
	OperationTimeout  time.Duration
	MaxOperationBytes int64
}

type Provider struct {
	source            domain.DiscoverySource
	executor          OperationExecutor
	clock             Clock
	operationTimeout  time.Duration
	maxOperationBytes int64
}

var _ discovery.Provider = (*Provider)(nil)
var _ discovery.Normalizer = (*Provider)(nil)

func NewProvider(source domain.DiscoverySource, executor OperationExecutor, options ProviderOptions) (*Provider, error) {
	if executor == nil {
		return nil, errors.New("Linux discovery operation executor is required")
	}
	if err := domain.ValidateDiscoveryRequest(domain.DiscoveryRequest{
		ServerID: 1, Source: source, Capabilities: []domain.DiscoveryCapability{domain.DiscoveryCapabilitySystemInformation},
		RequestedAt: time.Unix(1, 0).UTC(),
	}); err != nil {
		return nil, fmt.Errorf("validate Linux discovery source: %w", err)
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if options.OperationTimeout == 0 {
		options.OperationTimeout = defaultOperationTimeout
	}
	if options.OperationTimeout <= 0 || options.OperationTimeout > time.Minute {
		return nil, errors.New("Linux discovery operation timeout must be positive and at most one minute")
	}
	if options.MaxOperationBytes == 0 {
		options.MaxOperationBytes = MaxOperationOutputBytes
	}
	if options.MaxOperationBytes < 1 || options.MaxOperationBytes > int64(domain.MaxDiscoveryPayloadBytes) {
		return nil, fmt.Errorf("Linux discovery operation output limit must be between 1 and %d bytes", domain.MaxDiscoveryPayloadBytes)
	}
	return &Provider{source: source, executor: executor, clock: options.Clock,
		operationTimeout: options.OperationTimeout, maxOperationBytes: options.MaxOperationBytes}, nil
}

func (provider *Provider) Source() domain.DiscoverySource { return provider.source }

func (provider *Provider) Capabilities() []domain.DiscoveryCapability {
	return []domain.DiscoveryCapability{
		domain.DiscoveryCapabilitySystemInformation,
		domain.DiscoveryCapabilityHardwareInformation,
	}
}

func (provider *Provider) Discover(ctx context.Context, request domain.DiscoveryRequest) (domain.RawDiscoveryResult, error) {
	if err := domain.ValidateDiscoveryRequest(request); err != nil {
		return domain.RawDiscoveryResult{}, err
	}
	if request.Source != provider.source {
		return domain.RawDiscoveryResult{}, errors.New("Linux discovery request source does not match provider source")
	}
	if err := ctx.Err(); err != nil {
		return domain.RawDiscoveryResult{}, err
	}
	collectedAt := provider.clock().UTC()
	if collectedAt.IsZero() {
		return domain.RawDiscoveryResult{}, errors.New("Linux discovery clock returned a zero time")
	}

	capabilities, operations := planCapabilities(request.Capabilities)
	trackers := make(map[domain.DiscoveryCapability]*capabilityTracker, len(capabilities))
	for _, capability := range capabilities {
		tracker := &capabilityTracker{capability: capability, supported: supportedCapability(capability)}
		if !tracker.supported {
			tracker.issues = append(tracker.issues, domain.DiscoveryIssue{
				Code: domain.DiscoveryIssueUnsupported, Component: "capability",
			})
		}
		trackers[capability] = tracker
	}

	result := domain.RawDiscoveryResult{ServerID: request.ServerID, Source: request.Source, CollectedAt: collectedAt}
	remaining := int64(domain.MaxDiscoveryResultBytes)
	aggregateExhausted := false
	for _, planned := range operations {
		if err := ctx.Err(); err != nil {
			return domain.RawDiscoveryResult{}, err
		}
		tracker := trackers[planned.capability]
		if aggregateExhausted || remaining == 0 {
			tracker.addIssue(domain.DiscoveryIssueOutputLimit, planned.operation.String())
			continue
		}
		if err := ValidateDiscoveryOperation(planned.operation); err != nil {
			tracker.addIssue(domain.DiscoveryIssueExecutor, "invalid_operation")
			continue
		}

		operationContext, cancel := context.WithTimeout(ctx, provider.operationTimeout)
		observation, err := provider.observe(operationContext, planned.operation)
		if parentErr := ctx.Err(); parentErr != nil {
			closeObservation(observation)
			cancel()
			return domain.RawDiscoveryResult{}, parentErr
		}
		if err != nil {
			closeObservation(observation)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				tracker.addIssue(domain.DiscoveryIssueTimeout, planned.operation.String())
			} else {
				tracker.addIssue(domain.DiscoveryIssueExecutor, planned.operation.String())
			}
			continue
		}
		if observation.Status != OperationSucceeded {
			closeObservation(observation)
			cancel()
			tracker.addIssue(issueForOperationStatus(observation.Status), planned.operation.String())
			continue
		}
		if observation.Output == nil {
			cancel()
			tracker.addIssue(domain.DiscoveryIssueMalformed, planned.operation.String())
			continue
		}

		limit := provider.maxOperationBytes
		if remaining < limit {
			limit = remaining
		}
		payload, exceeded, readErr := readBounded(observation.Output, limit)
		closeErr := observation.Output.Close()
		cancel()
		if parentErr := ctx.Err(); parentErr != nil {
			return domain.RawDiscoveryResult{}, parentErr
		}
		if readErr != nil || closeErr != nil {
			if errors.Is(readErr, context.DeadlineExceeded) {
				tracker.addIssue(domain.DiscoveryIssueTimeout, planned.operation.String())
			} else {
				tracker.addIssue(domain.DiscoveryIssueExecutor, planned.operation.String())
			}
			continue
		}
		if exceeded {
			tracker.addIssue(domain.DiscoveryIssueOutputLimit, planned.operation.String())
			if limit == remaining {
				aggregateExhausted = true
			}
			continue
		}
		if len(payload) == 0 {
			tracker.addIssue(domain.DiscoveryIssueMalformed, planned.operation.String())
			continue
		}
		remaining -= int64(len(payload))
		tracker.successes++
		result.Observations = append(result.Observations, domain.RawDiscoveryObservation{
			Capability: planned.capability, Format: formatForOperation(planned.operation), Payload: payload,
		})
	}

	for _, capability := range capabilities {
		result.CapabilityResults = append(result.CapabilityResults, trackers[capability].result())
	}
	if err := domain.ValidateRawDiscoveryResult(result); err != nil {
		return domain.RawDiscoveryResult{}, fmt.Errorf("validate Linux discovery result: %w", err)
	}
	return result, nil
}

func (provider *Provider) observe(ctx context.Context, operation DiscoveryOperation) (OperationObservation, error) {
	if err := ValidateDiscoveryOperation(operation); err != nil {
		return OperationObservation{}, err
	}
	return provider.executor.Observe(ctx, operation)
}

func closeObservation(observation OperationObservation) {
	if observation.Output != nil {
		_ = observation.Output.Close()
	}
}

func (provider *Provider) DiscoverFacts(ctx context.Context, request domain.DiscoveryRequest) (domain.DiscoveryResult, error) {
	raw, err := provider.Discover(ctx, request)
	if err != nil {
		return domain.DiscoveryResult{}, err
	}
	return provider.Normalize(ctx, request, raw)
}

func readBounded(reader io.Reader, limit int64) ([]byte, bool, error) {
	limited := io.LimitReader(reader, limit+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return nil, false, err
	}
	if int64(len(payload)) > limit {
		return nil, true, nil
	}
	return payload, false, nil
}

func issueForOperationStatus(status OperationStatus) domain.DiscoveryIssueCode {
	switch status {
	case OperationUnavailable:
		return domain.DiscoveryIssueUnavailable
	case OperationDenied:
		return domain.DiscoveryIssuePermission
	case OperationMalformed:
		return domain.DiscoveryIssueMalformed
	case OperationOutputLimit:
		return domain.DiscoveryIssueOutputLimit
	case OperationTimedOut:
		return domain.DiscoveryIssueTimeout
	default:
		return domain.DiscoveryIssueExecutor
	}
}

type plannedOperation struct {
	capability domain.DiscoveryCapability
	operation  DiscoveryOperation
}

var canonicalOperations = []plannedOperation{
	{domain.DiscoveryCapabilitySystemInformation, OperationReadOSRelease},
	{domain.DiscoveryCapabilitySystemInformation, OperationReadKernelRelease},
	{domain.DiscoveryCapabilitySystemInformation, OperationReadMachineArchitecture},
	{domain.DiscoveryCapabilitySystemInformation, OperationReadHostname},
	{domain.DiscoveryCapabilityHardwareInformation, OperationReadOnlineCPUList},
	{domain.DiscoveryCapabilityHardwareInformation, OperationReadMemoryInformation},
}

var canonicalCapabilities = []domain.DiscoveryCapability{
	domain.DiscoveryCapabilitySystemInformation,
	domain.DiscoveryCapabilityHardwareInformation,
	domain.DiscoveryCapabilityInstalledPackages,
	domain.DiscoveryCapabilityServices,
	domain.DiscoveryCapabilityNetwork,
	domain.DiscoveryCapabilityContainers,
}

func planCapabilities(requested []domain.DiscoveryCapability) ([]domain.DiscoveryCapability, []plannedOperation) {
	requestedSet := make(map[domain.DiscoveryCapability]struct{}, len(requested))
	for _, capability := range requested {
		requestedSet[capability] = struct{}{}
	}
	capabilities := make([]domain.DiscoveryCapability, 0, len(requested))
	for _, capability := range canonicalCapabilities {
		if _, exists := requestedSet[capability]; exists {
			capabilities = append(capabilities, capability)
			delete(requestedSet, capability)
		}
	}
	// Syntactically valid future capabilities remain explicit and deterministic.
	remainingCapabilities := make([]domain.DiscoveryCapability, 0, len(requestedSet))
	for capability := range requestedSet {
		remainingCapabilities = append(remainingCapabilities, capability)
	}
	sort.Slice(remainingCapabilities, func(left, right int) bool {
		return remainingCapabilities[left] < remainingCapabilities[right]
	})
	capabilities = append(capabilities, remainingCapabilities...)
	operations := make([]plannedOperation, 0, len(canonicalOperations))
	seenOperations := make(map[DiscoveryOperation]struct{}, len(canonicalOperations))
	capabilitySet := requestedSetFor(capabilities)
	for _, operation := range canonicalOperations {
		if _, requested := capabilitySet[operation.capability]; !requested {
			continue
		}
		if _, duplicate := seenOperations[operation.operation]; duplicate {
			continue
		}
		seenOperations[operation.operation] = struct{}{}
		operations = append(operations, operation)
	}
	return capabilities, operations
}

func requestedSetFor(capabilities []domain.DiscoveryCapability) map[domain.DiscoveryCapability]struct{} {
	set := make(map[domain.DiscoveryCapability]struct{}, len(capabilities))
	for _, capability := range capabilities {
		set[capability] = struct{}{}
	}
	return set
}

func supportedCapability(capability domain.DiscoveryCapability) bool {
	return capability == domain.DiscoveryCapabilitySystemInformation ||
		capability == domain.DiscoveryCapabilityHardwareInformation
}

func formatForOperation(operation DiscoveryOperation) string {
	switch operation {
	case OperationReadOSRelease:
		return "linux_os_release_v1"
	case OperationReadKernelRelease:
		return "linux_kernel_release_v1"
	case OperationReadMachineArchitecture:
		return "linux_machine_architecture_v1"
	case OperationReadHostname:
		return "linux_hostname_v1"
	case OperationReadOnlineCPUList:
		return "linux_online_cpu_list_v1"
	case OperationReadMemoryInformation:
		return "linux_meminfo_v1"
	default:
		return "invalid"
	}
}

type capabilityTracker struct {
	capability domain.DiscoveryCapability
	supported  bool
	successes  int
	issues     []domain.DiscoveryIssue
}

func (tracker *capabilityTracker) addIssue(code domain.DiscoveryIssueCode, component string) {
	tracker.issues = append(tracker.issues, domain.DiscoveryIssue{Code: code, Component: component})
}

func (tracker capabilityTracker) result() domain.DiscoveryCapabilityResult {
	state := domain.DiscoveryStateAvailable
	if !tracker.supported {
		state = domain.DiscoveryStateUnsupported
	} else if len(tracker.issues) > 0 && tracker.successes > 0 {
		state = domain.DiscoveryStatePartial
	} else if len(tracker.issues) > 0 {
		state = stateForCompleteFailure(tracker.issues)
	}
	return domain.DiscoveryCapabilityResult{Capability: tracker.capability, State: state,
		Issues: append([]domain.DiscoveryIssue(nil), tracker.issues...)}
}

func stateForCompleteFailure(issues []domain.DiscoveryIssue) domain.DiscoveryCapabilityState {
	allDenied, allUnavailable := true, true
	for _, issue := range issues {
		allDenied = allDenied && issue.Code == domain.DiscoveryIssuePermission
		allUnavailable = allUnavailable && issue.Code == domain.DiscoveryIssueUnavailable
	}
	if allDenied {
		return domain.DiscoveryStateDenied
	}
	if allUnavailable {
		return domain.DiscoveryStateUnavailable
	}
	return domain.DiscoveryStateFailed
}
