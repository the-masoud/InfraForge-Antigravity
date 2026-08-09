package linux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type fakeOperationResponse struct {
	status OperationStatus
	output []byte
	err    error
}

type fakeExecutor struct {
	responses map[DiscoveryOperation]fakeOperationResponse
	calls     []DiscoveryOperation
	hook      func(DiscoveryOperation)
}

func (executor *fakeExecutor) Observe(_ context.Context, operation DiscoveryOperation) (OperationObservation, error) {
	executor.calls = append(executor.calls, operation)
	if executor.hook != nil {
		executor.hook(operation)
	}
	response, exists := executor.responses[operation]
	if !exists {
		return OperationObservation{Status: OperationUnavailable}, nil
	}
	if response.err != nil {
		return OperationObservation{}, response.err
	}
	return OperationObservation{Status: response.status, Output: io.NopCloser(bytes.NewReader(response.output))}, nil
}

func validResponses() map[DiscoveryOperation]fakeOperationResponse {
	return map[DiscoveryOperation]fakeOperationResponse{
		OperationReadOSRelease:           {status: OperationSucceeded, output: []byte("ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"\n")},
		OperationReadKernelRelease:       {status: OperationSucceeded, output: []byte("6.8.0-40-generic\n")},
		OperationReadMachineArchitecture: {status: OperationSucceeded, output: []byte("x86_64\n")},
		OperationReadHostname:            {status: OperationSucceeded, output: []byte("srv-api\n")},
		OperationReadOnlineCPUList:       {status: OperationSucceeded, output: []byte("0-3,8-11\n")},
		OperationReadMemoryInformation:   {status: OperationSucceeded, output: []byte("MemTotal:       8192 kB\nMemFree: 1 kB\n")},
	}
}

func newTestProvider(t *testing.T, executor OperationExecutor, now time.Time, mutate func(*ProviderOptions)) *Provider {
	t.Helper()
	options := ProviderOptions{Clock: func() time.Time { return now }, OperationTimeout: time.Second}
	if mutate != nil {
		mutate(&options)
	}
	provider, err := NewProvider(domain.DiscoverySourceLocalAgent, executor, options)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func TestProviderConfigurationIsValidatedBeforeUse(t *testing.T) {
	if _, err := NewProvider(domain.DiscoverySourceLocalAgent, nil, ProviderOptions{}); err == nil {
		t.Fatal("nil executor was accepted")
	}
	executor := &fakeExecutor{responses: validResponses()}
	for _, options := range []ProviderOptions{
		{OperationTimeout: -time.Second},
		{OperationTimeout: time.Minute + time.Nanosecond},
		{MaxOperationBytes: -1},
		{MaxOperationBytes: int64(domain.MaxDiscoveryPayloadBytes) + 1},
	} {
		if _, err := NewProvider(domain.DiscoverySourceLocalAgent, executor, options); err == nil {
			t.Fatalf("invalid provider options accepted: %+v", options)
		}
	}
	if len(executor.calls) != 0 {
		t.Fatalf("provider configuration validation reached executor: %v", executor.calls)
	}
}

func requestFor(now time.Time, capabilities ...domain.DiscoveryCapability) domain.DiscoveryRequest {
	return domain.DiscoveryRequest{ServerID: 7, Source: domain.DiscoverySourceLocalAgent,
		Capabilities: capabilities, RequestedAt: now.Add(-time.Second)}
}

func TestCapabilityPlanningInvokesOnlyRequiredOperations(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.FixedZone("offset", 3*60*60))
	tests := []struct {
		name         string
		capabilities []domain.DiscoveryCapability
		expected     []DiscoveryOperation
	}{
		{"system", []domain.DiscoveryCapability{domain.DiscoveryCapabilitySystemInformation},
			[]DiscoveryOperation{OperationReadOSRelease, OperationReadKernelRelease, OperationReadMachineArchitecture, OperationReadHostname}},
		{"hardware", []domain.DiscoveryCapability{domain.DiscoveryCapabilityHardwareInformation},
			[]DiscoveryOperation{OperationReadOnlineCPUList, OperationReadMemoryInformation}},
		{"union independent of request order", []domain.DiscoveryCapability{
			domain.DiscoveryCapabilityHardwareInformation, domain.DiscoveryCapabilitySystemInformation},
			[]DiscoveryOperation{OperationReadOSRelease, OperationReadKernelRelease, OperationReadMachineArchitecture,
				OperationReadHostname, OperationReadOnlineCPUList, OperationReadMemoryInformation}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			executor := &fakeExecutor{responses: validResponses()}
			provider := newTestProvider(t, executor, now, nil)
			if _, err := provider.Discover(context.Background(), requestFor(now, test.capabilities...)); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(executor.calls, test.expected) {
				t.Fatalf("operations = %v, want %v", executor.calls, test.expected)
			}
		})
	}
}

func TestUnsupportedCapabilitiesExecuteNothingAndRemainExplicit(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	for _, capability := range []domain.DiscoveryCapability{
		domain.DiscoveryCapabilityInstalledPackages, domain.DiscoveryCapabilityServices,
		domain.DiscoveryCapabilityNetwork, domain.DiscoveryCapabilityContainers,
	} {
		t.Run(string(capability), func(t *testing.T) {
			executor := &fakeExecutor{responses: validResponses()}
			provider := newTestProvider(t, executor, now, nil)
			result, err := provider.Discover(context.Background(), requestFor(now, capability))
			if err != nil {
				t.Fatal(err)
			}
			if len(executor.calls) != 0 || len(result.Observations) != 0 {
				t.Fatalf("unsupported capability executed operations: %v", executor.calls)
			}
			if len(result.CapabilityResults) != 1 || result.CapabilityResults[0].State != domain.DiscoveryStateUnsupported {
				t.Fatalf("unsupported result = %+v", result.CapabilityResults)
			}
		})
	}
}

func TestMixedCapabilitiesProduceOneDeterministicResultEach(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	responses := validResponses()
	responses[OperationReadMemoryInformation] = fakeOperationResponse{status: OperationMalformed}
	provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
	result, err := provider.DiscoverFacts(context.Background(), requestFor(now,
		domain.DiscoveryCapabilityContainers,
		domain.DiscoveryCapabilityHardwareInformation,
		domain.DiscoveryCapabilitySystemInformation))
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.DiscoveryCapabilityResult{
		{Capability: domain.DiscoveryCapabilitySystemInformation, State: domain.DiscoveryStateAvailable},
		{Capability: domain.DiscoveryCapabilityHardwareInformation, State: domain.DiscoveryStatePartial,
			Issues: []domain.DiscoveryIssue{{Code: domain.DiscoveryIssueMalformed, Component: OperationReadMemoryInformation.String()}}},
		{Capability: domain.DiscoveryCapabilityContainers, State: domain.DiscoveryStateUnsupported,
			Issues: []domain.DiscoveryIssue{{Code: domain.DiscoveryIssueUnsupported, Component: "capability"}}},
	}
	if !reflect.DeepEqual(result.CapabilityResults, want) {
		t.Fatalf("capability results = %+v, want %+v", result.CapabilityResults, want)
	}
}

func TestInvalidRequestAndMismatchedSourceExecuteNothing(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	executor := &fakeExecutor{responses: validResponses()}
	provider := newTestProvider(t, executor, now, nil)
	invalid := requestFor(now, domain.DiscoveryCapabilitySystemInformation)
	invalid.ServerID = 0
	if _, err := provider.Discover(context.Background(), invalid); err == nil {
		t.Fatal("invalid request was accepted")
	}
	mismatched := requestFor(now, domain.DiscoveryCapabilitySystemInformation)
	mismatched.Source = domain.DiscoverySourceCloudAPI
	if _, err := provider.Discover(context.Background(), mismatched); err == nil {
		t.Fatal("mismatched provider source was accepted")
	}
	if len(executor.calls) != 0 {
		t.Fatalf("invalid request reached executor: %v", executor.calls)
	}
}

func TestUnknownOperationIsRejectedAndCannotComeFromRequest(t *testing.T) {
	wantValues := []DiscoveryOperation{
		OperationReadOSRelease, OperationReadKernelRelease, OperationReadMachineArchitecture,
		OperationReadHostname, OperationReadOnlineCPUList, OperationReadMemoryInformation,
		OperationReadSystemdServiceUnitFiles, OperationReadDpkgInstalledPackages,
	}
	for index, operation := range wantValues {
		if operation != DiscoveryOperation(index+1) || ValidateDiscoveryOperation(operation) != nil {
			t.Fatalf("operation identity %s = %d, want %d", operation, operation, index+1)
		}
	}
	if !errors.Is(ValidateDiscoveryOperation(DiscoveryOperation(255)), ErrUnknownOperation) {
		t.Fatal("unknown operation was accepted")
	}
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	executor := &fakeExecutor{responses: validResponses()}
	provider := newTestProvider(t, executor, now, nil)
	if _, err := provider.observe(context.Background(), DiscoveryOperation(255)); !errors.Is(err, ErrUnknownOperation) {
		t.Fatalf("invalid operation error = %v", err)
	}
	if len(executor.calls) != 0 {
		t.Fatalf("invalid operation reached executor: %v", executor.calls)
	}
	result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapability("future_inventory")))
	if err != nil {
		t.Fatal(err)
	}
	if len(executor.calls) != 0 || result.CapabilityResults[0].State != domain.DiscoveryStateUnsupported {
		t.Fatal("caller-controlled capability reached operation execution")
	}
}

func TestDiscoverUsesOneCanonicalCollectionTime(t *testing.T) {
	base := time.Date(2026, 8, 9, 10, 0, 0, 0, time.FixedZone("offset", 3*60*60+30*60))
	calls := 0
	provider := newTestProvider(t, &fakeExecutor{responses: validResponses()}, base, func(options *ProviderOptions) {
		options.Clock = func() time.Time {
			result := base.Add(time.Duration(calls) * time.Hour)
			calls++
			return result
		}
	})
	result, err := provider.DiscoverFacts(context.Background(), requestFor(base,
		domain.DiscoveryCapabilitySystemInformation, domain.DiscoveryCapabilityHardwareInformation))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("clock calls = %d, want 1", calls)
	}
	if !result.CollectedAt.Equal(base) || result.CollectedAt.Location() != time.UTC {
		t.Fatalf("canonical collection time = %v", result.CollectedAt)
	}
}

func TestDiscoveryFactsAreDeterministicTypedAndTransportIndependent(t *testing.T) {
	now := time.Date(2026, 8, 9, 13, 30, 0, 0, time.FixedZone("offset", 3*60*60+30*60))
	request := requestFor(now, domain.DiscoveryCapabilityHardwareInformation, domain.DiscoveryCapabilitySystemInformation)
	var first domain.DiscoveryResult
	for run := 0; run < 2; run++ {
		executor := &fakeExecutor{responses: validResponses()}
		provider := newTestProvider(t, executor, now, nil)
		result, err := provider.DiscoverFacts(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			first = result
		} else if !reflect.DeepEqual(first, result) {
			t.Fatalf("identical discovery differs:\nfirst=%+v\nsecond=%+v", first, result)
		}
	}
	if first.CollectedAt.Location() != time.UTC || !first.CollectedAt.Equal(now) {
		t.Fatalf("collection time = %v", first.CollectedAt)
	}
	wantIdentities := []string{
		"system.hostname", "system.kernel_release", "system.machine_architecture", "system.os_id",
		"system.os_name", "system.os_version_id", "hardware.mem_total_bytes", "hardware.online_logical_cpu_count",
	}
	gotIdentities := make([]string, 0, len(first.Facts))
	for _, fact := range first.Facts {
		gotIdentities = append(gotIdentities, fact.Category+"."+fact.Name)
	}
	if !reflect.DeepEqual(gotIdentities, wantIdentities) {
		t.Fatalf("fact order = %v, want %v", gotIdentities, wantIdentities)
	}
	assertFactValue(t, first.Facts, FactCategoryHardware, FactHardwareOnlineLogicalCPUCount, "8", domain.FactValueNumber)
	assertFactValue(t, first.Facts, FactCategoryHardware, FactHardwareMemTotalBytes, "8388608", domain.FactValueNumber)
	assertFactValue(t, first.Facts, FactCategorySystem, FactSystemHostname, "srv-api", domain.FactValueString)
}

func TestPartialDiscoveryRetainsValidFacts(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	responses := validResponses()
	responses[OperationReadMemoryInformation] = fakeOperationResponse{status: OperationSucceeded, output: []byte("MemTotal: invalid kB\n")}
	provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
	result, err := provider.DiscoverFacts(context.Background(), requestFor(now, domain.DiscoveryCapabilityHardwareInformation))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Facts) != 1 || result.Facts[0].Name != FactHardwareOnlineLogicalCPUCount {
		t.Fatalf("valid CPU fact was not retained: %+v", result.Facts)
	}
	if result.CapabilityResults[0].State != domain.DiscoveryStatePartial ||
		result.CapabilityResults[0].Issues[0].Code != domain.DiscoveryIssueMalformed {
		t.Fatalf("partial capability status = %+v", result.CapabilityResults[0])
	}
}

func TestOperationFailureStatesRemainDistinct(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		status OperationStatus
		err    error
		issue  domain.DiscoveryIssueCode
	}{
		{"permission", OperationDenied, nil, domain.DiscoveryIssuePermission},
		{"unavailable", OperationUnavailable, nil, domain.DiscoveryIssueUnavailable},
		{"malformed", OperationMalformed, nil, domain.DiscoveryIssueMalformed},
		{"limit", OperationOutputLimit, nil, domain.DiscoveryIssueOutputLimit},
		{"timeout status", OperationTimedOut, nil, domain.DiscoveryIssueTimeout},
		{"operation deadline", "", context.DeadlineExceeded, domain.DiscoveryIssueTimeout},
		{"executor", "", errors.New("transport failed"), domain.DiscoveryIssueExecutor},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			responses := validResponses()
			responses[OperationReadOnlineCPUList] = fakeOperationResponse{status: test.status, err: test.err}
			provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
			result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilityHardwareInformation))
			if err != nil {
				t.Fatal(err)
			}
			if result.CapabilityResults[0].State != domain.DiscoveryStatePartial ||
				result.CapabilityResults[0].Issues[0].Code != test.issue {
				t.Fatalf("failure semantics = %+v", result.CapabilityResults[0])
			}
		})
	}
}

func TestCompleteDenialUnavailableAndEmptySuccessAreNotAbsence(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		status    OperationStatus
		wantState domain.DiscoveryCapabilityState
		wantIssue domain.DiscoveryIssueCode
	}{
		{"denied", OperationDenied, domain.DiscoveryStateDenied, domain.DiscoveryIssuePermission},
		{"unavailable", OperationUnavailable, domain.DiscoveryStateUnavailable, domain.DiscoveryIssueUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := validResponses()
			responses[OperationReadOnlineCPUList] = fakeOperationResponse{status: test.status}
			responses[OperationReadMemoryInformation] = fakeOperationResponse{status: test.status}
			provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
			result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilityHardwareInformation))
			if err != nil {
				t.Fatal(err)
			}
			if result.CapabilityResults[0].State != test.wantState || result.CapabilityResults[0].Issues[0].Code != test.wantIssue {
				t.Fatalf("result = %+v", result.CapabilityResults[0])
			}
		})
	}

	responses := validResponses()
	responses[OperationReadOnlineCPUList] = fakeOperationResponse{status: OperationSucceeded, output: nil}
	provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
	result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilityHardwareInformation))
	if err != nil {
		t.Fatal(err)
	}
	if result.CapabilityResults[0].State != domain.DiscoveryStatePartial ||
		result.CapabilityResults[0].Issues[0].Code != domain.DiscoveryIssueMalformed {
		t.Fatalf("empty successful output = %+v", result.CapabilityResults[0])
	}
}

func TestCompleteFailureReductionIsDeterministic(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		cpu    fakeOperationResponse
		memory fakeOperationResponse
	}{
		{"all malformed", fakeOperationResponse{status: OperationMalformed}, fakeOperationResponse{status: OperationMalformed}},
		{"all executor failed", fakeOperationResponse{err: errors.New("first")}, fakeOperationResponse{err: errors.New("second")}},
		{"denied and unavailable", fakeOperationResponse{status: OperationDenied}, fakeOperationResponse{status: OperationUnavailable}},
		{"unavailable and malformed", fakeOperationResponse{status: OperationUnavailable}, fakeOperationResponse{status: OperationMalformed}},
		{"denied and malformed", fakeOperationResponse{status: OperationDenied}, fakeOperationResponse{status: OperationMalformed}},
		{"timeout with no facts", fakeOperationResponse{status: OperationTimedOut}, fakeOperationResponse{status: OperationTimedOut}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			responses := validResponses()
			responses[OperationReadOnlineCPUList] = test.cpu
			responses[OperationReadMemoryInformation] = test.memory
			provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
			result, err := provider.DiscoverFacts(context.Background(), requestFor(now,
				domain.DiscoveryCapabilityHardwareInformation))
			if err != nil {
				t.Fatal(err)
			}
			if result.CapabilityResults[0].State != domain.DiscoveryStateFailed || len(result.Facts) != 0 {
				t.Fatalf("complete failure result = %+v facts=%+v", result.CapabilityResults[0], result.Facts)
			}
		})
	}
}

func TestParentCancellationAndDeadlineRemainDetectable(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	executor := &fakeExecutor{responses: validResponses()}
	executor.hook = func(DiscoveryOperation) { cancel() }
	provider := newTestProvider(t, executor, now, nil)
	_, err := provider.Discover(ctx, requestFor(now, domain.DiscoveryCapabilitySystemInformation))
	if !errors.Is(err, context.Canceled) || len(executor.calls) != 1 {
		t.Fatalf("cancellation error=%v calls=%v", err, executor.calls)
	}

	deadlineContext, deadlineCancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer deadlineCancel()
	executor = &fakeExecutor{responses: validResponses()}
	provider = newTestProvider(t, executor, now, nil)
	_, err = provider.Discover(deadlineContext, requestFor(now, domain.DiscoveryCapabilitySystemInformation))
	if !errors.Is(err, context.DeadlineExceeded) || len(executor.calls) != 0 {
		t.Fatalf("deadline error=%v calls=%v", err, executor.calls)
	}
}

func TestPerOperationAndAggregateBounds(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	responses := validResponses()
	responses[OperationReadOnlineCPUList] = fakeOperationResponse{status: OperationSucceeded, output: []byte("0123456789")}
	executor := &fakeExecutor{responses: responses}
	provider := newTestProvider(t, executor, now, func(options *ProviderOptions) { options.MaxOperationBytes = 4 })
	result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilityHardwareInformation))
	if err != nil {
		t.Fatal(err)
	}
	if result.CapabilityResults[0].Issues[0].Code != domain.DiscoveryIssueOutputLimit {
		t.Fatalf("per-operation limit result = %+v", result.CapabilityResults[0])
	}

	largeResponses := validResponses()
	for operation := range largeResponses {
		largeResponses[operation] = fakeOperationResponse{status: OperationSucceeded,
			output: bytes.Repeat([]byte("x"), domain.MaxDiscoveryPayloadBytes)}
	}
	executor = &fakeExecutor{responses: largeResponses}
	provider = newTestProvider(t, executor, now, nil)
	result, err = provider.Discover(context.Background(), requestFor(now,
		domain.DiscoveryCapabilitySystemInformation, domain.DiscoveryCapabilityHardwareInformation))
	if err != nil {
		t.Fatal(err)
	}
	if len(executor.calls) != 4 {
		t.Fatalf("aggregate exhaustion did not stop scheduling: %v", executor.calls)
	}
	if len(result.Observations) != 4 || result.CapabilityResults[1].Issues[0].Code != domain.DiscoveryIssueOutputLimit {
		t.Fatalf("aggregate limit result observations=%d statuses=%+v", len(result.Observations), result.CapabilityResults)
	}
}

func TestOversizedOSReleaseIsRejectedAtStreamingBoundary(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	responses := validResponses()
	responses[OperationReadOSRelease] = fakeOperationResponse{status: OperationSucceeded,
		output: []byte("ID=" + strings.Repeat("x", 100))}
	provider := newTestProvider(t, &fakeExecutor{responses: responses}, now,
		func(options *ProviderOptions) { options.MaxOperationBytes = 16 })
	result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilitySystemInformation))
	if err != nil {
		t.Fatal(err)
	}
	if result.CapabilityResults[0].State != domain.DiscoveryStatePartial ||
		result.CapabilityResults[0].Issues[0].Code != domain.DiscoveryIssueOutputLimit {
		t.Fatalf("oversized os-release result = %+v", result.CapabilityResults[0])
	}
	for _, observation := range result.Observations {
		if observation.Format == formatForOperation(OperationReadOSRelease) {
			t.Fatal("oversized os-release payload reached normalization")
		}
	}
}

func TestNormalizeRejectsDuplicateCanonicalObservation(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	provider := newTestProvider(t, &fakeExecutor{responses: validResponses()}, now, nil)
	raw, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilitySystemInformation))
	if err != nil {
		t.Fatal(err)
	}
	raw.Observations = append(raw.Observations, raw.Observations[0])
	result, err := provider.Normalize(context.Background(), requestFor(now, domain.DiscoveryCapabilitySystemInformation), raw)
	if err != nil {
		t.Fatal(err)
	}
	if result.CapabilityResults[0].State != domain.DiscoveryStatePartial {
		t.Fatalf("duplicate observation did not produce partial status: %+v", result.CapabilityResults[0])
	}
	for _, fact := range result.Facts {
		if fact.Name == FactSystemOSID || fact.Name == FactSystemOSName || fact.Name == FactSystemOSVersionID {
			t.Fatalf("duplicate os-release observation produced an OS fact: %+v", fact)
		}
	}
}

func TestNormalizeDoesNotTreatMissingRequiredObservationAsSuccess(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	provider := newTestProvider(t, &fakeExecutor{responses: validResponses()}, now, nil)
	request := requestFor(now, domain.DiscoveryCapabilityHardwareInformation)
	raw, err := provider.Discover(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	raw.Observations = raw.Observations[:1]
	result, err := provider.Normalize(context.Background(), request, raw)
	if err != nil {
		t.Fatal(err)
	}
	if result.CapabilityResults[0].State != domain.DiscoveryStatePartial ||
		result.CapabilityResults[0].Issues[0].Component != OperationReadMemoryInformation.String() {
		t.Fatalf("missing observation result = %+v", result.CapabilityResults[0])
	}
}

func TestNormalizePreservesTrustedIdentityAndDoesNotAliasOrMutateInput(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	responses := validResponses()
	originalOS := responses[OperationReadOSRelease].output
	provider := newTestProvider(t, &fakeExecutor{responses: responses}, now, nil)
	request := requestFor(now, domain.DiscoveryCapabilitySystemInformation)
	raw, err := provider.Discover(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	originalOS[0] = 'X'
	if raw.Observations[0].Payload[0] != 'I' {
		t.Fatal("raw observation aliases executor-owned output")
	}
	rawBefore := cloneRawResult(raw)
	result, err := provider.Normalize(context.Background(), request, raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(raw, rawBefore) {
		t.Fatal("normalization mutated caller-owned raw input")
	}
	raw.Observations[0].Payload[3] = 'X'
	assertFactValue(t, result.Facts, FactCategorySystem, FactSystemOSID, "ubuntu", domain.FactValueString)
	if result.ServerID != request.ServerID || result.Source != request.Source {
		t.Fatalf("normalized ownership changed: %+v", result)
	}

	wrongServer := rawBefore
	wrongServer.ServerID++
	if _, err := provider.Normalize(context.Background(), request, wrongServer); err == nil {
		t.Fatal("normalizer accepted a raw result for another server")
	}
}

func TestStreamingBoundReadsOnlyLimitPlusOne(t *testing.T) {
	exact := &countingReader{remaining: 10}
	payload, exceeded, err := readBounded(exact, 10)
	if err != nil || exceeded || len(payload) != 10 || exact.read != 10 {
		t.Fatalf("exact boundary payload=%d exceeded=%v err=%v bytes_read=%d", len(payload), exceeded, err, exact.read)
	}

	reader := &countingReader{remaining: 1000}
	payload, exceeded, err = readBounded(reader, 10)
	if err != nil || !exceeded || payload != nil || reader.read != 11 {
		t.Fatalf("payload=%v exceeded=%v err=%v bytes_read=%d", payload, exceeded, err, reader.read)
	}
}

func TestObservationCloseFailureRejectsEvidence(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	stream := &trackingReadCloser{reader: strings.NewReader("ID=ubuntu\n"), closeErr: errors.New("close failed")}
	provider := newTestProvider(t, &streamExecutor{operation: OperationReadOSRelease, stream: stream}, now, nil)
	result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilitySystemInformation))
	if err != nil {
		t.Fatal(err)
	}
	if !stream.closed || result.CapabilityResults[0].Issues[0].Code != domain.DiscoveryIssueExecutor {
		t.Fatalf("close failure result=%+v closed=%v", result.CapabilityResults[0], stream.closed)
	}
}

func TestObservationStreamIsClosedAndPartialReadErrorsAreRejected(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	stream := &trackingReadCloser{reader: io.MultiReader(
		strings.NewReader("ID=ubuntu\n"),
		errorReader{err: io.ErrUnexpectedEOF},
	)}
	executor := &streamExecutor{operation: OperationReadOSRelease, stream: stream}
	provider := newTestProvider(t, executor, now, nil)
	result, err := provider.Discover(context.Background(), requestFor(now, domain.DiscoveryCapabilitySystemInformation))
	if err != nil {
		t.Fatal(err)
	}
	if !stream.closed {
		t.Fatal("observation stream was not closed")
	}
	if result.CapabilityResults[0].Issues[0].Code != domain.DiscoveryIssueExecutor {
		t.Fatalf("partial read failure = %+v", result.CapabilityResults[0])
	}
	for _, observation := range result.Observations {
		if observation.Format == formatForOperation(OperationReadOSRelease) {
			t.Fatal("partial bytes became successful OS evidence")
		}
	}
}

func TestOperationContextRemainsActiveWhileStreamingOutput(t *testing.T) {
	now := time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC)
	executor := &contextBoundExecutor{responses: validResponses()}
	provider := newTestProvider(t, executor, now, nil)
	if _, err := provider.DiscoverFacts(context.Background(), requestFor(now,
		domain.DiscoveryCapabilitySystemInformation, domain.DiscoveryCapabilityHardwareInformation)); err != nil {
		t.Fatal(err)
	}
}

type contextBoundExecutor struct {
	responses map[DiscoveryOperation]fakeOperationResponse
}

func (executor *contextBoundExecutor) Observe(ctx context.Context, operation DiscoveryOperation) (OperationObservation, error) {
	response := executor.responses[operation]
	return OperationObservation{Status: response.status,
		Output: &contextBoundReader{ctx: ctx, reader: bytes.NewReader(response.output)}}, nil
}

type contextBoundReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader *contextBoundReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}

func (reader *contextBoundReader) Close() error { return nil }

type countingReader struct {
	remaining int
	read      int
}

type trackingReadCloser struct {
	reader   io.Reader
	closed   bool
	closeErr error
}

func (reader *trackingReadCloser) Read(buffer []byte) (int, error) { return reader.reader.Read(buffer) }

func (reader *trackingReadCloser) Close() error {
	reader.closed = true
	return reader.closeErr
}

type errorReader struct{ err error }

func (reader errorReader) Read([]byte) (int, error) { return 0, reader.err }

type streamExecutor struct {
	operation DiscoveryOperation
	stream    io.ReadCloser
}

func (executor *streamExecutor) Observe(_ context.Context, operation DiscoveryOperation) (OperationObservation, error) {
	if operation == executor.operation {
		return OperationObservation{Status: OperationSucceeded, Output: executor.stream}, nil
	}
	return OperationObservation{Status: OperationUnavailable}, nil
}

func (reader *countingReader) Read(buffer []byte) (int, error) {
	if reader.remaining == 0 {
		return 0, io.EOF
	}
	if len(buffer) > reader.remaining {
		buffer = buffer[:reader.remaining]
	}
	for index := range buffer {
		buffer[index] = 'x'
	}
	reader.remaining -= len(buffer)
	reader.read += len(buffer)
	return len(buffer), nil
}

func assertFactValue(t *testing.T, facts []domain.DiscoveredFact, category, name, value string, valueType domain.FactValueType) {
	t.Helper()
	for _, fact := range facts {
		if fact.Category == category && fact.Name == name {
			if fact.Value != value || fact.ValueType != valueType {
				t.Fatalf("fact %s.%s = %+v", category, name, fact)
			}
			return
		}
	}
	t.Fatalf("fact %s.%s not found in %+v", category, name, facts)
}

func cloneRawResult(raw domain.RawDiscoveryResult) domain.RawDiscoveryResult {
	clone := raw
	clone.Observations = make([]domain.RawDiscoveryObservation, len(raw.Observations))
	for index, observation := range raw.Observations {
		clone.Observations[index] = observation
		clone.Observations[index].Payload = append([]byte(nil), observation.Payload...)
	}
	clone.CapabilityResults = make([]domain.DiscoveryCapabilityResult, len(raw.CapabilityResults))
	for index, result := range raw.CapabilityResults {
		clone.CapabilityResults[index] = result
		clone.CapabilityResults[index].Issues = append([]domain.DiscoveryIssue(nil), result.Issues...)
	}
	return clone
}
