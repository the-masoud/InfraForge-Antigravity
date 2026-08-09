package linuxrun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux"
	"github.com/infraforge/infraforge/internal/discovery/linux/sshtransport"
)

type fakeExecutor struct {
	outputs       map[linux.DiscoveryOperation]string
	calls         []linux.DiscoveryOperation
	closed        bool
	terminal      bool
	failOperation linux.DiscoveryOperation
}

func (executor *fakeExecutor) Observe(_ context.Context, operation linux.DiscoveryOperation) (linux.OperationObservation, error) {
	if executor.terminal {
		return linux.OperationObservation{}, errors.New("transport")
	}
	executor.calls = append(executor.calls, operation)
	if operation == executor.failOperation {
		executor.terminal = true
		return linux.OperationObservation{}, errors.New("transport")
	}
	return linux.OperationObservation{Status: linux.OperationSucceeded, Output: io.NopCloser(bytes.NewBufferString(executor.outputs[operation]))}, nil
}

func TestCapabilityFailureDoesNotBecomeEmptyAuthority(t *testing.T) {
	executor := &fakeExecutor{outputs: map[linux.DiscoveryOperation]string{
		linux.OperationReadOSRelease: "ID=ubuntu\n", linux.OperationReadKernelRelease: "6.8\n",
		linux.OperationReadMachineArchitecture: "x86_64\n", linux.OperationReadHostname: "host\n",
		linux.OperationReadOnlineCPUList: "0\n", linux.OperationReadMemoryInformation: "MemTotal: 1 kB\n",
		linux.OperationReadSystemdServiceUnitFiles: "malformed", linux.OperationReadDpkgInstalledPackages: "nginx\tamd64\t1\n",
	}}
	runner, _ := New(func(context.Context, sshtransport.Target) (ConnectedExecutor, error) { return executor, nil }, func() time.Time { return time.Unix(10, 0) })
	result, err := runner.Run(context.Background(), sshtransport.Target{ServerID: 1})
	if err != nil || result.Services.State() != "failed" || result.Packages.State() != "available" {
		t.Fatalf("services=%s packages=%s err=%v", result.Services.State(), result.Packages.State(), err)
	}
}

func TestTerminalFailureStopsLaterOperations(t *testing.T) {
	executor := &fakeExecutor{outputs: map[linux.DiscoveryOperation]string{}, failOperation: linux.OperationReadOSRelease}
	runner, _ := New(func(context.Context, sshtransport.Target) (ConnectedExecutor, error) { return executor, nil }, func() time.Time { return time.Unix(10, 0) })
	result, err := runner.Run(context.Background(), sshtransport.Target{ServerID: 1})
	if err != nil || len(executor.calls) != 1 || result.Services.State() != "unavailable" || result.Packages.State() != "unavailable" {
		t.Fatalf("calls=%v services=%s packages=%s err=%v", executor.calls, result.Services.State(), result.Packages.State(), err)
	}
}
func (executor *fakeExecutor) Close() error   { executor.closed = true; return nil }
func (executor *fakeExecutor) Terminal() bool { return executor.terminal }

func TestRunUsesOneExecutorAllExistingComponentsAndTrustedBindings(t *testing.T) {
	executor := &fakeExecutor{outputs: map[linux.DiscoveryOperation]string{
		linux.OperationReadOSRelease:     "ID=ubuntu\nNAME=Ubuntu\n",
		linux.OperationReadKernelRelease: "6.8.0\n", linux.OperationReadMachineArchitecture: "x86_64\n",
		linux.OperationReadHostname: "test-host\n", linux.OperationReadOnlineCPUList: "0-3\n",
		linux.OperationReadMemoryInformation:       "MemTotal: 1024 kB\n",
		linux.OperationReadSystemdServiceUnitFiles: "nginx.service enabled enabled\n",
		linux.OperationReadDpkgInstalledPackages:   "nginx\tamd64\t1.0-1\n",
	}}
	now := time.Unix(100, 0).UTC()
	runner, _ := New(func(context.Context, sshtransport.Target) (ConnectedExecutor, error) { return executor, nil }, func() time.Time { now = now.Add(time.Second); return now })
	result, err := runner.Run(context.Background(), sshtransport.Target{ServerID: 9})
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := []linux.DiscoveryOperation{
		linux.OperationReadOSRelease, linux.OperationReadKernelRelease, linux.OperationReadMachineArchitecture,
		linux.OperationReadHostname, linux.OperationReadOnlineCPUList, linux.OperationReadMemoryInformation,
		linux.OperationReadSystemdServiceUnitFiles, linux.OperationReadDpkgInstalledPackages,
	}
	if !reflect.DeepEqual(executor.calls, wantCalls) || !executor.closed {
		t.Fatalf("calls=%v closed=%v", executor.calls, executor.closed)
	}
	if result.ServerID != 9 || result.System.ServerID != 9 || result.Services.ServerID() != 9 || result.Packages.ServerID() != 9 ||
		len(result.Services.Items()) != 1 || len(result.Packages.Items()) != 1 {
		t.Fatalf("result=%+v", result)
	}
}
