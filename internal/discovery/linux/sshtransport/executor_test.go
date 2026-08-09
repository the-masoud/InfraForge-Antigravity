package sshtransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux"
)

type fakeRemote struct {
	stdout         []byte
	stderr         []byte
	err            error
	commands       []string
	closed         bool
	waitForContext bool
}

func (remote *fakeRemote) Run(ctx context.Context, command string, stdout, stderr io.Writer) error {
	remote.commands = append(remote.commands, command)
	_, _ = stdout.Write(remote.stdout)
	_, _ = stderr.Write(remote.stderr)
	if remote.waitForContext {
		<-ctx.Done()
		return ctx.Err()
	}
	return remote.err
}
func (remote *fakeRemote) Close() error { remote.closed = true; return nil }

func TestEveryOperationHasOneStaticMapping(t *testing.T) {
	want := []linux.DiscoveryOperation{
		linux.OperationReadOSRelease, linux.OperationReadKernelRelease, linux.OperationReadMachineArchitecture,
		linux.OperationReadHostname, linux.OperationReadOnlineCPUList, linux.OperationReadMemoryInformation,
		linux.OperationReadSystemdServiceUnitFiles, linux.OperationReadDpkgInstalledPackages,
	}
	if len(operationSpecs) != len(want) {
		t.Fatalf("mapping count=%d", len(operationSpecs))
	}
	for _, operation := range want {
		spec, ok := operationSpecs[operation]
		if !ok || spec.command == "" || strings.Contains(spec.command, "%") {
			t.Fatalf("operation %v mapping=%+v", operation, spec)
		}
	}
	if !strings.Contains(operationSpecs[linux.OperationReadSystemdServiceUnitFiles].command, "--no-legend") ||
		!strings.Contains(operationSpecs[linux.OperationReadSystemdServiceUnitFiles].command, "--type=service") {
		t.Fatal("systemd mapping is not full record-only service enumeration")
	}
}

func TestUnknownOperationNeverRuns(t *testing.T) {
	remote := &fakeRemote{}
	executor, _ := newExecutor(remote, time.Second)
	observation, err := executor.Observe(context.Background(), linux.DiscoveryOperation(255))
	if !errors.Is(err, ErrUnknownOperation) || observation.Status != "" || len(remote.commands) != 0 {
		t.Fatalf("observation=%+v err=%v commands=%v", observation, err, remote.commands)
	}
}

func TestObserveCompletesBeforeSuccessAndRejectsFailedValidOutput(t *testing.T) {
	remote := &fakeRemote{stdout: []byte("nginx.service enabled\n"), err: errors.New("remote command failed")}
	executor, _ := newExecutor(remote, time.Second)
	observation, err := executor.Observe(context.Background(), linux.OperationReadSystemdServiceUnitFiles)
	if observation.Status == linux.OperationSucceeded || !errors.Is(err, ErrTransport) {
		t.Fatalf("observation=%+v err=%v", observation, err)
	}
	if !executor.Terminal() {
		t.Fatal("transport failure was not terminal")
	}
}

func TestDpkgInstalledStateFilteringAndMalformedFailure(t *testing.T) {
	raw := "ii \tnginx\tamd64\t1:1.0-1\nrc \told\tamd64\t1\nun \tmissing\tamd64\t1\n"
	remote := &fakeRemote{stdout: []byte(raw), stderr: []byte("diagnostic must not enter output")}
	executor, _ := newExecutor(remote, time.Second)
	observation, err := executor.Observe(context.Background(), linux.OperationReadDpkgInstalledPackages)
	if err != nil || observation.Status != linux.OperationSucceeded {
		t.Fatalf("observation=%+v err=%v", observation, err)
	}
	payload, _ := io.ReadAll(observation.Output)
	_ = observation.Output.Close()
	if string(payload) != "nginx\tamd64\t1:1.0-1\n" || bytes.Contains(payload, []byte("diagnostic")) {
		t.Fatalf("payload=%q", payload)
	}

	remote = &fakeRemote{stdout: []byte("bad record\n")}
	executor, _ = newExecutor(remote, time.Second)
	observation, err = executor.Observe(context.Background(), linux.OperationReadDpkgInstalledPackages)
	if err != nil || observation.Status != linux.OperationMalformed {
		t.Fatalf("observation=%+v err=%v", observation, err)
	}
	for _, raw := range []string{"zz \tbad\tamd64\t1\n", "rc \t\tamd64\t1\n"} {
		remote = &fakeRemote{stdout: []byte(raw)}
		executor, _ = newExecutor(remote, time.Second)
		observation, err = executor.Observe(context.Background(), linux.OperationReadDpkgInstalledPackages)
		if err != nil || observation.Status != linux.OperationMalformed {
			t.Fatalf("raw=%q observation=%+v err=%v", raw, observation, err)
		}
	}
}

func TestBoundsTimeoutAndLifecycle(t *testing.T) {
	remote := &fakeRemote{stdout: bytes.Repeat([]byte{'x'}, int(MaxStdoutBytes)+1)}
	executor, _ := newExecutor(remote, time.Second)
	observation, _ := executor.Observe(context.Background(), linux.OperationReadHostname)
	if observation.Status != linux.OperationOutputLimit {
		t.Fatalf("stdout status=%s", observation.Status)
	}
	remote = &fakeRemote{stderr: bytes.Repeat([]byte{'x'}, int(MaxStderrBytes)+1)}
	executor, _ = newExecutor(remote, time.Second)
	observation, _ = executor.Observe(context.Background(), linux.OperationReadHostname)
	if observation.Status != linux.OperationOutputLimit {
		t.Fatalf("stderr status=%s", observation.Status)
	}
	remote = &fakeRemote{waitForContext: true}
	executor, _ = newExecutor(remote, time.Millisecond)
	observation, err := executor.Observe(context.Background(), linux.OperationReadHostname)
	if err != nil || observation.Status != linux.OperationTimedOut {
		t.Fatalf("timeout=%+v err=%v", observation, err)
	}
	if err := executor.Close(); err != nil || !remote.closed {
		t.Fatalf("close=%v closed=%v", err, remote.closed)
	}
}

func TestFixedSummaryIsDefensive(t *testing.T) {
	first := FixedOperationSummary()
	first[linux.OperationReadHostname] = "evil"
	second := FixedOperationSummary()
	if reflect.DeepEqual(first, second) || second[linux.OperationReadHostname] == "evil" {
		t.Fatal("mapping alias escaped")
	}
}
