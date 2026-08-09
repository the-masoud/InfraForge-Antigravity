// Package sshtransport implements the closed Linux discovery operation set
// over one verified SSH client. It exposes no caller-controlled command API.
package sshtransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux"
	"golang.org/x/crypto/ssh"
)

const (
	MaxStdoutBytes = int64(1 << 20)
	MaxStderrBytes = int64(64 << 10)
	defaultTimeout = 10 * time.Second
)

var (
	ErrUnknownOperation   = errors.New("unsupported SSH discovery operation")
	ErrTransport          = errors.New("SSH discovery transport failure")
	ErrClosed             = errors.New("SSH discovery executor is closed")
	errStreamLimit        = errors.New("SSH discovery stream limit exceeded")
	errNormalizationLimit = errors.New("SSH discovery normalization limit exceeded")
)

type operationSpec struct {
	command   string
	normalize func([]byte) ([]byte, error)
}

var operationSpecs = map[linux.DiscoveryOperation]operationSpec{
	linux.OperationReadOSRelease:               {command: "LC_ALL=C cat /etc/os-release"},
	linux.OperationReadKernelRelease:           {command: "LC_ALL=C uname -r"},
	linux.OperationReadMachineArchitecture:     {command: "LC_ALL=C uname -m"},
	linux.OperationReadHostname:                {command: "LC_ALL=C hostname"},
	linux.OperationReadOnlineCPUList:           {command: "LC_ALL=C cat /sys/devices/system/cpu/online"},
	linux.OperationReadMemoryInformation:       {command: "LC_ALL=C cat /proc/meminfo"},
	linux.OperationReadSystemdServiceUnitFiles: {command: "LC_ALL=C SYSTEMD_COLORS=0 systemctl list-unit-files --type=service --no-legend --no-pager --plain"},
	linux.OperationReadDpkgInstalledPackages:   {command: "LC_ALL=C dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Architecture}\\t${Version}\\n'", normalize: normalizeDpkg},
}

type remoteClient interface {
	Run(context.Context, string, io.Writer, io.Writer) error
	Close() error
}

type Executor struct {
	client   remoteClient
	timeout  time.Duration
	mu       sync.Mutex
	closed   bool
	terminal bool
}

func NewConnected(client *ssh.Client, timeout time.Duration) (*Executor, error) {
	if client == nil {
		return nil, errors.New("connected SSH client is required")
	}
	return newExecutor(&sshRemoteClient{client: client}, timeout)
}

func newExecutor(client remoteClient, timeout time.Duration) (*Executor, error) {
	if client == nil {
		return nil, errors.New("remote client is required")
	}
	if timeout == 0 {
		timeout = defaultTimeout
	}
	if timeout <= 0 || timeout > time.Minute {
		return nil, errors.New("operation timeout must be positive and at most one minute")
	}
	return &Executor{client: client, timeout: timeout}, nil
}

func (executor *Executor) Observe(ctx context.Context, operation linux.DiscoveryOperation) (linux.OperationObservation, error) {
	if err := linux.ValidateDiscoveryOperation(operation); err != nil {
		return linux.OperationObservation{}, ErrUnknownOperation
	}
	spec, ok := operationSpecs[operation]
	if !ok {
		return linux.OperationObservation{}, ErrUnknownOperation
	}
	if err := ctx.Err(); err != nil {
		return linux.OperationObservation{}, err
	}
	executor.mu.Lock()
	closed := executor.closed
	terminal := executor.terminal
	executor.mu.Unlock()
	if closed {
		return linux.OperationObservation{}, ErrClosed
	}
	if terminal {
		return linux.OperationObservation{}, ErrTransport
	}

	opCtx, cancel := context.WithTimeout(ctx, executor.timeout)
	defer cancel()
	stdout := &boundedBuffer{limit: MaxStdoutBytes}
	stderr := &boundedBuffer{limit: MaxStderrBytes}
	err := executor.client.Run(opCtx, spec.command, stdout, stderr)
	if parentErr := ctx.Err(); parentErr != nil {
		return linux.OperationObservation{}, parentErr
	}
	if errors.Is(opCtx.Err(), context.DeadlineExceeded) {
		return linux.OperationObservation{Status: linux.OperationTimedOut}, nil
	}
	if stdout.exceeded || stderr.exceeded {
		return linux.OperationObservation{Status: linux.OperationOutputLimit}, nil
	}
	if err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			return linux.OperationObservation{Status: linux.OperationUnavailable}, nil
		}
		executor.mu.Lock()
		executor.terminal = true
		executor.mu.Unlock()
		return linux.OperationObservation{}, ErrTransport
	}
	output := append([]byte(nil), stdout.Bytes()...)
	if spec.normalize != nil {
		output, err = spec.normalize(output)
		if err != nil {
			if errors.Is(err, errNormalizationLimit) {
				return linux.OperationObservation{Status: linux.OperationOutputLimit}, nil
			}
			return linux.OperationObservation{Status: linux.OperationMalformed}, nil
		}
	}
	if int64(len(output)) > MaxStdoutBytes {
		return linux.OperationObservation{Status: linux.OperationOutputLimit}, nil
	}
	return linux.OperationObservation{Status: linux.OperationSucceeded, Output: io.NopCloser(bytes.NewReader(output))}, nil
}

func (executor *Executor) Terminal() bool {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	return executor.terminal || executor.closed
}

func (executor *Executor) Close() error {
	executor.mu.Lock()
	if executor.closed {
		executor.mu.Unlock()
		return nil
	}
	executor.closed = true
	executor.mu.Unlock()
	return executor.client.Close()
}

type boundedBuffer struct {
	bytes.Buffer
	limit    int64
	exceeded bool
}

func (buffer *boundedBuffer) Write(value []byte) (int, error) {
	original := len(value)
	remaining := buffer.limit - int64(buffer.Len())
	if remaining <= 0 {
		buffer.exceeded = true
		return 0, errStreamLimit
	}
	if int64(len(value)) > remaining {
		value = value[:remaining]
		buffer.exceeded = true
		written, _ := buffer.Buffer.Write(value)
		return written, errStreamLimit
	}
	_, _ = buffer.Buffer.Write(value)
	return original, nil
}

type sshRemoteClient struct{ client *ssh.Client }

func (client *sshRemoteClient) Run(ctx context.Context, command string, stdout, stderr io.Writer) error {
	session, err := client.client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdout, session.Stderr = stdout, stderr
	if err := session.Start(command); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = session.Close()
		<-done
		return ctx.Err()
	}
}

func (client *sshRemoteClient) Close() error { return client.client.Close() }

func normalizeDpkg(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	var normalized bytes.Buffer
	for _, line := range lines {
		if bytes.Count(line, []byte{'\t'}) != 3 {
			return nil, errors.New("malformed dpkg adapter record")
		}
		fields := bytes.Split(line, []byte{'\t'})
		if !validDpkgStatusAbbrev(fields[0]) {
			return nil, errors.New("malformed dpkg status")
		}
		for _, field := range fields {
			if bytes.ContainsAny(field, "\r\n\x00") {
				return nil, errors.New("unsafe dpkg adapter record")
			}
		}
		if len(fields[1]) == 0 || len(fields[2]) == 0 || len(fields[3]) == 0 {
			return nil, errors.New("empty dpkg field")
		}
		if string(fields[0]) != "ii " {
			continue
		}
		normalized.Write(fields[1])
		normalized.WriteByte('\t')
		normalized.Write(fields[2])
		normalized.WriteByte('\t')
		normalized.Write(fields[3])
		normalized.WriteByte('\n')
		if int64(normalized.Len()) > MaxStdoutBytes {
			return nil, errNormalizationLimit
		}
	}
	return normalized.Bytes(), nil
}

func validDpkgStatusAbbrev(status []byte) bool {
	if len(status) != 3 || !bytes.ContainsRune([]byte("uihrp"), rune(status[0])) ||
		!bytes.ContainsRune([]byte("ncHUFWti"), rune(status[1])) {
		return false
	}
	return status[2] == ' ' || status[2] == 'R'
}

func FixedOperationSummary() map[linux.DiscoveryOperation]string {
	result := make(map[linux.DiscoveryOperation]string, len(operationSpecs))
	for operation, spec := range operationSpecs {
		result[operation] = spec.command
	}
	return result
}
