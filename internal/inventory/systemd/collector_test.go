package systemd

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
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
)

type fakeExecutor struct {
	observation linux.OperationObservation
	err         error
	calls       []linux.DiscoveryOperation
	hook        func(context.Context)
}

func (executor *fakeExecutor) Observe(ctx context.Context, operation linux.DiscoveryOperation) (linux.OperationObservation, error) {
	executor.calls = append(executor.calls, operation)
	if executor.hook != nil {
		executor.hook(ctx)
	}
	return executor.observation, executor.err
}

type trackingStream struct {
	reader   io.Reader
	closed   bool
	closeErr error
}

func (stream *trackingStream) Read(buffer []byte) (int, error) { return stream.reader.Read(buffer) }
func (stream *trackingStream) Close() error {
	stream.closed = true
	return stream.closeErr
}

type terminalErrorReader struct {
	reader io.Reader
	err    error
}

func (reader *terminalErrorReader) Read(buffer []byte) (int, error) {
	count, err := reader.reader.Read(buffer)
	if err == io.EOF {
		return 0, reader.err
	}
	return count, err
}

func collectorFor(t *testing.T, executor linux.OperationExecutor, now time.Time, mutate func(*Options)) *Collector {
	t.Helper()
	producer, err := inventory.NewProducer(domain.DiscoverySourceLocalAgent)
	if err != nil {
		t.Fatal(err)
	}
	options := Options{Clock: func() time.Time { return now }, OperationTimeout: time.Second}
	if mutate != nil {
		mutate(&options)
	}
	collector, err := NewCollector(executor, producer, options)
	if err != nil {
		t.Fatal(err)
	}
	return collector
}

func successExecutor(payload []byte) (*fakeExecutor, *trackingStream) {
	stream := &trackingStream{reader: bytes.NewReader(payload)}
	return &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: stream}}, stream
}

func TestCollectorUsesOneClosedFullEnumerationOperationAndClock(t *testing.T) {
	base := time.Date(2026, 8, 10, 12, 0, 0, 123, time.FixedZone("offset", 3*60*60+30*60))
	executor, _ := successExecutor([]byte("nginx.service enabled enabled\n"))
	clockCalls := 0
	collector := collectorFor(t, executor, base, func(options *Options) {
		options.Clock = func() time.Time {
			clockCalls++
			return base.Add(time.Duration(clockCalls-1) * time.Hour)
		}
	})
	snapshot, err := collector.Collect(context.Background(), 77)
	if err != nil {
		t.Fatal(err)
	}
	if collector.Scope() != domain.DiscoveryCapabilityServices || snapshot.Scope() != domain.DiscoveryCapabilityServices {
		t.Fatalf("collector/snapshot scope = %s/%s", collector.Scope(), snapshot.Scope())
	}
	if !reflect.DeepEqual(executor.calls, []linux.DiscoveryOperation{linux.OperationReadSystemdServiceUnitFiles}) {
		t.Fatalf("operations = %v", executor.calls)
	}
	if clockCalls != 1 || !snapshot.CollectedAt().Equal(base) || snapshot.CollectedAt().Location() != time.UTC {
		t.Fatalf("clock calls=%d collected_at=%v", clockCalls, snapshot.CollectedAt())
	}
	if snapshot.ServerID() != 77 || snapshot.Producer().Source() != domain.DiscoverySourceLocalAgent {
		t.Fatalf("trusted bindings changed: server=%d producer=%s", snapshot.ServerID(), snapshot.Producer().Source())
	}
}

func TestCollectorConfigurationAndServerValidationExecuteNothing(t *testing.T) {
	executor := &fakeExecutor{}
	producer, err := inventory.NewProducer(domain.DiscoverySourceLocalAgent)
	if err != nil {
		t.Fatal(err)
	}
	invalidOptions := []Options{
		{OperationTimeout: -time.Second},
		{OperationTimeout: time.Minute + time.Nanosecond},
		{MaxOperationBytes: -1},
		{MaxOperationBytes: linux.MaxOperationOutputBytes + 1},
		{MaxRecords: -1},
		{MaxRecords: MaxServiceRecords + 1},
	}
	if _, err := NewCollector(nil, producer, Options{}); !errors.Is(err, ErrInvalidCollector) {
		t.Fatalf("nil executor error=%v", err)
	}
	if _, err := NewCollector(executor, inventory.Producer{}, Options{}); !errors.Is(err, ErrInvalidCollector) {
		t.Fatalf("zero producer error=%v", err)
	}
	for _, options := range invalidOptions {
		if _, err := NewCollector(executor, producer, options); !errors.Is(err, ErrInvalidCollector) {
			t.Fatalf("invalid options %+v error=%v", options, err)
		}
	}
	collector := collectorFor(t, executor, time.Unix(1, 0), nil)
	if _, err := collector.Collect(context.Background(), 0); !errors.Is(err, ErrInvalidCollector) {
		t.Fatalf("invalid server error=%v", err)
	}
	if len(executor.calls) != 0 {
		t.Fatalf("invalid input reached executor: %v", executor.calls)
	}
}

func TestSuccessfulZeroByteStreamIsTheOnlyAuthoritativeEmptyPath(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	executor, stream := successExecutor(nil)
	collector := collectorFor(t, executor, now, nil)
	snapshot, err := collector.Collect(context.Background(), 1)
	if err != nil || snapshot.State() != domain.DiscoveryStateAvailable || len(snapshot.Items()) != 0 || !stream.closed {
		t.Fatalf("zero-byte snapshot state=%s items=%d closed=%v err=%v",
			snapshot.State(), len(snapshot.Items()), stream.closed, err)
	}

	nilOutput := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded}}
	collector = collectorFor(t, nilOutput, now, nil)
	if snapshot, err = collector.Collect(context.Background(), 1); !errors.Is(err, ErrContract) || snapshot.State() != "" {
		t.Fatalf("nil output snapshot=%+v err=%v", snapshot, err)
	}

	errorStream := &trackingStream{reader: strings.NewReader("")}
	errorExecutor := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: errorStream},
		err: errors.New("transport failed")}
	collector = collectorFor(t, errorExecutor, now, nil)
	if snapshot, err = collector.Collect(context.Background(), 1); !errors.Is(err, ErrExecutor) || snapshot.State() != "" || !errorStream.closed {
		t.Fatalf("executor error snapshot=%+v closed=%v err=%v", snapshot, errorStream.closed, err)
	}
}

func TestNonSuccessStatusesReturnEmptyNonAuthoritativeSnapshotsWithoutParsing(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	tests := []struct {
		status linux.OperationStatus
		state  domain.DiscoveryCapabilityState
	}{
		{linux.OperationDenied, domain.DiscoveryStateDenied},
		{linux.OperationUnavailable, domain.DiscoveryStateUnavailable},
		{linux.OperationMalformed, domain.DiscoveryStateFailed},
		{linux.OperationOutputLimit, domain.DiscoveryStateFailed},
		{linux.OperationTimedOut, domain.DiscoveryStateFailed},
	}
	for _, test := range tests {
		t.Run(string(test.status), func(t *testing.T) {
			stream := &trackingStream{reader: strings.NewReader("this valid-looking.service enabled\n")}
			executor := &fakeExecutor{observation: linux.OperationObservation{Status: test.status, Output: stream}}
			collector := collectorFor(t, executor, now, nil)
			snapshot, err := collector.Collect(context.Background(), 1)
			if err != nil || snapshot.State() != test.state || len(snapshot.Items()) != 0 || !stream.closed {
				t.Fatalf("snapshot state=%s items=%d closed=%v err=%v",
					snapshot.State(), len(snapshot.Items()), stream.closed, err)
			}
			if _, err := inventory.Reconcile(nil, snapshot); !errors.Is(err, inventory.ErrIncompleteSnapshot) {
				t.Fatalf("non-authoritative snapshot reconciled: %v", err)
			}
		})
	}
}

func TestCollectorStreamSafetyAndBounds(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	tests := []struct {
		name    string
		stream  *trackingStream
		mutate  func(*Options)
		wantErr error
	}{
		{"partial read", &trackingStream{reader: &terminalErrorReader{reader: strings.NewReader("a.service enabled\n"), err: io.ErrUnexpectedEOF}}, nil, ErrExecutor},
		{"close", &trackingStream{reader: strings.NewReader("a.service enabled\n"), closeErr: errors.New("close")}, nil, ErrStreamClose},
		{"output limit", &trackingStream{reader: strings.NewReader("a.service enabled\n")}, func(options *Options) { options.MaxOperationBytes = 4 }, ErrOutputLimit},
		{"parser", &trackingStream{reader: strings.NewReader("not-a-record\n")}, nil, ErrMalformed},
		{"record limit", &trackingStream{reader: strings.NewReader("a.service enabled\nb.service enabled\n")}, func(options *Options) { options.MaxRecords = 1 }, ErrMalformed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			executor := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: test.stream}}
			collector := collectorFor(t, executor, now, test.mutate)
			snapshot, err := collector.Collect(context.Background(), 1)
			if !errors.Is(err, test.wantErr) || snapshot.State() != "" || !test.stream.closed {
				t.Fatalf("snapshot=%+v closed=%v err=%v want=%v", snapshot, test.stream.closed, err, test.wantErr)
			}
		})
	}
}

func TestCollectorExactOutputBoundAndNoTruncation(t *testing.T) {
	payload := []byte("a.service enabled\n")
	executor, _ := successExecutor(payload)
	collector := collectorFor(t, executor, time.Unix(10, 0), func(options *Options) {
		options.MaxOperationBytes = int64(len(payload))
	})
	if snapshot, err := collector.Collect(context.Background(), 1); err != nil || len(snapshot.Items()) != 1 {
		t.Fatalf("exact bound snapshot=%+v err=%v", snapshot, err)
	}
	executor, _ = successExecutor(payload)
	collector = collectorFor(t, executor, time.Unix(10, 0), func(options *Options) {
		options.MaxOperationBytes = int64(len(payload) - 1)
	})
	if snapshot, err := collector.Collect(context.Background(), 1); !errors.Is(err, ErrOutputLimit) || len(snapshot.Items()) != 0 {
		t.Fatalf("limit+1 snapshot=%+v err=%v", snapshot, err)
	}
}

func TestCollectorCancellationAndDeadlinePrecedence(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	executor, _ := successExecutor(nil)
	collector := collectorFor(t, executor, now, nil)
	if _, err := collector.Collect(ctx, 1); !errors.Is(err, context.Canceled) || len(executor.calls) != 0 {
		t.Fatalf("pre-cancel error=%v calls=%v", err, executor.calls)
	}

	deadlineCtx, deadlineCancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer deadlineCancel()
	executor, _ = successExecutor(nil)
	collector = collectorFor(t, executor, now, nil)
	if _, err := collector.Collect(deadlineCtx, 1); !errors.Is(err, context.DeadlineExceeded) || len(executor.calls) != 0 {
		t.Fatalf("deadline error=%v calls=%v", err, executor.calls)
	}

	ctx, cancel = context.WithCancel(context.Background())
	stream := &cancelAtEOFStream{reader: strings.NewReader("a.service enabled\n"), cancel: cancel}
	executor = &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: stream}}
	collector = collectorFor(t, executor, now, nil)
	if snapshot, err := collector.Collect(ctx, 1); !errors.Is(err, context.Canceled) || snapshot.State() != "" || !stream.closed {
		t.Fatalf("post-read cancellation snapshot=%+v closed=%v err=%v", snapshot, stream.closed, err)
	}
}

func TestCollectorOperationTimeoutCannotReturnAvailable(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	stream := &trackingStream{reader: strings.NewReader("a.service enabled\n")}
	executor := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: stream},
		hook: func(ctx context.Context) { <-ctx.Done() }}
	collector := collectorFor(t, executor, now, func(options *Options) { options.OperationTimeout = time.Millisecond })
	snapshot, err := collector.Collect(context.Background(), 1)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrExecutor) || snapshot.State() != "" || !stream.closed {
		t.Fatalf("timeout snapshot=%+v closed=%v err=%v", snapshot, stream.closed, err)
	}
}

type cancelAtEOFStream struct {
	reader io.Reader
	cancel context.CancelFunc
	closed bool
}

func (stream *cancelAtEOFStream) Read(buffer []byte) (int, error) {
	count, err := stream.reader.Read(buffer)
	if err == io.EOF {
		stream.cancel()
	}
	return count, err
}
func (stream *cancelAtEOFStream) Close() error { stream.closed = true; return nil }

func TestCollectorDeterminismOwnershipAndReconciliation(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	firstPayload := []byte("c.service enabled\na.service enabled\nb.service enabled\n")
	executor, _ := successExecutor(firstPayload)
	collector := collectorFor(t, executor, now, nil)
	previous, err := collector.Collect(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	firstPayload[0] = 'X'
	if !reflect.DeepEqual(itemView(previous.Items()), []string{
		"a.service|unit_file_state=enabled", "b.service|unit_file_state=enabled", "c.service|unit_file_state=enabled"}) {
		t.Fatal("snapshot aliases executor buffer or is unordered")
	}

	executor, _ = successExecutor([]byte("d.service enabled\nc.service enabled\na.service enabled\n"))
	collector = collectorFor(t, executor, now.Add(time.Second), nil)
	next, err := collector.Collect(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	result, err := inventory.Reconcile(&previous, next)
	if err != nil || !reflect.DeepEqual(itemView(result.Added()), []string{"d.service|unit_file_state=enabled"}) ||
		!reflect.DeepEqual(itemView(result.Removed()), []string{"b.service|unit_file_state=enabled"}) ||
		!reflect.DeepEqual(itemView(result.Unchanged()), []string{
			"a.service|unit_file_state=enabled", "c.service|unit_file_state=enabled"}) {
		t.Fatalf("reconciliation added=%v removed=%v unchanged=%v err=%v",
			itemView(result.Added()), itemView(result.Removed()), itemView(result.Unchanged()), err)
	}

	executor, _ = successExecutor([]byte("nginx.service enabled\n"))
	collector = collectorFor(t, executor, now, nil)
	enabled, _ := collector.Collect(context.Background(), 5)
	executor, _ = successExecutor([]byte("nginx.service disabled\n"))
	collector = collectorFor(t, executor, now.Add(time.Second), nil)
	disabled, _ := collector.Collect(context.Background(), 5)
	update, err := inventory.Reconcile(&enabled, disabled)
	if err != nil || len(update.Updated()) != 1 || len(update.Removed()) != 0 {
		t.Fatalf("configuration update=%v err=%v", update.Updated(), err)
	}
}
