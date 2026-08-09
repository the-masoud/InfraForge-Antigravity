package dpkg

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
func (stream *trackingStream) Close() error                    { stream.closed = true; return stream.closeErr }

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

func TestCollectorUsesOneClosedOperationTrustedBindingsAndClock(t *testing.T) {
	base := time.Date(2026, 8, 10, 12, 0, 0, 123, time.FixedZone("offset", 3*60*60+30*60))
	executor, stream := successExecutor([]byte("nginx\tamd64\t1\n"))
	clockCalls := 0
	collector := collectorFor(t, executor, base, func(options *Options) {
		options.Clock = func() time.Time { clockCalls++; return base }
	})
	snapshot, err := collector.Collect(context.Background(), 77)
	if err != nil {
		t.Fatal(err)
	}
	if collector.Scope() != domain.DiscoveryCapabilityInstalledPackages || snapshot.Scope() != domain.DiscoveryCapabilityInstalledPackages {
		t.Fatalf("scope=%s/%s", collector.Scope(), snapshot.Scope())
	}
	if !reflect.DeepEqual(executor.calls, []linux.DiscoveryOperation{linux.OperationReadDpkgInstalledPackages}) || !stream.closed {
		t.Fatalf("calls=%v closed=%v", executor.calls, stream.closed)
	}
	if clockCalls != 1 || snapshot.CollectedAt().Location() != time.UTC || !snapshot.CollectedAt().Equal(base) {
		t.Fatalf("clock=%d time=%v", clockCalls, snapshot.CollectedAt())
	}
	if snapshot.ServerID() != 77 || snapshot.Producer().Source() != domain.DiscoverySourceLocalAgent {
		t.Fatalf("bindings server=%d source=%s", snapshot.ServerID(), snapshot.Producer().Source())
	}
}

func TestCollectorInvalidConfigurationAndInputExecuteNothing(t *testing.T) {
	executor := &fakeExecutor{}
	producer, _ := inventory.NewProducer(domain.DiscoverySourceLocalAgent)
	if _, err := NewCollector(nil, producer, Options{}); !errors.Is(err, ErrInvalidCollector) {
		t.Fatalf("nil executor=%v", err)
	}
	if _, err := NewCollector(executor, inventory.Producer{}, Options{}); !errors.Is(err, ErrInvalidCollector) {
		t.Fatalf("producer=%v", err)
	}
	for _, options := range []Options{
		{OperationTimeout: -1}, {OperationTimeout: time.Minute + 1},
		{MaxOperationBytes: -1}, {MaxOperationBytes: linux.MaxOperationOutputBytes + 1},
		{MaxRecords: -1}, {MaxRecords: MaxPackageRecords + 1},
	} {
		if _, err := NewCollector(executor, producer, options); !errors.Is(err, ErrInvalidCollector) {
			t.Fatalf("options=%+v err=%v", options, err)
		}
	}
	collector := collectorFor(t, executor, time.Unix(1, 0), nil)
	if _, err := collector.Collect(context.Background(), 0); !errors.Is(err, ErrInvalidCollector) {
		t.Fatalf("server=%v", err)
	}
	if len(executor.calls) != 0 {
		t.Fatalf("calls=%v", executor.calls)
	}
}

func TestAuthoritativeEmptyNilOutputAndExecutorError(t *testing.T) {
	now := time.Unix(10, 0)
	executor, stream := successExecutor(nil)
	snapshot, err := collectorFor(t, executor, now, nil).Collect(context.Background(), 1)
	if err != nil || snapshot.State() != domain.DiscoveryStateAvailable || len(snapshot.Items()) != 0 || !stream.closed {
		t.Fatalf("empty state=%s items=%d close=%v err=%v", snapshot.State(), len(snapshot.Items()), stream.closed, err)
	}
	nilOutput := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded}}
	if snapshot, err = collectorFor(t, nilOutput, now, nil).Collect(context.Background(), 1); !errors.Is(err, ErrContract) || snapshot.State() != "" {
		t.Fatalf("nil output snapshot=%+v err=%v", snapshot, err)
	}
	errorStream := &trackingStream{reader: strings.NewReader("nginx\tamd64\t1\n")}
	errorExecutor := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: errorStream}, err: errors.New("secret transport detail")}
	if snapshot, err = collectorFor(t, errorExecutor, now, nil).Collect(context.Background(), 1); !errors.Is(err, ErrExecutor) || snapshot.State() != "" || !errorStream.closed || strings.Contains(err.Error(), "secret") {
		t.Fatalf("executor snapshot=%+v closed=%v err=%v", snapshot, errorStream.closed, err)
	}
}

func TestNonSuccessOutputIsClosedNeverParsedAndCannotRemove(t *testing.T) {
	now := time.Unix(10, 0)
	for _, test := range []struct {
		status linux.OperationStatus
		state  domain.DiscoveryCapabilityState
	}{
		{linux.OperationDenied, domain.DiscoveryStateDenied}, {linux.OperationUnavailable, domain.DiscoveryStateUnavailable},
		{linux.OperationMalformed, domain.DiscoveryStateFailed}, {linux.OperationOutputLimit, domain.DiscoveryStateFailed},
		{linux.OperationTimedOut, domain.DiscoveryStateFailed},
	} {
		t.Run(string(test.status), func(t *testing.T) {
			stream := &trackingStream{reader: strings.NewReader("malformed but ignored")}
			executor := &fakeExecutor{observation: linux.OperationObservation{Status: test.status, Output: stream}}
			snapshot, err := collectorFor(t, executor, now, nil).Collect(context.Background(), 1)
			if err != nil || snapshot.State() != test.state || len(snapshot.Items()) != 0 || !stream.closed {
				t.Fatalf("snapshot=%+v close=%v err=%v", snapshot, stream.closed, err)
			}
			if _, err := inventory.Reconcile(nil, snapshot); !errors.Is(err, inventory.ErrIncompleteSnapshot) {
				t.Fatalf("reconcile=%v", err)
			}
		})
	}
}

func TestCollectorStreamSafetyBoundsAndCancellation(t *testing.T) {
	now := time.Unix(10, 0)
	tests := []struct {
		name   string
		stream *trackingStream
		mutate func(*Options)
		want   error
	}{
		{"partial", &trackingStream{reader: &terminalErrorReader{reader: strings.NewReader("nginx\tamd64\t1\n"), err: io.ErrUnexpectedEOF}}, nil, ErrExecutor},
		{"close", &trackingStream{reader: strings.NewReader("nginx\tamd64\t1\n"), closeErr: errors.New("close")}, nil, ErrStreamClose},
		{"bytes", &trackingStream{reader: strings.NewReader("nginx\tamd64\t1\n")}, func(o *Options) { o.MaxOperationBytes = 4 }, ErrOutputLimit},
		{"parse", &trackingStream{reader: strings.NewReader("bad")}, nil, ErrMalformed},
		{"records", &trackingStream{reader: strings.NewReader("nginx\tamd64\t1\ncurl\tamd64\t1\n")}, func(o *Options) { o.MaxRecords = 1 }, ErrMalformed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			executor := &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: test.stream}}
			snapshot, err := collectorFor(t, executor, now, test.mutate).Collect(context.Background(), 1)
			if !errors.Is(err, test.want) || snapshot.State() != "" || !test.stream.closed {
				t.Fatalf("snapshot=%+v close=%v err=%v", snapshot, test.stream.closed, err)
			}
		})
	}
	payload := []byte("nginx\tamd64\t1\n")
	executor, _ := successExecutor(payload)
	if _, err := collectorFor(t, executor, now, func(o *Options) { o.MaxOperationBytes = int64(len(payload)) }).Collect(context.Background(), 1); err != nil {
		t.Fatalf("exact bound=%v", err)
	}
	executor, _ = successExecutor(payload)
	if _, err := collectorFor(t, executor, now, func(o *Options) { o.MaxOperationBytes = int64(len(payload) - 1) }).Collect(context.Background(), 1); !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("limit+1=%v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	executor, _ = successExecutor(payload)
	if _, err := collectorFor(t, executor, now, nil).Collect(ctx, 1); !errors.Is(err, context.Canceled) || len(executor.calls) != 0 {
		t.Fatalf("cancel=%v calls=%v", err, executor.calls)
	}
	deadline, stop := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer stop()
	executor, _ = successExecutor(payload)
	if _, err := collectorFor(t, executor, now, nil).Collect(deadline, 1); !errors.Is(err, context.DeadlineExceeded) || len(executor.calls) != 0 {
		t.Fatalf("deadline=%v calls=%v", err, executor.calls)
	}

	ctx, cancel = context.WithCancel(context.Background())
	cancelStream := &cancelAtEOFStream{reader: strings.NewReader(string(payload)), cancel: cancel}
	executor = &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: cancelStream}}
	if snapshot, err := collectorFor(t, executor, now, nil).Collect(ctx, 1); !errors.Is(err, context.Canceled) || snapshot.State() != "" || !cancelStream.closed {
		t.Fatalf("post-read cancellation snapshot=%+v closed=%v err=%v", snapshot, cancelStream.closed, err)
	}

	timeoutStream := &trackingStream{reader: strings.NewReader(string(payload))}
	executor = &fakeExecutor{observation: linux.OperationObservation{Status: linux.OperationSucceeded, Output: timeoutStream}, hook: func(ctx context.Context) { <-ctx.Done() }}
	snapshot, err := collectorFor(t, executor, now, func(options *Options) { options.OperationTimeout = time.Millisecond }).Collect(context.Background(), 1)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrExecutor) || snapshot.State() != "" || !timeoutStream.closed {
		t.Fatalf("timeout snapshot=%+v closed=%v err=%v", snapshot, timeoutStream.closed, err)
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

func TestCollectorDeterminismOwnershipMultiarchAndReconciliation(t *testing.T) {
	now := time.Unix(10, 0)
	firstPayload := []byte("nginx\tamd64\t1\ncurl\tamd64\t1\nlibc6\tamd64\t1\nlibc6\ti386\t1\n")
	executor, _ := successExecutor(firstPayload)
	previous, err := collectorFor(t, executor, now, nil).Collect(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	firstPayload[0] = 'X'
	if got := itemView(previous.Items()); got[0] != "curl:amd64|architecture=amd64,package_name=curl,version=1" {
		t.Fatalf("unordered or aliased=%v", got)
	}

	executor, _ = successExecutor([]byte("jq\tamd64\t1\nlibc6\tamd64\t1\nnginx\tamd64\t2\n"))
	next, err := collectorFor(t, executor, now.Add(time.Second), nil).Collect(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	result, err := inventory.Reconcile(&previous, next)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(itemIDs(result.Added()), []string{"jq:amd64"}) ||
		!reflect.DeepEqual(itemIDs(result.Removed()), []string{"curl:amd64", "libc6:i386"}) ||
		!reflect.DeepEqual(itemIDs(result.Unchanged()), []string{"libc6:amd64"}) || len(result.Updated()) != 1 || result.Updated()[0].After().Identity() != "nginx:amd64" {
		t.Fatalf("added=%v removed=%v unchanged=%v updated=%v", itemIDs(result.Added()), itemIDs(result.Removed()), itemIDs(result.Unchanged()), result.Updated())
	}

	executor, _ = successExecutor([]byte("foo\tamd64\t1\n"))
	amd64, _ := collectorFor(t, executor, now, nil).Collect(context.Background(), 5)
	executor, _ = successExecutor([]byte("foo\tarm64\t1\n"))
	arm64, _ := collectorFor(t, executor, now.Add(time.Second), nil).Collect(context.Background(), 5)
	architectureChange, err := inventory.Reconcile(&amd64, arm64)
	if err != nil || !reflect.DeepEqual(itemIDs(architectureChange.Added()), []string{"foo:arm64"}) || !reflect.DeepEqual(itemIDs(architectureChange.Removed()), []string{"foo:amd64"}) || len(architectureChange.Updated()) != 0 {
		t.Fatalf("architecture change=%+v err=%v", architectureChange, err)
	}
}

func itemIDs(items []inventory.Item) []string {
	result := make([]string, len(items))
	for i, item := range items {
		result[i] = item.Identity()
	}
	return result
}
