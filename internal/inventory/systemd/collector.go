// Package systemd converts one trusted, complete systemd service unit-file
// enumeration into a bounded inventory snapshot. It executes no commands and
// contains no transport adapter.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
)

const (
	defaultOperationTimeout = 5 * time.Second
	MaxServiceRecords       = 2 * inventory.MaxSnapshotItems
)

var (
	ErrInvalidCollector = errors.New("invalid systemd inventory collector")
	ErrExecutor         = errors.New("systemd inventory executor failure")
	ErrContract         = errors.New("systemd inventory executor contract violation")
	ErrOutputLimit      = errors.New("systemd inventory output limit exceeded")
	ErrMalformed        = errors.New("malformed systemd inventory")
	ErrStreamClose      = errors.New("systemd inventory stream close failure")
)

type Clock func() time.Time

type Options struct {
	Clock             Clock
	OperationTimeout  time.Duration
	MaxOperationBytes int64
	MaxRecords        int
}

type Collector struct {
	executor          linux.OperationExecutor
	producer          inventory.Producer
	clock             Clock
	operationTimeout  time.Duration
	maxOperationBytes int64
	maxRecords        int
}

func NewCollector(executor linux.OperationExecutor, producer inventory.Producer, options Options) (*Collector, error) {
	if executor == nil {
		return nil, fmt.Errorf("%w: operation executor is required", ErrInvalidCollector)
	}
	validatedProducer, err := inventory.NewProducer(producer.Source())
	if err != nil || validatedProducer.Source() != producer.Source() {
		return nil, fmt.Errorf("%w: producer is invalid", ErrInvalidCollector)
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if options.OperationTimeout == 0 {
		options.OperationTimeout = defaultOperationTimeout
	}
	if options.OperationTimeout <= 0 || options.OperationTimeout > time.Minute {
		return nil, fmt.Errorf("%w: operation timeout must be positive and at most one minute", ErrInvalidCollector)
	}
	if options.MaxOperationBytes == 0 {
		options.MaxOperationBytes = linux.MaxOperationOutputBytes
	}
	if options.MaxOperationBytes < 1 || options.MaxOperationBytes > linux.MaxOperationOutputBytes {
		return nil, fmt.Errorf("%w: output limit must be between 1 and %d bytes",
			ErrInvalidCollector, linux.MaxOperationOutputBytes)
	}
	if options.MaxRecords == 0 {
		options.MaxRecords = MaxServiceRecords
	}
	if options.MaxRecords < 1 || options.MaxRecords > MaxServiceRecords {
		return nil, fmt.Errorf("%w: record limit must be between 1 and %d", ErrInvalidCollector, MaxServiceRecords)
	}
	return &Collector{executor: executor, producer: producer, clock: options.Clock,
		operationTimeout: options.OperationTimeout, maxOperationBytes: options.MaxOperationBytes,
		maxRecords: options.MaxRecords}, nil
}

func (collector *Collector) Scope() domain.DiscoveryCapability {
	return domain.DiscoveryCapabilityServices
}

// Collect invokes exactly one closed full-enumeration operation. Non-success
// operation statuses return an empty, non-authoritative snapshot and nil error.
// Contract, stream, parsing, and cancellation failures return no snapshot.
func (collector *Collector) Collect(ctx context.Context, serverID int64) (inventory.Snapshot, error) {
	if collector == nil || collector.executor == nil {
		return inventory.Snapshot{}, fmt.Errorf("%w: collector is not initialized", ErrInvalidCollector)
	}
	if serverID < 1 {
		return inventory.Snapshot{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidCollector)
	}
	if err := ctx.Err(); err != nil {
		return inventory.Snapshot{}, err
	}
	collectedAt := collector.clock().UTC()
	if collectedAt.IsZero() {
		return inventory.Snapshot{}, fmt.Errorf("%w: clock returned zero time", ErrInvalidCollector)
	}
	if err := ctx.Err(); err != nil {
		return inventory.Snapshot{}, err
	}
	operation := linux.OperationReadSystemdServiceUnitFiles
	if err := linux.ValidateDiscoveryOperation(operation); err != nil {
		return inventory.Snapshot{}, fmt.Errorf("%w: %w", ErrContract, err)
	}

	operationContext, cancel := context.WithTimeout(ctx, collector.operationTimeout)
	observation, observeErr := collector.executor.Observe(operationContext, operation)
	if parentErr := ctx.Err(); parentErr != nil {
		closeIgnoringError(observation.Output)
		cancel()
		return inventory.Snapshot{}, parentErr
	}
	if observeErr != nil {
		closeIgnoringError(observation.Output)
		cancel()
		if errors.Is(observeErr, context.DeadlineExceeded) {
			return inventory.Snapshot{}, fmt.Errorf("%w: %w", ErrExecutor, context.DeadlineExceeded)
		}
		return inventory.Snapshot{}, fmt.Errorf("%w", ErrExecutor)
	}
	if operationErr := operationContext.Err(); operationErr != nil {
		closeIgnoringError(observation.Output)
		cancel()
		if parentErr := ctx.Err(); parentErr != nil {
			return inventory.Snapshot{}, parentErr
		}
		return inventory.Snapshot{}, fmt.Errorf("%w: %w", ErrExecutor, operationErr)
	}
	if observation.Status != linux.OperationSucceeded {
		state, known := stateForStatus(observation.Status)
		closeIgnoringError(observation.Output)
		cancel()
		if !known {
			return inventory.Snapshot{}, fmt.Errorf("%w: unknown operation status", ErrContract)
		}
		return inventory.NewSnapshot(serverID, domain.DiscoveryCapabilityServices, collector.producer,
			collectedAt, state, nil)
	}
	if observation.Output == nil {
		cancel()
		return inventory.Snapshot{}, fmt.Errorf("%w: successful operation returned nil output", ErrContract)
	}

	payload, exceeded, readErr := readBounded(observation.Output, collector.maxOperationBytes)
	closeErr := observation.Output.Close()
	operationErr := operationContext.Err()
	cancel()
	if parentErr := ctx.Err(); parentErr != nil {
		return inventory.Snapshot{}, parentErr
	}
	if operationErr != nil {
		return inventory.Snapshot{}, fmt.Errorf("%w: %w", ErrExecutor, operationErr)
	}
	if readErr != nil {
		if errors.Is(readErr, context.DeadlineExceeded) {
			return inventory.Snapshot{}, fmt.Errorf("%w: %w", ErrExecutor, context.DeadlineExceeded)
		}
		return inventory.Snapshot{}, fmt.Errorf("%w: stream read failed", ErrExecutor)
	}
	if closeErr != nil {
		return inventory.Snapshot{}, ErrStreamClose
	}
	if exceeded {
		return inventory.Snapshot{}, ErrOutputLimit
	}
	items, err := parseServiceUnitFiles(ctx, payload, collector.maxRecords)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return inventory.Snapshot{}, err
	}
	snapshot, err := inventory.NewSnapshot(serverID, domain.DiscoveryCapabilityServices, collector.producer,
		collectedAt, domain.DiscoveryStateAvailable, items)
	if err != nil {
		return inventory.Snapshot{}, fmt.Errorf("%w: snapshot validation failed: %v", ErrMalformed, err)
	}
	return snapshot, nil
}

func stateForStatus(status linux.OperationStatus) (domain.DiscoveryCapabilityState, bool) {
	switch status {
	case linux.OperationDenied:
		return domain.DiscoveryStateDenied, true
	case linux.OperationUnavailable:
		return domain.DiscoveryStateUnavailable, true
	case linux.OperationMalformed, linux.OperationOutputLimit, linux.OperationTimedOut:
		return domain.DiscoveryStateFailed, true
	default:
		return "", false
	}
}

func readBounded(reader io.Reader, limit int64) ([]byte, bool, error) {
	payload, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(payload)) > limit {
		return nil, true, nil
	}
	return payload, false, nil
}

func closeIgnoringError(stream io.Closer) {
	if stream != nil {
		_ = stream.Close()
	}
}
