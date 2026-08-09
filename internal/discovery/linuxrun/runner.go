// Package linuxrun coordinates one explicit Linux SSH discovery run. It has
// no persistence, scheduler, API, or background execution.
package linuxrun

import (
	"context"
	"errors"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux"
	"github.com/infraforge/infraforge/internal/discovery/linux/sshtransport"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
	"github.com/infraforge/infraforge/internal/inventory/dpkg"
	"github.com/infraforge/infraforge/internal/inventory/systemd"
)

type ConnectedExecutor interface {
	linux.OperationExecutor
	Close() error
	Terminal() bool
}

type ConnectFunc func(context.Context, sshtransport.Target) (ConnectedExecutor, error)

type Runner struct {
	connect ConnectFunc
	clock   func() time.Time
}

type Result struct {
	ServerID  int64
	Source    domain.DiscoverySource
	StartedAt time.Time
	Duration  time.Duration
	Connected bool
	System    domain.DiscoveryResult
	Services  inventory.Snapshot
	Packages  inventory.Snapshot
}

func New(connect ConnectFunc, clock func() time.Time) (*Runner, error) {
	if connect == nil {
		return nil, errors.New("Linux discovery connector is required")
	}
	if clock == nil {
		clock = time.Now
	}
	return &Runner{connect: connect, clock: clock}, nil
}

func (runner *Runner) Run(ctx context.Context, target sshtransport.Target) (Result, error) {
	started := runner.clock().UTC()
	if started.IsZero() {
		return Result{}, errors.New("Linux discovery clock returned zero time")
	}
	result := Result{ServerID: target.ServerID, Source: domain.DiscoverySourceLinuxSSH, StartedAt: started}
	executor, err := runner.connect(ctx, target)
	if err != nil {
		return result, err
	}
	result.Connected = true
	defer func() { _ = executor.Close() }()
	producer, err := inventory.NewProducer(domain.DiscoverySourceLinuxSSH)
	if err != nil {
		return result, err
	}
	fixedClock := func() time.Time { return started }
	provider, err := linux.NewProvider(domain.DiscoverySourceLinuxSSH, executor, linux.ProviderOptions{Clock: fixedClock})
	if err != nil {
		return result, err
	}
	request := domain.DiscoveryRequest{ServerID: target.ServerID, Source: domain.DiscoverySourceLinuxSSH,
		Capabilities: []domain.DiscoveryCapability{domain.DiscoveryCapabilitySystemInformation, domain.DiscoveryCapabilityHardwareInformation}, RequestedAt: started}
	result.System, err = provider.DiscoverFacts(ctx, request)
	if err != nil {
		return result, err
	}
	if executor.Terminal() || ctx.Err() != nil {
		result.Services = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityServices, producer, started, domain.DiscoveryStateUnavailable)
		result.Packages = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityInstalledPackages, producer, started, domain.DiscoveryStateUnavailable)
		return finish(result, runner.clock), ctx.Err()
	}
	serviceCollector, _ := systemd.NewCollector(executor, producer, systemd.Options{Clock: fixedClock})
	result.Services, err = serviceCollector.Collect(ctx, target.ServerID)
	if err != nil && (executor.Terminal() || ctx.Err() != nil) {
		result.Services = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityServices, producer, started, domain.DiscoveryStateFailed)
		result.Packages = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityInstalledPackages, producer, started, domain.DiscoveryStateUnavailable)
		return finish(result, runner.clock), ctx.Err()
	}
	if err != nil {
		result.Services = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityServices, producer, started, domain.DiscoveryStateFailed)
	}
	if executor.Terminal() {
		result.Packages = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityInstalledPackages, producer, started, domain.DiscoveryStateUnavailable)
		return finish(result, runner.clock), nil
	}
	packageCollector, _ := dpkg.NewCollector(executor, producer, dpkg.Options{Clock: fixedClock})
	result.Packages, err = packageCollector.Collect(ctx, target.ServerID)
	if err != nil {
		result.Packages = emptySnapshot(target.ServerID, domain.DiscoveryCapabilityInstalledPackages, producer, started, domain.DiscoveryStateFailed)
	}
	return finish(result, runner.clock), ctx.Err()
}

func emptySnapshot(serverID int64, scope domain.DiscoveryCapability, producer inventory.Producer, at time.Time, state domain.DiscoveryCapabilityState) inventory.Snapshot {
	snapshot, _ := inventory.NewSnapshot(serverID, scope, producer, at, state, nil)
	return snapshot
}

func finish(result Result, clock func() time.Time) Result {
	result.Duration = clock().UTC().Sub(result.StartedAt)
	if result.Duration < 0 {
		result.Duration = 0
	}
	return result
}
