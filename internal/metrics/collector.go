package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	storagepolicy "github.com/infraforge/infraforge/internal/observability"
	"github.com/infraforge/infraforge/internal/policy"
)

type repository interface {
	ListServers(context.Context) ([]domain.Server, error)
	GetServerSecret(context.Context, int64) (domain.ServerSecret, error)
	InsertMetricSample(context.Context, domain.MetricSample) error
	AcquireSchedulerLease(context.Context, string, string, time.Duration) (bool, error)
}

type sshCollector interface {
	CollectStatus(context.Context, domain.ServerSecret) (domain.ServerStatus, error)
	ListServices(context.Context, domain.ServerSecret, string, string, string) ([]domain.ServiceStatus, error)
}

type Collector struct {
	store    repository
	ssh      sshCollector
	log      *slog.Logger
	interval time.Duration
	owner    string
	cancel   context.CancelFunc
	wait     sync.WaitGroup
}

func New(repository repository, ssh sshCollector, logger *slog.Logger, interval time.Duration) *Collector {
	return &Collector{
		store: repository, ssh: ssh, log: logger, interval: interval,
		owner: fmt.Sprintf("metrics-%d", time.Now().UTC().UnixNano()),
	}
}

func (c *Collector) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel
	c.wait.Add(1)
	go c.loop(ctx)
}

func (c *Collector) Stop(ctx context.Context) error {
	if c.cancel != nil {
		c.cancel()
	}
	done := make(chan struct{})
	go func() { c.wait.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Collector) loop(ctx context.Context) {
	defer c.wait.Done()
	c.collect(ctx)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collect(ctx)
		}
	}
}

func (c *Collector) collect(ctx context.Context) {
	leaseDuration := c.interval
	if leaseDuration < 30*time.Second {
		leaseDuration = 30 * time.Second
	}
	leased, err := c.store.AcquireSchedulerLease(ctx, "metrics_collector", c.owner, leaseDuration)
	if err != nil {
		c.log.Error("metrics collector lease failed", "error", err)
		return
	}
	if !leased {
		return
	}
	servers, err := c.store.ListServers(ctx)
	if err != nil {
		c.log.Error("list servers for metrics failed", "error", err)
		return
	}
	semaphore := make(chan struct{}, 4)
	var cycle sync.WaitGroup
	for _, server := range servers {
		if !server.Enabled {
			continue
		}
		server := server
		cycle.Add(1)
		go func() {
			defer cycle.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				return
			}
			c.collectServer(ctx, server)
		}()
	}
	cycle.Wait()
}

func (c *Collector) collectServer(parent context.Context, item domain.Server) {
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	server, err := c.store.GetServerSecret(ctx, item.ID)
	if err != nil {
		c.log.Warn("load server for metrics failed", "server_id", item.ID, "error", err)
		return
	}
	resolved, err := policy.ResolveAllowedTarget(ctx, server.Host, nil)
	if err != nil {
		c.log.Warn("metrics target denied", "server_id", item.ID, "error", err)
		return
	}
	server.Host = resolved.String()
	status, err := c.ssh.CollectStatus(ctx, server)
	if err != nil {
		c.log.Warn("collect server metrics failed", "server_id", item.ID, "error", err)
		return
	}
	failed, err := c.ssh.ListServices(ctx, server, "", "failed", "")
	if err != nil {
		c.log.Warn("collect failed-service metric failed", "server_id", item.ID, "error", err)
		return
	}
	sample := SampleFromStatus(item.ID, status, len(failed))
	if err := c.store.InsertMetricSample(ctx, sample); err != nil {
		c.log.Error("store metric sample failed", "server_id", item.ID, "error", err)
	}
}

func SampleFromStatus(serverID int64, status domain.ServerStatus, failedServices int) domain.MetricSample {
	filesystems := storagepolicy.FilterRealFilesystems(status.Filesystems)
	diskUsage := 0.0
	for _, filesystem := range filesystems {
		if filesystem.UsedPercent > diskUsage {
			diskUsage = filesystem.UsedPercent
		}
	}
	var networkRX, networkTX uint64
	for _, network := range status.NetworkInterfaces {
		networkRX = saturatingAdd(networkRX, network.RXBytes)
		networkTX = saturatingAdd(networkTX, network.TXBytes)
	}
	timestamp := status.CollectedAt
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	return domain.MetricSample{
		ServerID: serverID, Timestamp: timestamp, CPUUsage: status.CPU.UsedPercent,
		MemoryUsed: status.Memory.UsedBytes, MemoryTotal: status.Memory.TotalBytes,
		SwapUsed: status.Swap.UsedBytes, Load1M: status.Load.OneMinute,
		Load5M: status.Load.FiveMinutes, Load15M: status.Load.FifteenMinutes,
		DiskUsage: diskUsage, NetworkRX: networkRX, NetworkTX: networkTX,
		FailedServices: failedServices, LatencyMS: status.LatencyMS,
	}
}

func saturatingAdd(left, right uint64) uint64 {
	if math.MaxUint64-left < right {
		return math.MaxUint64
	}
	return left + right
}
