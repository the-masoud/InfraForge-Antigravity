package metrics

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestSampleFromStatus(t *testing.T) {
	status := domain.ServerStatus{
		CollectedAt: time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC), LatencyMS: 23,
		CPU:    domain.CPUStatus{UsedPercent: 17.5},
		Memory: domain.MemoryStatus{UsedBytes: 3000, TotalBytes: 8000, AvailableBytes: 5000},
		Swap:   domain.MemoryUsage{UsedBytes: 200},
		Load:   domain.LoadAverage{OneMinute: .4, FiveMinutes: .3, FifteenMinutes: .2},
		Filesystems: []domain.FilesystemUsage{
			{Filesystem: "/dev/loop0", Type: "squashfs", UsedPercent: 100},
			{Filesystem: "/dev/sda1", Type: "ext4", UsedPercent: 42},
			{Filesystem: "/dev/mapper/root", Type: "xfs", UsedPercent: 61},
		},
		NetworkInterfaces: []domain.NetworkInterface{
			{Name: "eth0", RXBytes: 100, TXBytes: 200},
			{Name: "eth1", RXBytes: 300, TXBytes: 400},
		},
	}
	sample := SampleFromStatus(9, status, 2)
	if sample.ServerID != 9 || sample.CPUUsage != 17.5 || sample.MemoryUsed != 3000 ||
		sample.DiskUsage != 61 || sample.NetworkRX != 400 || sample.NetworkTX != 600 ||
		sample.FailedServices != 2 || sample.LatencyMS != 23 {
		t.Fatalf("metric sample = %+v", sample)
	}
}

type fakeRepository struct {
	servers []domain.Server
	samples []domain.MetricSample
}

func (f *fakeRepository) ListServers(context.Context) ([]domain.Server, error) { return f.servers, nil }
func (f *fakeRepository) GetServerSecret(_ context.Context, id int64) (domain.ServerSecret, error) {
	for _, server := range f.servers {
		if server.ID == id {
			return domain.ServerSecret{Server: server}, nil
		}
	}
	return domain.ServerSecret{}, context.Canceled
}
func (f *fakeRepository) InsertMetricSample(_ context.Context, sample domain.MetricSample) error {
	f.samples = append(f.samples, sample)
	return nil
}
func (f *fakeRepository) AcquireSchedulerLease(context.Context, string, string, time.Duration) (bool, error) {
	return true, nil
}

type fakeSSH struct{}

func (fakeSSH) CollectStatus(context.Context, domain.ServerSecret) (domain.ServerStatus, error) {
	return domain.ServerStatus{
		CollectedAt: time.Now().UTC(), CPU: domain.CPUStatus{UsedPercent: 5},
		Filesystems: []domain.FilesystemUsage{{Filesystem: "/dev/sda1", Type: "ext4", UsedPercent: 20}},
	}, nil
}
func (fakeSSH) ListServices(context.Context, domain.ServerSecret, string, string, string) ([]domain.ServiceStatus, error) {
	return []domain.ServiceStatus{{ActiveState: "failed"}}, nil
}

func TestCollectorVisitsEnabledServersOnly(t *testing.T) {
	repository := &fakeRepository{servers: []domain.Server{
		{ID: 1, Name: "enabled", Host: "127.0.0.1", Enabled: true},
		{ID: 2, Name: "disabled", Host: "127.0.0.1", Enabled: false},
	}}
	collector := New(repository, fakeSSH{}, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Minute)
	collector.collect(context.Background())
	if len(repository.samples) != 1 || repository.samples[0].ServerID != 1 ||
		repository.samples[0].FailedServices != 1 {
		t.Fatalf("collected samples = %+v", repository.samples)
	}
}
