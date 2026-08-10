package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestMetricsMigrationAndInsert(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "metrics-test", Host: "127.0.0.1", Port: 22, Username: "infra",
		AuthType: domain.AuthPassword, Password: "test-only-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	sample := domain.MetricSample{
		ServerID: server.ID, Timestamp: time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC),
		CPUUsage: 12.5, MemoryUsed: 1024, MemoryTotal: 4096, SwapUsed: 128,
		Load1M: .1, Load5M: .2, Load15M: .3, DiskUsage: 44.5,
		NetworkRX: 1000, NetworkTX: 2000, FailedServices: 2, LatencyMS: 19,
	}
	if err := repository.InsertMetricSample(ctx, sample); err != nil {
		t.Fatal(err)
	}
	var count int
	var cpu, disk float64
	if err := repository.db.QueryRowContext(ctx, `
		SELECT count(*), cpu_usage, disk_usage FROM metrics_samples WHERE server_id=?`, server.ID).
		Scan(&count, &cpu, &disk); err != nil {
		t.Fatal(err)
	}
	if count != 1 || cpu != 12.5 || disk != 44.5 {
		t.Fatalf("stored metrics: count=%d cpu=%v disk=%v", count, cpu, disk)
	}
	other, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "metrics-other", Host: "127.0.0.2", Port: 22, Username: "infra",
		AuthType: domain.AuthPassword, Password: "test-only-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherSample := sample
	otherSample.ServerID = other.ID
	otherSample.CPUUsage = 88
	if err := repository.InsertMetricSample(ctx, otherSample); err != nil {
		t.Fatal(err)
	}
	history, err := repository.ListMetricSamples(ctx, server.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].ServerID != server.ID || history[0].CPUUsage != 12.5 {
		t.Fatalf("server-filtered metric history = %+v", history)
	}
	empty, err := repository.ListMetricSamples(ctx, other.ID+1000, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("empty metric history = %+v", empty)
	}
	ranged, err := repository.MetricSamplesBetween(ctx, server.ID,
		sample.Timestamp.Add(-time.Second), sample.Timestamp.Add(time.Second), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranged) != 1 || ranged[0].ServerID != server.ID {
		t.Fatalf("bounded metric range = %+v", ranged)
	}
	outside, err := repository.MetricSamplesBetween(ctx, server.ID,
		sample.Timestamp.Add(time.Minute), sample.Timestamp.Add(2*time.Minute), 100)
	if err != nil || len(outside) != 0 {
		t.Fatalf("outside metric range = %+v, err=%v", outside, err)
	}
	planRows, err := repository.db.QueryContext(ctx, `EXPLAIN QUERY PLAN
		SELECT id FROM metrics_samples WHERE server_id=? AND timestamp>=? AND timestamp<=?
		ORDER BY timestamp ASC, id ASC LIMIT ?`, server.ID, formatTime(sample.Timestamp.Add(-time.Hour)), formatTime(sample.Timestamp.Add(time.Hour)), 100)
	if err != nil {
		t.Fatal(err)
	}
	defer planRows.Close()
	var plan strings.Builder
	for planRows.Next() {
		var id, parent, unused int
		var detail string
		if err := planRows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
	}
	if !strings.Contains(plan.String(), "idx_metrics_samples_server_time") {
		t.Fatalf("metrics query does not use server/time index: %s", plan.String())
	}
	status, err := InspectMigrations(ctx, repository.databasePath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if status.CurrentVersion != 11 || status.LatestVersion != 11 {
		t.Fatalf("migration status = %+v", status)
	}
}
