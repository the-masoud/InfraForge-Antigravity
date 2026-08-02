package metrics

import (
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestAggregateHistoryAndNetworkRates(t *testing.T) {
	from := time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC)
	samples := []domain.MetricSample{
		{Timestamp: from, CPUUsage: 10, MemoryUsed: 100, MemoryTotal: 1000, DiskUsage: 40, Load1M: 1, LatencyMS: 10, NetworkRX: 100, NetworkTX: 200},
		{Timestamp: from.Add(time.Minute), CPUUsage: 30, MemoryUsed: 300, MemoryTotal: 1000, DiskUsage: 60, Load1M: 3, LatencyMS: 30, NetworkRX: 160, NetworkTX: 320},
		{Timestamp: from.Add(2 * time.Minute), CPUUsage: 50, MemoryUsed: 500, MemoryTotal: 1000, DiskUsage: 70, Load1M: 5, LatencyMS: 50, NetworkRX: 20, NetworkTX: 10},
		{Timestamp: from.Add(3 * time.Minute), CPUUsage: 70, MemoryUsed: 700, MemoryTotal: 1000, DiskUsage: 80, Load1M: 7, LatencyMS: 70, NetworkRX: 80, NetworkTX: 70, FailedServices: 2},
	}
	points := AggregateHistory(samples, from, from.Add(4*time.Minute), 2*time.Minute, 10)
	if len(points) != 2 {
		t.Fatalf("points = %d, want 2", len(points))
	}
	if points[0].CPUPercent != 20 || points[0].CPUMinPercent != 10 || points[0].CPUMaxPercent != 30 || points[0].MemoryUsedBytes != 200 {
		t.Fatalf("first aggregate = %+v", points[0])
	}
	if points[0].NetworkRXBytesPerSecond == nil || *points[0].NetworkRXBytesPerSecond != 1 {
		t.Fatalf("first RX rate = %v, want 1", points[0].NetworkRXBytesPerSecond)
	}
	if points[1].NetworkRXBytesPerSecond == nil || *points[1].NetworkRXBytesPerSecond != 1 {
		t.Fatalf("post-reset RX rate = %v, want only the valid interval", points[1].NetworkRXBytesPerSecond)
	}
	if points[1].FailedServices != 2 {
		t.Fatalf("latest failed service count = %d", points[1].FailedServices)
	}
}

func TestNetworkResetRolloverAndZeroDurationAreMissing(t *testing.T) {
	now := time.Now().UTC()
	samples := []domain.MetricSample{
		{Timestamp: now, NetworkRX: 1000, NetworkTX: 1000},
		{Timestamp: now, NetworkRX: 1200, NetworkTX: 1200},
		{Timestamp: now.Add(time.Minute), NetworkRX: 10, NetworkTX: 10},
	}
	rates := networkRates(samples)
	if rates[1].rx != nil || rates[1].tx != nil || rates[2].rx != nil || rates[2].tx != nil {
		t.Fatalf("zero-duration and reset/rollover intervals must be missing: %+v", rates)
	}
}

func TestAggregateHistoryHonorsPointLimitAndEmptyRange(t *testing.T) {
	from := time.Now().UTC().Add(-time.Hour)
	var samples []domain.MetricSample
	for index := 0; index < 20; index++ {
		samples = append(samples, domain.MetricSample{Timestamp: from.Add(time.Duration(index) * time.Minute), CPUUsage: float64(index)})
	}
	if points := AggregateHistory(samples, from, from.Add(time.Hour), time.Minute, 5); len(points) != 5 {
		t.Fatalf("bounded points = %d, want 5", len(points))
	}
	if points := AggregateHistory(nil, from, from.Add(time.Hour), time.Minute, 5); len(points) != 0 {
		t.Fatalf("empty points = %+v", points)
	}
}
