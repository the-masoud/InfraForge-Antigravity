package store

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func (s *Store) InsertMetricSample(ctx context.Context, sample domain.MetricSample) error {
	if sample.ServerID < 1 {
		return errors.New("metric sample requires a server")
	}
	if sample.Timestamp.IsZero() {
		sample.Timestamp = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO metrics_samples(
			server_id, timestamp, cpu_usage, memory_used, memory_total, swap_used,
			load_1m, load_5m, load_15m, disk_usage, network_rx, network_tx,
			failed_services, latency_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sample.ServerID, formatTime(sample.Timestamp), sample.CPUUsage,
		boundedMetricUint(sample.MemoryUsed), boundedMetricUint(sample.MemoryTotal),
		boundedMetricUint(sample.SwapUsed), sample.Load1M, sample.Load5M, sample.Load15M,
		sample.DiskUsage, boundedMetricUint(sample.NetworkRX), boundedMetricUint(sample.NetworkTX),
		sample.FailedServices, sample.LatencyMS)
	return err
}

func (s *Store) ListMetricSamples(ctx context.Context, serverID, beforeID int64, limit int) ([]domain.MetricSample, error) {
	if serverID < 1 {
		return nil, errors.New("metric history requires a server")
	}
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, timestamp, cpu_usage, memory_used, memory_total,
			swap_used, load_1m, load_5m, load_15m, disk_usage, network_rx,
			network_tx, failed_services, latency_ms
		FROM metrics_samples
		WHERE server_id=? AND (?=0 OR id<?)
		ORDER BY id DESC LIMIT ?`, serverID, beforeID, beforeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.MetricSample
	for rows.Next() {
		var item domain.MetricSample
		var timestamp string
		var memoryUsed, memoryTotal, swapUsed, networkRX, networkTX int64
		if err := rows.Scan(&item.ID, &item.ServerID, &timestamp, &item.CPUUsage,
			&memoryUsed, &memoryTotal, &swapUsed, &item.Load1M, &item.Load5M,
			&item.Load15M, &item.DiskUsage, &networkRX, &networkTX,
			&item.FailedServices, &item.LatencyMS); err != nil {
			return nil, err
		}
		item.Timestamp = parseTime(timestamp)
		item.MemoryUsed = uint64(memoryUsed)
		item.MemoryTotal = uint64(memoryTotal)
		item.SwapUsed = uint64(swapUsed)
		item.NetworkRX = uint64(networkRX)
		item.NetworkTX = uint64(networkTX)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) MetricSamplesBetween(ctx context.Context, serverID int64, from, to time.Time, limit int) ([]domain.MetricSample, error) {
	if serverID < 1 || !to.After(from) {
		return nil, errors.New("metric range is invalid")
	}
	if limit < 1 || limit > 50001 {
		return nil, errors.New("metric sample limit is invalid")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, timestamp, cpu_usage, memory_used, memory_total,
			swap_used, load_1m, load_5m, load_15m, disk_usage, network_rx,
			network_tx, failed_services, latency_ms
		FROM metrics_samples
		WHERE server_id=? AND timestamp>=? AND timestamp<=?
		ORDER BY timestamp ASC, id ASC LIMIT ?`, serverID, formatTime(from.UTC()), formatTime(to.UTC()), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMetricSamples(rows)
}

type metricRows interface {
	Next() bool
	Scan(...any) error
	Err() error
}

func scanMetricSamples(rows metricRows) ([]domain.MetricSample, error) {
	var result []domain.MetricSample
	for rows.Next() {
		var item domain.MetricSample
		var timestamp string
		var memoryUsed, memoryTotal, swapUsed, networkRX, networkTX int64
		if err := rows.Scan(&item.ID, &item.ServerID, &timestamp, &item.CPUUsage,
			&memoryUsed, &memoryTotal, &swapUsed, &item.Load1M, &item.Load5M,
			&item.Load15M, &item.DiskUsage, &networkRX, &networkTX,
			&item.FailedServices, &item.LatencyMS); err != nil {
			return nil, err
		}
		item.Timestamp = parseTime(timestamp)
		item.MemoryUsed = uint64(memoryUsed)
		item.MemoryTotal = uint64(memoryTotal)
		item.SwapUsed = uint64(swapUsed)
		item.NetworkRX = uint64(networkRX)
		item.NetworkTX = uint64(networkTX)
		result = append(result, item)
	}
	return result, rows.Err()
}

func boundedMetricUint(value uint64) int64 {
	if value > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(value)
}
