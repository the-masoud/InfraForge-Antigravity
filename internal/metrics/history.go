package metrics

import (
	"math"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type rateSample struct {
	rx *float64
	tx *float64
}

type bucketAccumulator struct {
	point                         domain.MetricHistoryPoint
	count                         int
	cpuSum, memorySum, diskSum    float64
	load1Sum, load5Sum, load15Sum float64
	latencySum                    int64
	rxSum, txSum                  float64
	rxCount, txCount              int
}

func AggregateHistory(samples []domain.MetricSample, from, to time.Time, bucket time.Duration, maxPoints int) []domain.MetricHistoryPoint {
	if len(samples) == 0 || !to.After(from) || bucket <= 0 || maxPoints < 1 {
		return []domain.MetricHistoryPoint{}
	}
	rates := networkRates(samples)
	buckets := make(map[int64]*bucketAccumulator)
	order := make([]int64, 0)
	for index, sample := range samples {
		if sample.Timestamp.Before(from) || sample.Timestamp.After(to) {
			continue
		}
		bucketIndex := int64(sample.Timestamp.Sub(from) / bucket)
		if bucketIndex >= int64(maxPoints) {
			bucketIndex = int64(maxPoints - 1)
		}
		accumulator := buckets[bucketIndex]
		if accumulator == nil {
			if len(order) >= maxPoints {
				break
			}
			accumulator = &bucketAccumulator{}
			accumulator.point.Timestamp = from.Add(time.Duration(bucketIndex) * bucket).UTC()
			accumulator.point.CPUMinPercent = sample.CPUUsage
			accumulator.point.CPUMaxPercent = sample.CPUUsage
			accumulator.point.DiskMinPercent = sample.DiskUsage
			accumulator.point.DiskMaxPercent = sample.DiskUsage
			accumulator.point.LatencyMinMS = sample.LatencyMS
			accumulator.point.LatencyMaxMS = sample.LatencyMS
			buckets[bucketIndex] = accumulator
			order = append(order, bucketIndex)
		}
		accumulator.count++
		accumulator.cpuSum += sample.CPUUsage
		accumulator.memorySum += float64(sample.MemoryUsed)
		accumulator.diskSum += sample.DiskUsage
		accumulator.load1Sum += sample.Load1M
		accumulator.load5Sum += sample.Load5M
		accumulator.load15Sum += sample.Load15M
		accumulator.latencySum += sample.LatencyMS
		accumulator.point.CPUMinPercent = math.Min(accumulator.point.CPUMinPercent, sample.CPUUsage)
		accumulator.point.CPUMaxPercent = math.Max(accumulator.point.CPUMaxPercent, sample.CPUUsage)
		accumulator.point.DiskMinPercent = math.Min(accumulator.point.DiskMinPercent, sample.DiskUsage)
		accumulator.point.DiskMaxPercent = math.Max(accumulator.point.DiskMaxPercent, sample.DiskUsage)
		if sample.LatencyMS < accumulator.point.LatencyMinMS {
			accumulator.point.LatencyMinMS = sample.LatencyMS
		}
		if sample.LatencyMS > accumulator.point.LatencyMaxMS {
			accumulator.point.LatencyMaxMS = sample.LatencyMS
		}
		accumulator.point.MemoryTotalBytes = sample.MemoryTotal
		accumulator.point.FailedServices = sample.FailedServices
		if rates[index].rx != nil {
			accumulator.rxSum += *rates[index].rx
			accumulator.rxCount++
		}
		if rates[index].tx != nil {
			accumulator.txSum += *rates[index].tx
			accumulator.txCount++
		}
	}
	result := make([]domain.MetricHistoryPoint, 0, len(order))
	for _, key := range order {
		accumulator := buckets[key]
		count := float64(accumulator.count)
		accumulator.point.CPUPercent = accumulator.cpuSum / count
		accumulator.point.MemoryUsedBytes = uint64(accumulator.memorySum / count)
		accumulator.point.DiskUsagePercent = accumulator.diskSum / count
		accumulator.point.Load1 = accumulator.load1Sum / count
		accumulator.point.Load5 = accumulator.load5Sum / count
		accumulator.point.Load15 = accumulator.load15Sum / count
		accumulator.point.LatencyMS = accumulator.latencySum / int64(accumulator.count)
		if accumulator.rxCount > 0 {
			value := accumulator.rxSum / float64(accumulator.rxCount)
			accumulator.point.NetworkRXBytesPerSecond = &value
		}
		if accumulator.txCount > 0 {
			value := accumulator.txSum / float64(accumulator.txCount)
			accumulator.point.NetworkTXBytesPerSecond = &value
		}
		result = append(result, accumulator.point)
	}
	return result
}

func networkRates(samples []domain.MetricSample) []rateSample {
	result := make([]rateSample, len(samples))
	for index := 1; index < len(samples); index++ {
		previous, current := samples[index-1], samples[index]
		seconds := current.Timestamp.Sub(previous.Timestamp).Seconds()
		if seconds <= 0 {
			continue
		}
		if current.NetworkRX >= previous.NetworkRX {
			value := float64(current.NetworkRX-previous.NetworkRX) / seconds
			result[index].rx = &value
		}
		if current.NetworkTX >= previous.NetworkTX {
			value := float64(current.NetworkTX-previous.NetworkTX) / seconds
			result[index].tx = &value
		}
	}
	return result
}
