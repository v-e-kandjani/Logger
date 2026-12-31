package clickhouse

import (
	"testing"
	"time"
)

func TestComputeCapacityForecastRollingWindows(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// 100 GB total disk, 80 GB free (20 GB used), 85% FIFO threshold -> 85 GB usable target, 65 GB remaining usable
	stats := &StorageStats{
		TotalBytesOnDisk:      10 * 1024 * 1024 * 1024, // 10 GB stored
		UncompressedDataBytes: 60 * 1024 * 1024 * 1024, // 60 GB uncompressed (6x)
		TotalRows:             200_000_000,             // ~53.7 B/event compressed, ~322 B raw
		CompressionRatio:      6.0,
		TotalDiskBytes:        100 * 1024 * 1024 * 1024,
		FreeDiskBytes:         80 * 1024 * 1024 * 1024,
	}

	t.Run("IdleZeroLogs", func(t *testing.T) {
		fc := ComputeCapacityForecast(stats, RollingRateSample{}, 85, now)
		if fc.RateWindow != "idle" || fc.Confidence != "none" {
			t.Fatalf("expected idle forecast, got window=%s conf=%s", fc.RateWindow, fc.Confidence)
		}
		if fc.TotalEventCapacity == 0 || fc.RemainingEventCapacity == 0 {
			t.Fatalf("expected positive event capacity even when idle, got total=%d rem=%d", fc.TotalEventCapacity, fc.RemainingEventCapacity)
		}
		if fc.CompressedBytesPerEvent <= 50 || fc.CompressedBytesPerEvent >= 60 {
			t.Fatalf("unexpected compressed bytes/event: %.2f", fc.CompressedBytesPerEvent)
		}
	})

	t.Run("Rolling24hActiveRate", func(t *testing.T) {
		// 1,000 EPS over 24h = 86,400,000 events/day (~4.64 GB/day compressed)
		sample := RollingRateSample{
			Window:     "rolling_24h",
			Confidence: "medium",
			Hours:      24,
			EventCount: 86_400_000,
			RawBytes:   86_400_000 * 320,
		}
		fc := ComputeCapacityForecast(stats, sample, 85, now)
		if fc.RateWindow != "rolling_24h" || fc.AvgEPS != 1000 {
			t.Fatalf("expected 1000 EPS rolling_24h, got window=%s eps=%.2f", fc.RateWindow, fc.AvgEPS)
		}
		// 65 GB remaining / ~4.64 GB/day = ~14 days
		if fc.DaysRemaining < 13 || fc.DaysRemaining > 16 {
			t.Fatalf("expected ~14 days remaining, got %d", fc.DaysRemaining)
		}
		if fc.ProjectedFullDate == "" {
			t.Fatalf("expected non-empty projected full date")
		}
		if fc.YearlyCompressedBytes <= fc.MonthlyCompressedBytes || fc.MonthlyCompressedBytes <= fc.DailyCompressedBytes {
			t.Fatalf("expected daily < monthly < yearly growth")
		}
	})

	t.Run("FIFOThresholdAlreadyReached", func(t *testing.T) {
		fullStats := *stats
		fullStats.FreeDiskBytes = 10 * 1024 * 1024 * 1024 // 90% used > 85% threshold
		sample := RollingRateSample{Window: "rolling_1h", Confidence: "early", Hours: 1, EventCount: 360000}
		fc := ComputeCapacityForecast(&fullStats, sample, 85, now)
		if fc.DaysRemaining != 0 || fc.RemainingUsableBytes != 0 {
			t.Fatalf("expected 0 days remaining above FIFO threshold, got days=%d rem=%d", fc.DaysRemaining, fc.RemainingUsableBytes)
		}
	})
}

func TestBuildOptimizationHints(t *testing.T) {
	stats := &StorageStats{TotalBytesOnDisk: 5 * 1024 * 1024 * 1024, CompressionRatio: 4.5}
	tables := []TableStorageInfo{
		{Table: "syslog_events", BytesOnDisk: 4 * 1024 * 1024 * 1024},
		{Table: "events_per_minute", BytesOnDisk: 120 * 1024 * 1024},
	}
	cols := []ColumnStorageInfo{
		{Table: "syslog_events", Column: "raw_message", BytesOnDisk: 1500 * 1024 * 1024},
		{Table: "syslog_events", Column: "message", BytesOnDisk: 1400 * 1024 * 1024},
	}
	idxs := []IndexStorageInfo{
		{Table: "syslog_events", Name: "idx_message", Type: "tokenbf_v1", Granularity: 1, BytesOnDisk: 300 * 1024 * 1024},
		{Table: "syslog_events", Name: "idx_raw", Type: "tokenbf_v1", Granularity: 1, BytesOnDisk: 300 * 1024 * 1024},
	}

	hints := BuildOptimizationHints(stats, tables, cols, idxs)
	if len(hints) != 4 {
		t.Fatalf("expected all 4 optimization hints, got %d: %+v", len(hints), hints)
	}

	// Already optimized schema should return 0 hints
	optStats := &StorageStats{TotalBytesOnDisk: 1 * 1024 * 1024 * 1024, CompressionRatio: 10.5}
	optTables := []TableStorageInfo{{Table: "syslog_events", BytesOnDisk: 1 * 1024 * 1024 * 1024}}
	optCols := []ColumnStorageInfo{{Table: "syslog_events", Column: "raw_message", BytesOnDisk: 600 * 1024 * 1024}}
	optIdxs := []IndexStorageInfo{{Table: "syslog_events", Name: "idx_raw", Type: "tokenbf_v1", Granularity: 4, BytesOnDisk: 50 * 1024 * 1024}}
	cleanHints := BuildOptimizationHints(optStats, optTables, optCols, optIdxs)
	if len(cleanHints) != 0 {
		t.Fatalf("expected 0 hints on optimized schema, got %d: %+v", len(cleanHints), cleanHints)
	}
}
