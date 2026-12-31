package clickhouse

import (
	"context"
	"fmt"
	"time"
)

// StorageOptimizationResult reports actions taken and space reclaimed by OptimizeStorage.
type StorageOptimizationResult struct {
	BytesBefore    uint64   `json:"bytes_before"`
	BytesAfter     uint64   `json:"bytes_after"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
	RatioBefore    float64  `json:"ratio_before"`
	RatioAfter     float64  `json:"ratio_after"`
	Actions        []string `json:"actions"`
	DurationMs     int64    `json:"duration_ms"`
}

// OptimizeStorage applies safe, idempotent storage optimizations to an existing ClickHouse database:
//   - Drops unused legacy events_per_minute MV/table
//   - Removes duplicate idx_message bloom filter and tunes tokenbf_v1 granularity from 1 -> 4
//   - Enables balanced 7-day cold-tier ZSTD(3) TTL recompression (low CPU overhead vs ZSTD(9))
//   - Truncates bloated ClickHouse internal profiler tables (trace_log, metric_log, etc.)
//   - Triggers background OPTIMIZE TABLE merge to compact fragmented parts
func (c *Client) OptimizeStorage(ctx context.Context) (*StorageOptimizationResult, error) {
	start := time.Now()
	res := &StorageOptimizationResult{Actions: []string{}}
	if c == nil || c.conn == nil {
		return res, fmt.Errorf("clickhouse client unavailable")
	}

	if before, err := c.GetStorageStats(ctx); err == nil && before != nil {
		res.BytesBefore = before.TotalBytesOnDisk
		res.RatioBefore = before.CompressionRatio
	}

	db := c.Database()

	// 1. Drop unused legacy events_per_minute MV & table (replaced by events_1m)
	if err := c.conn.Exec(ctx, fmt.Sprintf("DROP VIEW IF EXISTS %s.mv_events_per_minute", db)); err == nil {
		res.Actions = append(res.Actions, "Dropped unused legacy materialized view mv_events_per_minute")
	}
	if err := c.conn.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s.events_per_minute", db)); err == nil {
		res.Actions = append(res.Actions, "Dropped unused legacy table events_per_minute")
	}

	// 2. Check existing bloom indexes on syslog_events and tune granularity 1 -> 4 / drop duplicate idx_message
	_, _, indexes, _ := c.GetClickHouseBreakdown(ctx)
	hasIdxMessage := false
	idxRawGran := uint64(0)
	epIdxMsgGran := uint64(0)
	for _, ix := range indexes {
		if ix.Table == "syslog_events" && ix.Name == "idx_message" {
			hasIdxMessage = true
		}
		if ix.Table == "syslog_events" && ix.Name == "idx_raw" {
			idxRawGran = ix.Granularity
		}
		if ix.Table == "endpoint_events" && ix.Name == "idx_message" {
			epIdxMsgGran = ix.Granularity
		}
	}

	if hasIdxMessage {
		if err := c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.syslog_events DROP INDEX IF EXISTS idx_message", db)); err == nil {
			res.Actions = append(res.Actions, "Dropped duplicate bloom index syslog_events.idx_message")
		}
	}
	if idxRawGran == 1 {
		if err := c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.syslog_events DROP INDEX IF EXISTS idx_raw", db)); err == nil {
			if err2 := c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.syslog_events ADD INDEX idx_raw raw_message TYPE tokenbf_v1(30720, 2, 0) GRANULARITY 4", db)); err2 == nil {
				res.Actions = append(res.Actions, "Rebuilt syslog_events.idx_raw bloom index with GRANULARITY 4 (~75% smaller)")
			}
		}
	}
	if epIdxMsgGran == 1 {
		if err := c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.endpoint_events DROP INDEX IF EXISTS idx_message", db)); err == nil {
			if err2 := c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.endpoint_events ADD INDEX idx_message message TYPE tokenbf_v1(30720, 2, 0) GRANULARITY 4", db)); err2 == nil {
				res.Actions = append(res.Actions, "Rebuilt endpoint_events.idx_message bloom index with GRANULARITY 4")
			}
		}
	}

	// 3. Apply balanced 7-day cold-tier ZSTD(3) TTL recompression + 365-day deletion TTL
	// (ZSTD(3) delivers ~95% of ZSTD(9)'s compression ratio at ~1/15th the CPU cost)
	ttlSyslog := fmt.Sprintf(
		"ALTER TABLE %s.syslog_events MODIFY TTL toDateTime(event_timestamp) + INTERVAL 7 DAY RECOMPRESS CODEC(ZSTD(3)), toDateTime(event_timestamp) + INTERVAL 365 DAY DELETE",
		db,
	)
	if err := c.conn.Exec(ctx, ttlSyslog); err == nil {
		res.Actions = append(res.Actions, "Configured balanced 7-day cold-tier ZSTD(3) TTL recompression on syslog_events")
	}

	ttlEndpoint := fmt.Sprintf(
		"ALTER TABLE %s.endpoint_events MODIFY TTL toDateTime(event_timestamp) + INTERVAL 7 DAY RECOMPRESS CODEC(ZSTD(3)), toDateTime(event_timestamp) + INTERVAL 365 DAY DELETE",
		db,
	)
	if err := c.conn.Exec(ctx, ttlEndpoint); err == nil {
		res.Actions = append(res.Actions, "Configured balanced 7-day cold-tier ZSTD(3) TTL recompression on endpoint_events")
	}

	// 3b. Drop/truncate noisy ClickHouse internal profiler tables that accumulate background CPU & disk overhead
	for _, sysTbl := range []string{"trace_log", "processors_profile_log", "metric_log", "asynchronous_metric_log", "opentelemetry_span_log"} {
		if err := c.conn.Exec(ctx, fmt.Sprintf("TRUNCATE TABLE IF EXISTS system.%s", sysTbl)); err == nil {
			res.Actions = append(res.Actions, fmt.Sprintf("Truncated ClickHouse internal system.%s", sysTbl))
		}
	}

	// 4. Trigger ClickHouse part merge & TTL materialization
	if err := c.conn.Exec(ctx, fmt.Sprintf("OPTIMIZE TABLE %s.syslog_events", db)); err == nil {
		res.Actions = append(res.Actions, "Compacted active parts in syslog_events")
	}
	_ = c.conn.Exec(ctx, fmt.Sprintf("OPTIMIZE TABLE %s.events_1m", db))

	if after, err := c.GetStorageStats(ctx); err == nil && after != nil {
		res.BytesAfter = after.TotalBytesOnDisk
		res.RatioAfter = after.CompressionRatio
	}
	res.ReclaimedBytes = int64(res.BytesBefore) - int64(res.BytesAfter)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}
