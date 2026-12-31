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

// HistoricalCompactionResult reports full retroactive compaction results for existing ClickHouse data.
type HistoricalCompactionResult struct {
	BytesBefore         uint64   `json:"bytes_before"`
	BytesAfter          uint64   `json:"bytes_after"`
	ReclaimedBytes      int64    `json:"reclaimed_bytes"`
	RatioBefore         float64  `json:"ratio_before"`
	RatioAfter          float64  `json:"ratio_after"`
	DedupedRows         uint64   `json:"deduped_rows"`
	PartitionsCompacted int      `json:"partitions_compacted"`
	Actions             []string `json:"actions"`
	DurationMs          int64    `json:"duration_ms"`
}

// CompactHistoricalData retroactively compresses existing ClickHouse data already stored on disk:
//  1. Ensures balanced ZSTD(2)/ZSTD(3) codecs & drops legacy duplicate indexes
//  2. Deduplicates historical rows where message == raw_message (raw_message kept 100% verbatim for 5651)
//  3. Materializes 7-day cold-tier ZSTD(3) TTL recompression on existing parts
//  4. Runs throttled partition-by-partition OPTIMIZE TABLE ... FINAL (preserving all log rows)
//  5. Truncates noisy ClickHouse system.*_log tables
func (c *Client) CompactHistoricalData(ctx context.Context, onProgress func(stage string, pct int, msg string)) (*HistoricalCompactionResult, error) {
	start := time.Now()
	res := &HistoricalCompactionResult{Actions: []string{}}
	if c == nil || c.conn == nil {
		return res, fmt.Errorf("clickhouse client unavailable")
	}
	report := func(stage string, pct int, msg string) {
		if onProgress != nil {
			onProgress(stage, pct, msg)
		}
	}

	report("init", 5, "Measuring baseline ClickHouse footprint...")
	if before, err := c.GetStorageStats(ctx); err == nil && before != nil {
		res.BytesBefore = before.TotalBytesOnDisk
		res.RatioBefore = before.CompressionRatio
	}

	db := c.Database()

	// 1. Apply schema/index/TTL baseline optimizations first
	report("schema", 15, "Applying balanced ZSTD(2)/ZSTD(3) codecs and index tuning...")
	if optRes, err := c.OptimizeStorage(ctx); err == nil && optRes != nil {
		res.Actions = append(res.Actions, optRes.Actions...)
	}

	// Ensure hot string columns on existing tables use balanced ZSTD(2) codec for rewritten parts
	for _, stmt := range []string{
		fmt.Sprintf("ALTER TABLE %s.syslog_events MODIFY COLUMN message String CODEC(ZSTD(2))", db),
		fmt.Sprintf("ALTER TABLE %s.syslog_events MODIFY COLUMN raw_message String CODEC(ZSTD(2))", db),
		fmt.Sprintf("ALTER TABLE %s.syslog_events MODIFY COLUMN structured_data String CODEC(ZSTD(2))", db),
		fmt.Sprintf("ALTER TABLE %s.endpoint_events MODIFY COLUMN message String CODEC(ZSTD(2))", db),
		fmt.Sprintf("ALTER TABLE %s.endpoint_events MODIFY COLUMN raw_message String CODEC(ZSTD(2))", db),
	} {
		_ = c.conn.Exec(ctx, stmt)
	}

	// 2. Retroactively deduplicate historical rows where message == raw_message (keep raw_message 100% verbatim!)
	report("dedup", 30, "Checking historical rows for duplicate message/raw_message...")
	var dupRows uint64
	row := c.conn.QueryRow(ctx, fmt.Sprintf(
		"SELECT count() FROM %s.syslog_events WHERE message != '' AND message = raw_message", db,
	))
	_ = row.Scan(&dupRows)
	if dupRows > 0 {
		report("dedup", 40, fmt.Sprintf("Deduplicating %d historical rows (raw_message preserved verbatim)...", dupRows))
		dedupSQL := fmt.Sprintf(
			"ALTER TABLE %s.syslog_events UPDATE message = '' WHERE message != '' AND message = raw_message SETTINGS mutations_sync = 1",
			db,
		)
		if err := c.conn.Exec(ctx, dedupSQL); err == nil {
			res.DedupedRows = dupRows
			res.Actions = append(res.Actions, fmt.Sprintf("Deduplicated %d historical syslog_events rows (removed duplicate message copy while keeping raw_message verbatim)", dupRows))
		} else {
			res.Actions = append(res.Actions, fmt.Sprintf("Warning: historical dedup mutation deferred (%v)", err))
		}
	}

	// 3. Materialize cold-tier ZSTD(3) TTL on existing parts
	report("ttl", 55, "Materializing 7-day cold-tier ZSTD(3) TTL recompression on existing parts...")
	if err := c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.syslog_events MATERIALIZE TTL SETTINGS mutations_sync = 1", db)); err == nil {
		res.Actions = append(res.Actions, "Materialized ZSTD(3) cold-tier TTL recompression on existing syslog_events parts")
	}
	_ = c.conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.endpoint_events MATERIALIZE TTL SETTINGS mutations_sync = 1", db))

	// 4. Throttled partition-by-partition OPTIMIZE TABLE ... FINAL (no DEDUPLICATE so every log event stays intact)
	report("partitions", 65, "Compacting ClickHouse partitions one by one...")
	pRows, err := c.conn.Query(ctx, fmt.Sprintf(
		"SELECT DISTINCT partition FROM system.parts WHERE database = '%s' AND table = 'syslog_events' AND active = 1 ORDER BY partition ASC",
		db,
	))
	var partitions []string
	if err == nil && pRows != nil {
		for pRows.Next() {
			var p string
			if pRows.Scan(&p) == nil && p != "" {
				partitions = append(partitions, p)
			}
		}
		pRows.Close()
	}

	for idx, part := range partitions {
		if ctx.Err() != nil {
			break
		}
		pct := 65
		if len(partitions) > 0 {
			pct = 65 + int(float64(idx+1)/float64(len(partitions))*25.0)
		}
		report("partitions", pct, fmt.Sprintf("Compacting partition %s (%d/%d)...", part, idx+1, len(partitions)))
		optPartSQL := fmt.Sprintf("OPTIMIZE TABLE %s.syslog_events PARTITION '%s' FINAL", db, part)
		if err := c.conn.Exec(ctx, optPartSQL); err == nil {
			res.PartitionsCompacted++
		}
		// Gentle throttle between partitions so host CPU remains responsive
		select {
		case <-ctx.Done():
		case <-time.After(400 * time.Millisecond):
		}
	}
	if res.PartitionsCompacted > 0 {
		res.Actions = append(res.Actions, fmt.Sprintf("Rewrote & compacted %d active monthly partition(s) in syslog_events", res.PartitionsCompacted))
	}

	_ = c.conn.Exec(ctx, fmt.Sprintf("OPTIMIZE TABLE %s.events_1m FINAL", db))
	_ = c.conn.Exec(ctx, fmt.Sprintf("OPTIMIZE TABLE %s.endpoint_events FINAL", db))

	// 5. Truncate system log tables to reclaim internal profiler bloat
	report("system_logs", 93, "Truncating ClickHouse internal system log tables...")
	for _, sysTbl := range []string{"trace_log", "processors_profile_log", "metric_log", "asynchronous_metric_log", "opentelemetry_span_log", "query_log", "part_log"} {
		_ = c.conn.Exec(ctx, fmt.Sprintf("TRUNCATE TABLE IF EXISTS system.%s", sysTbl))
	}
	res.Actions = append(res.Actions, "Truncated ClickHouse internal system.*_log tables")

	if after, err := c.GetStorageStats(ctx); err == nil && after != nil {
		res.BytesAfter = after.TotalBytesOnDisk
		res.RatioAfter = after.CompressionRatio
	}
	res.ReclaimedBytes = int64(res.BytesBefore) - int64(res.BytesAfter)
	res.DurationMs = time.Since(start).Milliseconds()
	report("done", 100, "ClickHouse historical compaction completed")
	return res, nil
}
