package clickhouse

import (
	"context"
	"fmt"
	"math"
	"time"
)

// TableStorageInfo describes one ClickHouse table's on-disk footprint.
type TableStorageInfo struct {
	Table             string  `json:"table"`
	Rows              uint64  `json:"rows"`
	BytesOnDisk       uint64  `json:"bytes_on_disk"`
	UncompressedBytes uint64  `json:"uncompressed_bytes"`
	CompressionRatio  float64 `json:"compression_ratio"`
	PartCount         uint64  `json:"part_count"`
}

// ColumnStorageInfo describes one column's compressed and uncompressed storage footprint.
type ColumnStorageInfo struct {
	Table             string  `json:"table"`
	Column            string  `json:"column"`
	Type              string  `json:"type"`
	BytesOnDisk       uint64  `json:"bytes_on_disk"`
	UncompressedBytes uint64  `json:"uncompressed_bytes"`
	CompressionRatio  float64 `json:"compression_ratio"`
	SharePercent      float64 `json:"share_percent"`
}

// IndexStorageInfo describes a ClickHouse secondary skipping index (e.g. tokenbf_v1 bloom filter).
type IndexStorageInfo struct {
	Table             string `json:"table"`
	Name              string `json:"name"`
	Type              string `json:"type"`
	Granularity       uint64 `json:"granularity"`
	BytesOnDisk       uint64 `json:"bytes_on_disk"`
	UncompressedBytes uint64 `json:"uncompressed_bytes"`
}

// PartitionStorageInfo describes a single active partition's size and row count.
type PartitionStorageInfo struct {
	Table             string `json:"table"`
	Partition         string `json:"partition"`
	Rows              uint64 `json:"rows"`
	BytesOnDisk       uint64 `json:"bytes_on_disk"`
	UncompressedBytes uint64 `json:"uncompressed_bytes"`
	Parts             uint64 `json:"parts"`
}

// StorageOptimizationHint surfaces concrete, data-backed space savings available on this server.
type StorageOptimizationHint struct {
	ID                 string `json:"id"`
	Severity           string `json:"severity"` // info, warning, high
	TitleEN            string `json:"title_en"`
	TitleTR            string `json:"title_tr"`
	DetailEN           string `json:"detail_en"`
	DetailTR           string `json:"detail_tr"`
	EstimatedSaveBytes uint64 `json:"estimated_save_bytes"`
}

// CapacityForecast holds exact event and day capacity math derived from real disk & rolling EPS.
type CapacityForecast struct {
	RateWindow              string  `json:"rate_window"`  // rolling_7d, rolling_24h, rolling_1h, all_time, idle
	Confidence              string  `json:"confidence"`   // high, medium, early, none
	AvgEPS                  float64 `json:"avg_eps"`
	DailyEvents             float64 `json:"daily_events"`
	RawBytesPerEvent        float64 `json:"raw_bytes_per_event"`
	CompressedBytesPerEvent float64 `json:"compressed_bytes_per_event"`
	CompressionRatio        float64 `json:"compression_ratio"`
	DailyRawBytes           uint64  `json:"daily_raw_bytes"`
	DailyCompressedBytes    uint64  `json:"daily_compressed_bytes"`
	MonthlyCompressedBytes  uint64  `json:"monthly_compressed_bytes"`
	YearlyCompressedBytes   uint64  `json:"yearly_compressed_bytes"`
	UsableDiskBytes         uint64  `json:"usable_disk_bytes"`
	RemainingUsableBytes    uint64  `json:"remaining_usable_bytes"`
	FIFOReserveBytes        uint64  `json:"fifo_reserve_bytes"`
	TotalEventCapacity      uint64  `json:"total_event_capacity"`
	RemainingEventCapacity  uint64  `json:"remaining_event_capacity"`
	DaysRemaining           int     `json:"days_remaining"`
	TotalRetentionDays      int     `json:"total_retention_days"`
	ProjectedFullDate       string  `json:"projected_full_date,omitempty"`
	RunwayLabel             string  `json:"runway_label"`
	RunwaySubLabel          string  `json:"runway_sub_label"`
	RunwayLabelTR           string  `json:"runway_label_tr"`
	RunwaySubLabelTR        string  `json:"runway_sub_label_tr"`
}

// RollingRateSample captures measured event counts and raw bytes over a time window.
type RollingRateSample struct {
	Window      string
	Confidence  string
	Hours       float64
	EventCount  uint64
	RawBytes    uint64
}

// ComputeCapacityForecast calculates exact event capacity, per-event byte footprints,
// growth rates, and retention runway from disk stats and a rolling ingestion sample.
func ComputeCapacityForecast(stats *StorageStats, sample RollingRateSample, fifoThresholdPct float64, now time.Time) CapacityForecast {
	if fifoThresholdPct <= 10 || fifoThresholdPct > 99 {
		fifoThresholdPct = 85.0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	fc := CapacityForecast{
		RateWindow: "idle",
		Confidence: "none",
	}

	if stats == nil {
		return fc
	}

	totalDisk := stats.TotalDiskBytes
	freeDisk := stats.FreeDiskBytes
	usedDisk := uint64(0)
	if totalDisk > freeDisk {
		usedDisk = totalDisk - freeDisk
	}

	usableTarget := uint64(float64(totalDisk) * (fifoThresholdPct / 100.0))
	fifoReserve := uint64(0)
	if totalDisk > usableTarget {
		fifoReserve = totalDisk - usableTarget
	}
	remainingUsable := uint64(0)
	if usableTarget > usedDisk {
		remainingUsable = usableTarget - usedDisk
	}

	// Usable capacity dedicated to log storage = current ClickHouse bytes + remaining usable free disk
	logTotalUsable := stats.TotalBytesOnDisk + remainingUsable

	fc.UsableDiskBytes = usableTarget
	fc.RemainingUsableBytes = remainingUsable
	fc.FIFOReserveBytes = fifoReserve

	compression := stats.CompressionRatio
	if compression <= 0.1 {
		compression = 1.0
	}
	fc.CompressionRatio = math.Round(compression*100) / 100

	// Compute exact raw & compressed bytes per event from actual stored rows when available
	rawPerEvent := 420.0 // industry syslog default when empty
	compressedPerEvent := 70.0
	if stats.TotalRows > 0 && stats.TotalBytesOnDisk > 0 {
		compressedPerEvent = float64(stats.TotalBytesOnDisk) / float64(stats.TotalRows)
		if stats.UncompressedDataBytes > 0 {
			rawPerEvent = float64(stats.UncompressedDataBytes) / float64(stats.TotalRows)
		} else {
			rawPerEvent = compressedPerEvent * compression
		}
	} else if sample.EventCount > 0 && sample.RawBytes > 0 {
		rawPerEvent = float64(sample.RawBytes) / float64(sample.EventCount)
		compressedPerEvent = rawPerEvent / math.Max(compression, 5.0)
	}
	if compressedPerEvent < 1 {
		compressedPerEvent = 1
	}

	fc.RawBytesPerEvent = math.Round(rawPerEvent*10) / 10
	fc.CompressedBytesPerEvent = math.Round(compressedPerEvent*10) / 10

	if logTotalUsable > 0 {
		fc.TotalEventCapacity = uint64(float64(logTotalUsable) / compressedPerEvent)
	}
	if remainingUsable > 0 {
		fc.RemainingEventCapacity = uint64(float64(remainingUsable) / compressedPerEvent)
	}

	if sample.EventCount == 0 || sample.Hours <= 0 {
		fc.DaysRemaining = 365
		fc.TotalRetentionDays = 365
		fc.RunwayLabel = "Idle (No Recent Logs)"
		fc.RunwaySubLabel = fmt.Sprintf("Fits ~%s events at %.0f B/event", formatCompactCount(fc.RemainingEventCapacity), compressedPerEvent)
		fc.RunwayLabelTR = "Beklemede (Son Log Yok)"
		fc.RunwaySubLabelTR = fmt.Sprintf("%.0f B/olay ile ~%s olay sığar", compressedPerEvent, formatCompactCount(fc.RemainingEventCapacity))
		return fc
	}

	fc.RateWindow = sample.Window
	fc.Confidence = sample.Confidence

	seconds := sample.Hours * 3600.0
	avgEPS := float64(sample.EventCount) / seconds
	dailyEvents := avgEPS * 86400.0
	dailyCompressed := dailyEvents * compressedPerEvent
	dailyRaw := dailyEvents * rawPerEvent
	if sample.RawBytes > 0 && stats.TotalRows == 0 {
		dailyRaw = (float64(sample.RawBytes) / sample.Hours) * 24.0
		dailyCompressed = dailyRaw / math.Max(compression, 1.0)
	}
	if dailyCompressed < 1 {
		dailyCompressed = 1
	}

	fc.AvgEPS = math.Round(avgEPS*100) / 100
	fc.DailyEvents = math.Round(dailyEvents)
	fc.DailyRawBytes = uint64(dailyRaw)
	fc.DailyCompressedBytes = uint64(dailyCompressed)
	fc.MonthlyCompressedBytes = uint64(dailyCompressed * 30.0)
	fc.YearlyCompressedBytes = uint64(dailyCompressed * 365.0)

	daysRemaining := int(float64(remainingUsable) / dailyCompressed)
	if remainingUsable == 0 {
		daysRemaining = 0
	} else if daysRemaining > 3650 {
		daysRemaining = 3650
	}
	totalDays := int(float64(logTotalUsable) / dailyCompressed)
	if totalDays > 3650 {
		totalDays = 3650
	}
	if totalDays < daysRemaining {
		totalDays = daysRemaining
	}

	fc.DaysRemaining = daysRemaining
	fc.TotalRetentionDays = totalDays
	if daysRemaining > 0 && daysRemaining < 3650 {
		fc.ProjectedFullDate = now.AddDate(0, 0, daysRemaining).Format("2006-01-02")
	}

	winEN := windowDisplayEN(sample.Window)
	winTR := windowDisplayTR(sample.Window)

	if daysRemaining == 0 {
		fc.RunwayLabel = "FIFO Threshold Reached"
		fc.RunwaySubLabel = fmt.Sprintf("%s: %.1f EPS (%.0f B/event disk)", winEN, fc.AvgEPS, compressedPerEvent)
		fc.RunwayLabelTR = "FIFO Eşiğine Ulaşıldı"
		fc.RunwaySubLabelTR = fmt.Sprintf("%s: %.1f EPS (diskte %.0f B/olay)", winTR, fc.AvgEPS, compressedPerEvent)
	} else if daysRemaining >= 3650 {
		fc.RunwayLabel = "10+ Years"
		fc.RunwaySubLabel = fmt.Sprintf("%s: %.1f EPS, fits ~%s more events", winEN, fc.AvgEPS, formatCompactCount(fc.RemainingEventCapacity))
		fc.RunwayLabelTR = "10+ Yıl"
		fc.RunwaySubLabelTR = fmt.Sprintf("%s: %.1f EPS, ~%s ek olay sığar", winTR, fc.AvgEPS, formatCompactCount(fc.RemainingEventCapacity))
	} else {
		fc.RunwayLabel = fmt.Sprintf("%d Days", daysRemaining)
		fc.RunwaySubLabel = fmt.Sprintf("%s: %.1f EPS • Full ~%s", winEN, fc.AvgEPS, fc.ProjectedFullDate)
		fc.RunwayLabelTR = fmt.Sprintf("%d Gün", daysRemaining)
		fc.RunwaySubLabelTR = fmt.Sprintf("%s: %.1f EPS • Dolum ~%s", winTR, fc.AvgEPS, fc.ProjectedFullDate)
	}

	return fc
}

func windowDisplayEN(w string) string {
	switch w {
	case "rolling_7d":
		return "7d rolling avg"
	case "rolling_24h":
		return "24h rolling avg"
	case "rolling_1h":
		return "1h live avg"
	case "all_time":
		return "all-time avg"
	default:
		return "live"
	}
}

func windowDisplayTR(w string) string {
	switch w {
	case "rolling_7d":
		return "7 günlük ort."
	case "rolling_24h":
		return "24 saatlik ort."
	case "rolling_1h":
		return "1 saatlik canlı ort."
	case "all_time":
		return "genel ort."
	default:
		return "canlı"
	}
}

func formatCompactCount(n uint64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fB", float64(n)/1_000_000_000.0)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000.0)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1_000.0)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// MeasureRollingRate queries ClickHouse events_1m (with syslog_events fallback) across 7d -> 24h -> 1h
// so capacity projections work accurately from Hour 1 without waiting 7 days.
func (c *Client) MeasureRollingRate(ctx context.Context, tenant string) RollingRateSample {
	if c == nil || c.conn == nil {
		return RollingRateSample{}
	}

	type windowSpec struct {
		name       string
		confidence string
		hours      float64
		interval   string
	}

	// Determine how long logs have been collected so we pick the widest valid window
	var earliest time.Time
	qEarliest := fmt.Sprintf("SELECT min(minute) FROM %s.events_1m", c.Database())
	if tenant != "" && tenant != "all" && tenant != "*" {
		_ = c.conn.QueryRow(ctx, qEarliest+" WHERE tenant = ?", tenant).Scan(&earliest)
	} else {
		_ = c.conn.QueryRow(ctx, qEarliest).Scan(&earliest)
	}
	if earliest.IsZero() {
		qRawMin := fmt.Sprintf("SELECT min(received_at) FROM %s.syslog_events", c.Database())
		if tenant != "" && tenant != "all" && tenant != "*" {
			_ = c.conn.QueryRow(ctx, qRawMin+" WHERE tenant = ?", tenant).Scan(&earliest)
		} else {
			_ = c.conn.QueryRow(ctx, qRawMin).Scan(&earliest)
		}
	}

	ageHours := 0.0
	if !earliest.IsZero() {
		ageHours = time.Since(earliest).Hours()
	}

	var candidates []windowSpec
	if ageHours >= 168 {
		candidates = append(candidates, windowSpec{"rolling_7d", "high", 168, "7 DAY"})
	}
	if ageHours >= 24 {
		candidates = append(candidates, windowSpec{"rolling_24h", "medium", 24, "24 HOUR"})
	}
	effective1h := ageHours
	if effective1h <= 0 || effective1h > 1.0 {
		effective1h = 1.0
	}
	if effective1h < (1.0 / 60.0) {
		effective1h = 1.0 / 60.0
	}
	candidates = append(candidates, windowSpec{"rolling_1h", "early", effective1h, "1 HOUR"})

	for _, w := range candidates {
		var cnt, bytes uint64
		q := fmt.Sprintf(`
			SELECT coalesce(sum(event_count), 0), coalesce(sum(total_bytes), 0)
			FROM %s.events_1m
			WHERE minute >= now() - INTERVAL %s
		`, c.Database(), w.interval)
		if tenant != "" && tenant != "all" && tenant != "*" {
			_ = c.conn.QueryRow(ctx, q+" AND tenant = ?", tenant).Scan(&cnt, &bytes)
		} else {
			_ = c.conn.QueryRow(ctx, q).Scan(&cnt, &bytes)
		}
		if cnt > 0 {
			return RollingRateSample{
				Window:     w.name,
				Confidence: w.confidence,
				Hours:      w.hours,
				EventCount: cnt,
				RawBytes:   bytes,
			}
		}
	}

	// Fallback: all-time events_1m average if logs exist but none arrived in the last hour
	if ageHours > 0 {
		var cnt, bytes uint64
		q := fmt.Sprintf("SELECT coalesce(sum(event_count), 0), coalesce(sum(total_bytes), 0) FROM %s.events_1m", c.Database())
		if tenant != "" && tenant != "all" && tenant != "*" {
			_ = c.conn.QueryRow(ctx, q+" WHERE tenant = ?", tenant).Scan(&cnt, &bytes)
		} else {
			_ = c.conn.QueryRow(ctx, q).Scan(&cnt, &bytes)
		}
		if cnt > 0 {
			hrs := ageHours
			if hrs < 1.0/60.0 {
				hrs = 1.0 / 60.0
			}
			return RollingRateSample{
				Window:     "all_time",
				Confidence: "early",
				Hours:      hrs,
				EventCount: cnt,
				RawBytes:   bytes,
			}
		}
	}

	return RollingRateSample{}
}

// LogCoverage5651 summarizes how many days of 5651 syslog records are currently stored in ClickHouse.
type LogCoverage5651 struct {
	EarliestAt *time.Time `json:"earliest_at,omitempty"`
	LatestAt   *time.Time `json:"latest_at,omitempty"`
	ActiveDays uint64     `json:"active_days"`
	SpanDays   int        `json:"span_days"`
	HasLogs    bool       `json:"has_logs"`
}

// GetLogCoverage5651 measures earliest/latest timestamps and distinct calendar days of 5651 logs stored.
func (c *Client) GetLogCoverage5651(ctx context.Context, tenant string) LogCoverage5651 {
	var cov LogCoverage5651
	if c == nil || c.conn == nil {
		return cov
	}

	var earliest, latest time.Time
	var activeDays uint64
	db := c.Database()

	// Fast path via events_1m
	if tenant != "" && tenant != "all" && tenant != "*" {
		_ = c.conn.QueryRow(ctx,
			fmt.Sprintf("SELECT min(minute), max(minute), uniqExact(toDate(minute)) FROM %s.events_1m WHERE tenant = ?", db),
			tenant,
		).Scan(&earliest, &latest, &activeDays)
	} else {
		_ = c.conn.QueryRow(ctx,
			fmt.Sprintf("SELECT min(minute), max(minute), uniqExact(toDate(minute)) FROM %s.events_1m", db),
		).Scan(&earliest, &latest, &activeDays)
	}

	// Fallback to raw syslog_events if events_1m has no rows yet
	if activeDays == 0 || earliest.IsZero() {
		if tenant != "" && tenant != "all" && tenant != "*" {
			_ = c.conn.QueryRow(ctx,
				fmt.Sprintf("SELECT min(event_timestamp), max(event_timestamp), uniqExact(toDate(event_timestamp)) FROM %s.syslog_events WHERE tenant = ?", db),
				tenant,
			).Scan(&earliest, &latest, &activeDays)
		} else {
			_ = c.conn.QueryRow(ctx,
				fmt.Sprintf("SELECT min(event_timestamp), max(event_timestamp), uniqExact(toDate(event_timestamp)) FROM %s.syslog_events", db),
			).Scan(&earliest, &latest, &activeDays)
		}
	}

	if activeDays == 0 || earliest.IsZero() {
		return cov
	}

	cov.HasLogs = true
	cov.ActiveDays = activeDays
	eUTC := earliest.UTC()
	lUTC := latest.UTC()
	cov.EarliestAt = &eUTC
	cov.LatestAt = &lUTC

	span := int(math.Ceil(lUTC.Sub(eUTC).Hours() / 24.0))
	if span < 1 {
		span = 1
	}
	if uint64(span) < activeDays {
		span = int(activeDays)
	}
	cov.SpanDays = span
	return cov
}

// GetClickHouseBreakdown queries ClickHouse system tables for exact per-table, per-column,
// secondary skipping index, and partition storage usage.
func (c *Client) GetClickHouseBreakdown(ctx context.Context) (
	tables []TableStorageInfo,
	columns []ColumnStorageInfo,
	indexes []IndexStorageInfo,
	partitions []PartitionStorageInfo,
) {
	if c == nil || c.conn == nil {
		return nil, nil, nil, nil
	}
	db := c.Database()

	// 1. Per-table storage summary
	if rows, err := c.conn.Query(ctx, `
		SELECT
			table,
			coalesce(sum(rows), 0),
			coalesce(sum(bytes_on_disk), 0),
			coalesce(sum(data_uncompressed_bytes), 0),
			count()
		FROM system.parts
		WHERE database = ? AND active = 1
		GROUP BY table
		ORDER BY sum(bytes_on_disk) DESC
	`, db); err == nil {
		for rows.Next() {
			var t TableStorageInfo
			if rows.Scan(&t.Table, &t.Rows, &t.BytesOnDisk, &t.UncompressedBytes, &t.PartCount) == nil {
				if t.BytesOnDisk > 0 && t.UncompressedBytes > 0 {
					t.CompressionRatio = math.Round((float64(t.UncompressedBytes)/float64(t.BytesOnDisk))*100) / 100
				} else {
					t.CompressionRatio = 1.0
				}
				tables = append(tables, t)
			}
		}
		rows.Close()
	}

	// Compute total syslog_events bytes for column share %
	var totalColBytes uint64
	for _, t := range tables {
		totalColBytes += t.BytesOnDisk
	}

	// 2. Top columns by compressed on-disk size
	if rows, err := c.conn.Query(ctx, `
		SELECT
			table,
			name,
			type,
			coalesce(data_compressed_bytes, 0),
			coalesce(data_uncompressed_bytes, 0)
		FROM system.columns
		WHERE database = ? AND data_compressed_bytes > 0
		ORDER BY data_compressed_bytes DESC
		LIMIT 15
	`, db); err == nil {
		for rows.Next() {
			var col ColumnStorageInfo
			if rows.Scan(&col.Table, &col.Column, &col.Type, &col.BytesOnDisk, &col.UncompressedBytes) == nil {
				if col.BytesOnDisk > 0 && col.UncompressedBytes > 0 {
					col.CompressionRatio = math.Round((float64(col.UncompressedBytes)/float64(col.BytesOnDisk))*100) / 100
				} else {
					col.CompressionRatio = 1.0
				}
				if totalColBytes > 0 {
					col.SharePercent = math.Round((float64(col.BytesOnDisk)/float64(totalColBytes))*1000) / 10
				}
				columns = append(columns, col)
			}
		}
		rows.Close()
	}

	// 3. Secondary skipping indexes (tokenbf_v1 bloom filters, minmax, set)
	if rows, err := c.conn.Query(ctx, `
		SELECT
			table,
			name,
			type,
			granularity,
			coalesce(data_compressed_bytes, 0),
			coalesce(data_uncompressed_bytes, 0)
		FROM system.data_skipping_indices
		WHERE database = ?
		ORDER BY data_compressed_bytes DESC
	`, db); err == nil {
		for rows.Next() {
			var idx IndexStorageInfo
			if rows.Scan(&idx.Table, &idx.Name, &idx.Type, &idx.Granularity, &idx.BytesOnDisk, &idx.UncompressedBytes) == nil {
				indexes = append(indexes, idx)
			}
		}
		rows.Close()
	}

	// 4. Active partitions (newest 24 partitions)
	if rows, err := c.conn.Query(ctx, `
		SELECT
			table,
			partition,
			coalesce(sum(rows), 0),
			coalesce(sum(bytes_on_disk), 0),
			coalesce(sum(data_uncompressed_bytes), 0),
			count()
		FROM system.parts
		WHERE database = ? AND active = 1 AND table IN ('syslog_events', 'endpoint_events')
		GROUP BY table, partition
		ORDER BY partition DESC
		LIMIT 24
	`, db); err == nil {
		for rows.Next() {
			var p PartitionStorageInfo
			if rows.Scan(&p.Table, &p.Partition, &p.Rows, &p.BytesOnDisk, &p.UncompressedBytes, &p.Parts) == nil {
				partitions = append(partitions, p)
			}
		}
		rows.Close()
	}

	return tables, columns, indexes, partitions
}

// BuildOptimizationHints inspects real ClickHouse tables, columns, and indexes to estimate reclaimable space.
func BuildOptimizationHints(
	stats *StorageStats,
	tables []TableStorageInfo,
	columns []ColumnStorageInfo,
	indexes []IndexStorageInfo,
) []StorageOptimizationHint {
	var hints []StorageOptimizationHint

	// 1. Duplicate message + raw_message columns
	var msgBytes, rawBytes uint64
	for _, col := range columns {
		if col.Table == "syslog_events" && col.Column == "message" {
			msgBytes = col.BytesOnDisk
		}
		if col.Table == "syslog_events" && col.Column == "raw_message" {
			rawBytes = col.BytesOnDisk
		}
	}
	if msgBytes > 0 && rawBytes > 0 {
		hints = append(hints, StorageOptimizationHint{
			ID:                 "dedup_message_raw",
			Severity:           "high",
			TitleEN:            "Duplicate message & raw_message columns",
			TitleTR:            "Çift message & raw_message sütun depolaması",
			DetailEN:           "Both message and raw_message store near-identical syslog text. Storing empty message when identical to raw_message preserves 5651 verbatim logs while cutting text storage.",
			DetailTR:           "message ve raw_message neredeyse aynı log metnini iki kez saklıyor. raw_message 5651 uyumu için birebir korunup eşleşen message boş bırakılarak ciddi alan kazanılabilir.",
			EstimatedSaveBytes: uint64(float64(msgBytes) * 0.70),
		})
	}

	// 2. Dual GRANULARITY 1 tokenbf_v1 bloom indexes
	var totalBloomBytes uint64
	hasGran1 := false
	hasDupIdxMessage := false
	for _, idx := range indexes {
		if idx.Type == "tokenbf_v1" {
			totalBloomBytes += idx.BytesOnDisk
			if idx.Granularity <= 1 {
				hasGran1 = true
			}
			if idx.Table == "syslog_events" && idx.Name == "idx_message" {
				hasDupIdxMessage = true
			}
		}
	}
	if hasDupIdxMessage || hasGran1 {
		hints = append(hints, StorageOptimizationHint{
			ID:                 "bloom_index_tuning",
			Severity:           "high",
			TitleEN:            "Oversized bloom filter indexes (GRANULARITY 1 / duplicate idx_message)",
			TitleTR:            "Yüksek boyutlu Bloom filtre indeksleri (GRANULARITY 1 / çift indeks)",
			DetailEN:           "Dropping duplicate idx_message and raising tokenbf_v1 GRANULARITY from 1 to 4 cuts secondary index size by ~75% while keeping raw_message token search fast.",
			DetailTR:           "Çift idx_message indeksini kaldırıp tokenbf_v1 GRANULARITY değerini 1'den 4'e çıkarmak indeks boyutunu ~%75 azaltır.",
			EstimatedSaveBytes: uint64(float64(totalBloomBytes) * 0.75),
		})
	}

	// 3. Dead legacy events_per_minute table
	for _, t := range tables {
		if t.Table == "events_per_minute" {
			hints = append(hints, StorageOptimizationHint{
				ID:                 "drop_legacy_events_per_minute",
				Severity:           "warning",
				TitleEN:            "Unused legacy materialized view (events_per_minute)",
				TitleTR:            "Kullanılmayan eski özet tablosu (events_per_minute)",
				DetailEN:           "syslog.events_per_minute is replaced by events_1m and has no TTL, causing unnecessary disk writes and unbounded growth.",
				DetailTR:           "syslog.events_per_minute tablosu artık events_1m ile değiştirilmiştir ve TTL kuralı olmadığı için süresiz büyümektedir.",
				EstimatedSaveBytes: t.BytesOnDisk,
			})
		}
	}

	// 4. Cold-tier ZSTD(9) recompression opportunity
	if stats != nil && stats.TotalBytesOnDisk > 0 && stats.CompressionRatio < 8.0 {
		hints = append(hints, StorageOptimizationHint{
			ID:                 "cold_tier_zstd9",
			Severity:           "info",
			TitleEN:            "Cold-tier ZSTD(9) TTL recompression (>7 days)",
			TitleTR:            "Soğuk katman ZSTD(9) yeniden sıkıştırma (>7 gün)",
			DetailEN:           "Automatically recompressing partitions older than 7 days with ZSTD(9) shrinks historical data by ~15-25% with zero ingestion latency impact.",
			DetailTR:           "7 günden eski bölümlerin arka planda ZSTD(9) ile yeniden sıkıştırılması yazma hızını etkilemeden ~%15-25 ek disk tasarrufu sağlar.",
			EstimatedSaveBytes: uint64(float64(stats.TotalBytesOnDisk) * 0.18),
		})
	}

	return hints
}
