package api

import (
	"context"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/syslog-platform/logger/internal/database/clickhouse"
	"github.com/syslog-platform/logger/internal/database/postgres"
)

type archiveDiskSummary struct {
	Directory      string `json:"directory"`
	FileCount      int    `json:"file_count"`
	TimestampFiles int    `json:"timestamp_files"`
	TotalBytes     uint64 `json:"total_bytes"`
}

func measureArchiveDirectory(dir string) archiveDiskSummary {
	summary := archiveDiskSummary{Directory: dir}
	if strings.TrimSpace(dir) == "" {
		return summary
	}
	if _, err := os.Stat(dir); err != nil {
		return summary
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		summary.FileCount++
		summary.TotalBytes += uint64(info.Size())
		if strings.HasSuffix(strings.ToLower(d.Name()), ".zd") {
			summary.TimestampFiles++
		}
		return nil
	})
	return summary
}

// handleStorageCapacity returns full-stack disk consumption (ClickHouse tables/columns/indexes,
// PostgreSQL tables, 5651 archives, OS/other) and exact rolling-window capacity projections.
func (h *Handler) handleStorageCapacity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()

	var stats *clickhouse.StorageStats
	if h.chClient != nil {
		if s, err := h.chClient.GetStorageStats(ctx); err == nil {
			stats = s
		}
	}
	if stats == nil {
		stats = &clickhouse.StorageStats{CompressionRatio: 1.0}
	}

	fifoThreshold := 85.0
	if h.pgDB != nil {
		if settings, err := h.pgDB.GetSettings(ctx); err == nil {
			if tStr, ok := settings["storage_fifo_threshold_pct"]; ok {
				if tVal, pErr := strconv.ParseFloat(tStr, 64); pErr == nil && tVal > 10 && tVal <= 99 {
					fifoThreshold = tVal
				}
			}
		}
	}

	tenant := h.tenantScope(r)

	var (
		sample     clickhouse.RollingRateSample
		chTables   []clickhouse.TableStorageInfo
		chColumns  []clickhouse.ColumnStorageInfo
		chIndexes  []clickhouse.IndexStorageInfo
		partitions []clickhouse.PartitionStorageInfo
	)
	if h.chClient != nil {
		sample = h.chClient.MeasureRollingRate(ctx, tenant)
		chTables, chColumns, chIndexes, partitions = h.chClient.GetClickHouseBreakdown(ctx)
	}

	forecast := clickhouse.ComputeCapacityForecast(stats, sample, fifoThreshold, time.Now().UTC())
	hints := clickhouse.BuildOptimizationHints(stats, chTables, chColumns, chIndexes)

	var pgTotal uint64
	var pgTables []postgres.PGTableStorageInfo
	if h.pgDB != nil {
		pgTotal, pgTables, _ = h.pgDB.GetStorageBreakdown(ctx)
	}

	archiveDir := "/opt/syslog-platform/archive"
	if h.archEngine != nil && h.archEngine.BaseDir() != "" {
		archiveDir = h.archEngine.BaseDir()
	} else if _, err := os.Stat(archiveDir); err != nil {
		archiveDir = "archive"
	}
	archSummary := measureArchiveDirectory(archiveDir)

	totalUsed := uint64(0)
	if stats.TotalDiskBytes > stats.FreeDiskBytes {
		totalUsed = stats.TotalDiskBytes - stats.FreeDiskBytes
	}
	trackedUsed := stats.TotalBytesOnDisk + pgTotal + archSummary.TotalBytes
	osOtherBytes := uint64(0)
	if totalUsed > trackedUsed {
		osOtherBytes = totalUsed - trackedUsed
	}

	if chTables == nil {
		chTables = []clickhouse.TableStorageInfo{}
	}
	if chColumns == nil {
		chColumns = []clickhouse.ColumnStorageInfo{}
	}
	if chIndexes == nil {
		chIndexes = []clickhouse.IndexStorageInfo{}
	}
	if partitions == nil {
		partitions = []clickhouse.PartitionStorageInfo{}
	}
	if pgTables == nil {
		pgTables = []postgres.PGTableStorageInfo{}
	}
	if hints == nil {
		hints = []clickhouse.StorageOptimizationHint{}
	}

	var totalEstSavings uint64
	for _, hint := range hints {
		totalEstSavings += hint.EstimatedSaveBytes
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"disk": map[string]interface{}{
			"total_bytes":            stats.TotalDiskBytes,
			"free_bytes":             stats.FreeDiskBytes,
			"used_bytes":             totalUsed,
			"usable_target_bytes":    forecast.UsableDiskBytes,
			"remaining_usable_bytes": forecast.RemainingUsableBytes,
			"fifo_reserve_bytes":     forecast.FIFOReserveBytes,
			"usage_percent":          stats.DiskUsagePercent,
			"fifo_threshold_percent": fifoThreshold,
		},
		"consumers": map[string]interface{}{
			"clickhouse_bytes": stats.TotalBytesOnDisk,
			"postgres_bytes":   pgTotal,
			"archive_bytes":    archSummary.TotalBytes,
			"os_other_bytes":   osOtherBytes,
		},
		"forecast":                forecast,
		"clickhouse_tables":       chTables,
		"clickhouse_columns":      chColumns,
		"clickhouse_indexes":      chIndexes,
		"clickhouse_partitions":   partitions,
		"postgres_tables":         pgTables,
		"archives":                archSummary,
		"optimization_hints":      hints,
		"estimated_savings_bytes": totalEstSavings,
	})
}

// handleStorageOptimize applies ClickHouse index/TTL/recompression optimizations and prunes
// expired PostgreSQL operational table bloat (Root Super Admin only).
func (h *Handler) handleStorageOptimize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := contextWithTimeout(r, 90*time.Second)
	defer cancel()

	var chRes *clickhouse.StorageOptimizationResult
	var chErr error
	if h.chClient != nil {
		chRes, chErr = h.chClient.OptimizeStorage(ctx)
	}

	var pgRes postgres.PGPruneResult
	if h.pgDB != nil {
		pgRes, _ = h.pgDB.PruneOperationalTables(ctx, 30, 90, 180)
	}

	if chErr != nil && chRes == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": chErr.Error()})
		return
	}

	actions := []string{}
	reclaimed := int64(0)
	if chRes != nil {
		actions = append(actions, chRes.Actions...)
		reclaimed = chRes.ReclaimedBytes
	}

	h.recordAudit(r, "STORAGE_OPTIMIZED", "system/storage", "SUCCESS", map[string]interface{}{
		"reclaimed_bytes": reclaimed,
		"actions":         actions,
		"pg_pruned":       pgRes,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":     "optimized",
		"clickhouse": chRes,
		"postgres":   pgRes,
		"actions":    actions,
	})
}

// startStorageHygieneLoop runs a lightweight daily cleanup of bounded PostgreSQL operational tables.
func (h *Handler) startStorageHygieneLoop(ctx context.Context) {
	if h.pgDB == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				res, _ := h.pgDB.PruneOperationalTables(runCtx, 30, 90, 180)
				cancel()
				total := res.TasksDeleted + res.SessionsDeleted + res.FIMEventsPruned + res.USBEventsPruned
				if total > 0 {
					log.Printf("[Storage Hygiene] Pruned %d expired PostgreSQL operational rows (tasks=%d, sessions=%d, fim=%d, usb=%d)",
						total, res.TasksDeleted, res.SessionsDeleted, res.FIMEventsPruned, res.USBEventsPruned)
				}
			}
		}
	}()
}
