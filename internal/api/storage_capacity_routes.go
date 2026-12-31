package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/syslog-platform/logger/internal/database/clickhouse"
	"github.com/syslog-platform/logger/internal/database/postgres"
)

type archiveDiskSummary struct {
	Directory        string `json:"directory"`
	FileCount        int    `json:"file_count"`
	TimestampFiles   int    `json:"timestamp_files"`
	TotalBytes       uint64 `json:"total_bytes"`
	CustomExportSize uint64 `json:"custom_export_bytes"`
	CustomExportCnt  int    `json:"custom_export_count"`
	SupportTarSize   uint64 `json:"support_tar_bytes"`
	SupportTarCnt    int    `json:"support_tar_count"`
}

// StoredArtifactFile represents a removable archive, custom export, or support TAR bundle on disk.
type StoredArtifactFile struct {
	FileKey        string     `json:"file_key"` // "<category>:<relpath>"
	Category       string     `json:"category"` // custom_export, support_tar, archive_5651, custom_report
	Name           string     `json:"name"`
	RelativePath   string     `json:"relative_path"`
	SizeBytes      uint64     `json:"size_bytes"`
	CreatedAt      time.Time  `json:"created_at"`
	AutoDeleteAt   *time.Time `json:"auto_delete_at,omitempty"`
	ExpiresInHours float64    `json:"expires_in_hours,omitempty"`
}

func (h *Handler) resolveArchiveDir() string {
	if h != nil && h.archEngine != nil && h.archEngine.BaseDir() != "" {
		return h.archEngine.BaseDir()
	}
	if _, err := os.Stat("/opt/syslog-platform/archive"); err == nil {
		return "/opt/syslog-platform/archive"
	}
	return "archive"
}

func resolveSupportBundlesDir() string {
	if _, err := os.Stat("/opt/syslog-platform/data/support_bundles"); err == nil {
		return "/opt/syslog-platform/data/support_bundles"
	}
	if _, err := os.Stat("/opt/syslog-platform/data"); err == nil {
		return "/opt/syslog-platform/data/support_bundles"
	}
	return filepath.Join("data", "support_bundles")
}

func resolveCustomReportsDir() string {
	if _, err := os.Stat("/opt/syslog-platform/data/reports"); err == nil {
		return "/opt/syslog-platform/data/reports"
	}
	if _, err := os.Stat("/opt/syslog-platform/data"); err == nil {
		return "/opt/syslog-platform/data/reports"
	}
	return filepath.Join("data", "reports")
}

func measureArchiveDirectory(dir, supportDir string) archiveDiskSummary {
	summary := archiveDiskSummary{Directory: dir}
	if strings.TrimSpace(dir) != "" {
		if _, err := os.Stat(dir); err == nil {
			exportsPrefix := filepath.Clean(filepath.Join(dir, "exports")) + string(os.PathSeparator)
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d == nil || d.IsDir() {
					return nil
				}
				info, iErr := d.Info()
				if iErr != nil {
					return nil
				}
				sz := uint64(info.Size())
				summary.FileCount++
				summary.TotalBytes += sz
				if strings.HasSuffix(strings.ToLower(d.Name()), ".zd") {
					summary.TimestampFiles++
				}
				if strings.HasPrefix(filepath.Clean(path), exportsPrefix) {
					summary.CustomExportCnt++
					summary.CustomExportSize += sz
				}
				return nil
			})
		}
	}
	if strings.TrimSpace(supportDir) != "" {
		if _, err := os.Stat(supportDir); err == nil {
			_ = filepath.WalkDir(supportDir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d == nil || d.IsDir() {
					return nil
				}
				info, iErr := d.Info()
				if iErr != nil {
					return nil
				}
				summary.SupportTarCnt++
				summary.SupportTarSize += uint64(info.Size())
				return nil
			})
		}
	}
	return summary
}

// PruneExpiredCustomExportsAndReports removes custom exports (<archiveDir>/exports/**),
// saved custom report files (<reportsDir>/**), and in-memory report history older than maxAge (4 days).
// Official hourly 5651 sealed archives outside exports/ are never touched by this automatic cleanup.
func PruneExpiredCustomExportsAndReports(
	ctx context.Context,
	pgDB *postgres.DB,
	archiveDir string,
	reportsDir string,
	maxAge time.Duration,
	now time.Time,
) (deletedFiles int, freedBytes uint64, expiredHistory int) {
	if maxAge <= 0 {
		maxAge = CustomReportRetention
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-maxAge)

	expiredHistory = pruneExpiredReportHistory(now)

	pruneDir := func(root string, cleanArchiveDB bool) {
		if strings.TrimSpace(root) == "" {
			return
		}
		if _, err := os.Stat(root); err != nil {
			return
		}
		var dirs []string
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				if filepath.Clean(path) != filepath.Clean(root) {
					dirs = append(dirs, path)
				}
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return nil
			}
			if info.ModTime().UTC().Before(cutoff) {
				sz := uint64(info.Size())
				if rmErr := os.Remove(path); rmErr == nil {
					deletedFiles++
					freedBytes += sz
					if cleanArchiveDB && pgDB != nil {
						pgDB.DeleteArchiveByPath(ctx, path)
					}
				}
			}
			return nil
		})
		// Remove empty subdirectories deepest-first
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
		for _, d := range dirs {
			_ = os.Remove(d)
		}
	}

	if strings.TrimSpace(archiveDir) != "" {
		pruneDir(filepath.Join(archiveDir, "exports"), true)
	}
	pruneDir(reportsDir, false)
	return deletedFiles, freedBytes, expiredHistory
}

// Default5651ArchiveRetentionDays is the default rolling retention window for on-disk 5651 archives.
const Default5651ArchiveRetentionDays = 30

// parseArchivePathDate extracts YYYY/MM/DD or YYYY-MM-DD / YYYYMMDD date hints from an archive path when available.
func parseArchivePathDate(relSlash string) (time.Time, bool) {
	parts := strings.Split(relSlash, "/")
	for i := 0; i+2 < len(parts); i++ {
		if len(parts[i]) == 4 && len(parts[i+1]) == 2 && len(parts[i+2]) == 2 {
			if t, err := time.Parse("2006/01/02", parts[i]+"/"+parts[i+1]+"/"+parts[i+2]); err == nil {
				return t.UTC(), true
			}
		}
	}
	base := filepath.Base(relSlash)
	for i := 0; i+10 <= len(base); i++ {
		seg := base[i : i+10]
		if seg[4] == '-' && seg[7] == '-' {
			if t, err := time.Parse("2006-01-02", seg); err == nil {
				return t.UTC(), true
			}
		}
	}
	for i := 0; i+8 <= len(base); i++ {
		seg := base[i : i+8]
		if seg[0] == '2' && seg[1] == '0' {
			if t, err := time.Parse("20060102", seg); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

// PruneOld5651Archives deletes 5651 archive files (and their .sha256/.zd/.tst/manifest sidecars)
// older than retentionDays from archiveDir (excluding exports/), plus expired log_archives rows in PostgreSQL.
// When retentionDays <= 0, no 5651 archives are auto-deleted.
func PruneOld5651Archives(ctx context.Context, pgDB *postgres.DB, archiveDir string, retentionDays int, now time.Time) (int, uint64, int64) {
	if retentionDays <= 0 || strings.TrimSpace(archiveDir) == "" {
		return 0, 0, 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	cleanRoot := filepath.Clean(archiveDir)
	if _, err := os.Stat(cleanRoot); err != nil {
		return 0, 0, 0
	}
	exportsPrefix := filepath.Clean(filepath.Join(cleanRoot, "exports")) + string(os.PathSeparator)

	var deletedFiles int
	var freedBytes uint64
	var dirs []string

	_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		cleanPath := filepath.Clean(path)
		if cleanPath == filepath.Clean(filepath.Join(cleanRoot, "exports")) || strings.HasPrefix(cleanPath, exportsPrefix) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if cleanPath != cleanRoot {
				dirs = append(dirs, cleanPath)
			}
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		fileDate := info.ModTime().UTC()
		if rel, rErr := filepath.Rel(cleanRoot, cleanPath); rErr == nil {
			if parsedDate, ok := parseArchivePathDate(filepath.ToSlash(rel)); ok {
				// Use end-of-day for folder/filename date so the 30th day stays intact
				endOfParsedDay := parsedDate.Add(24 * time.Hour)
				if endOfParsedDay.Before(fileDate) {
					fileDate = endOfParsedDay
				}
			}
		}
		if fileDate.Before(cutoff) {
			sz := uint64(info.Size())
			if rmErr := os.Remove(cleanPath); rmErr == nil {
				deletedFiles++
				freedBytes += sz
				if pgDB != nil {
					pgDB.DeleteArchiveByPath(ctx, cleanPath)
				}
			}
		}
		return nil
	})

	// Remove empty YYYY/MM/DD subdirectories deepest-first
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, dir := range dirs {
		_ = os.Remove(dir)
	}

	var dbDeleted int64
	if pgDB != nil {
		dbDeleted = pgDB.DeleteArchivesOlderThan(ctx, cutoff)
	}
	return deletedFiles, freedBytes, dbDeleted
}

func (h *Handler) resolve5651RetentionDays(ctx context.Context) int {
	days := Default5651ArchiveRetentionDays
	if h.pgDB == nil {
		return days
	}
	if settings, err := h.pgDB.GetSettings(ctx); err == nil && settings != nil {
		if v := strings.TrimSpace(settings["archive_retention_days"]); v != "" {
			if parsed, pErr := strconv.Atoi(v); pErr == nil && parsed >= 0 {
				days = parsed
			}
		}
	}
	return days
}

// collectStoredArtifactFiles walks exports, support TAR bundles, custom reports, and 5651 archives.
func collectStoredArtifactFiles(archiveDir, supportDir, reportsDir string, now time.Time) []StoredArtifactFile {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var files []StoredArtifactFile

	addFromRoot := func(root, category string, autoExpire bool, skipSubdir string) {
		if strings.TrimSpace(root) == "" {
			return
		}
		cleanRoot := filepath.Clean(root)
		if _, err := os.Stat(cleanRoot); err != nil {
			return
		}
		skipPrefix := ""
		if skipSubdir != "" {
			skipPrefix = filepath.Clean(filepath.Join(cleanRoot, skipSubdir)) + string(os.PathSeparator)
		}
		_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d == nil || d.IsDir() {
				return nil
			}
			cleanPath := filepath.Clean(path)
			if skipPrefix != "" && strings.HasPrefix(cleanPath, skipPrefix) {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return nil
			}
			rel, rErr := filepath.Rel(cleanRoot, cleanPath)
			if rErr != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			modUTC := info.ModTime().UTC()
			item := StoredArtifactFile{
				FileKey:      category + ":" + relSlash,
				Category:     category,
				Name:         d.Name(),
				RelativePath: relSlash,
				SizeBytes:    uint64(info.Size()),
				CreatedAt:    modUTC,
			}
			if autoExpire {
				exp := modUTC.Add(CustomReportRetention)
				item.AutoDeleteAt = &exp
				hrs := exp.Sub(now).Hours()
				if hrs < 0 {
					hrs = 0
				}
				item.ExpiresInHours = float64(int(hrs*10)) / 10.0
			}
			files = append(files, item)
			return nil
		})
	}

	if strings.TrimSpace(archiveDir) != "" {
		addFromRoot(filepath.Join(archiveDir, "exports"), "custom_export", true, "")
		addFromRoot(archiveDir, "archive_5651", false, "exports")
	}
	addFromRoot(supportDir, "support_tar", false, "")
	addFromRoot(reportsDir, "custom_report", true, "")

	sort.Slice(files, func(i, j int) bool {
		return files[i].CreatedAt.After(files[j].CreatedAt)
	})
	if len(files) > 300 {
		files = files[:300]
	}
	if files == nil {
		files = []StoredArtifactFile{}
	}
	return files
}

// resolveSafeArtifactPath prevents path traversal outside the whitelisted category directory.
func resolveSafeArtifactPath(fileKey, archiveDir, supportDir, reportsDir string) (category, fullPath string, err error) {
	parts := strings.SplitN(strings.TrimSpace(fileKey), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("invalid file_key format")
	}
	category = strings.TrimSpace(parts[0])
	rel := filepath.FromSlash(strings.TrimSpace(parts[1]))

	var baseDir string
	switch category {
	case "custom_export":
		baseDir = filepath.Join(archiveDir, "exports")
	case "support_tar":
		baseDir = supportDir
	case "archive_5651":
		baseDir = archiveDir
	case "custom_report":
		baseDir = reportsDir
	default:
		return "", "", fmt.Errorf("unsupported file category: %s", category)
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", "", err
	}
	absTarget, err := filepath.Abs(filepath.Join(absBase, rel))
	if err != nil {
		return "", "", err
	}
	if absTarget == absBase || !strings.HasPrefix(absTarget, absBase+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("forbidden path outside storage root")
	}
	return category, absTarget, nil
}

// handleStorageCapacity returns full-stack disk consumption (ClickHouse tables/columns/indexes,
// PostgreSQL tables, 5651 archives, OS/other), 5651 log-days coverage, and rolling capacity projections.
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
		sample      clickhouse.RollingRateSample
		logCov5651  clickhouse.LogCoverage5651
		chTables    []clickhouse.TableStorageInfo
		chColumns   []clickhouse.ColumnStorageInfo
		chIndexes   []clickhouse.IndexStorageInfo
		partitions  []clickhouse.PartitionStorageInfo
	)
	if h.chClient != nil {
		sample = h.chClient.MeasureRollingRate(ctx, tenant)
		logCov5651 = h.chClient.GetLogCoverage5651(ctx, tenant)
		chTables, chColumns, chIndexes, partitions = h.chClient.GetClickHouseBreakdown(ctx)
	}

	forecast := clickhouse.ComputeCapacityForecast(stats, sample, fifoThreshold, time.Now().UTC())
	hints := clickhouse.BuildOptimizationHints(stats, chTables, chColumns, chIndexes)

	var pgTotal uint64
	var pgTables []postgres.PGTableStorageInfo
	var archCov5651 postgres.ArchiveCoverage5651
	if h.pgDB != nil {
		pgTotal, pgTables, _ = h.pgDB.GetStorageBreakdown(ctx)
		archCov5651 = h.pgDB.GetArchiveCoverage5651(ctx, tenant)
	}

	archiveDir := h.resolveArchiveDir()
	supportDir := resolveSupportBundlesDir()
	archSummary := measureArchiveDirectory(archiveDir, supportDir)

	totalUsed := uint64(0)
	if stats.TotalDiskBytes > stats.FreeDiskBytes {
		totalUsed = stats.TotalDiskBytes - stats.FreeDiskBytes
	}
	trackedUsed := stats.TotalBytesOnDisk + pgTotal + archSummary.TotalBytes + archSummary.SupportTarSize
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
			"archive_bytes":    archSummary.TotalBytes + archSummary.SupportTarSize,
			"os_other_bytes":   osOtherBytes,
		},
		"log_coverage_5651": map[string]interface{}{
			"has_logs":                   logCov5651.HasLogs,
			"active_days":                logCov5651.ActiveDays,
			"span_days":                  logCov5651.SpanDays,
			"earliest_at":                logCov5651.EarliestAt,
			"latest_at":                  logCov5651.LatestAt,
			"sealed_archive_count":       archCov5651.SealedCount,
			"sealed_archive_days":        archCov5651.SealedDays,
			"sealed_archive_bytes":       archCov5651.SealedTotalBytes,
			"earliest_archive_at":        archCov5651.EarliestArchiveAt,
			"latest_archive_at":          archCov5651.LatestArchiveAt,
			"custom_report_auto_del_days": 4,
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

// handleStorageFilesList lists removable custom exports, support TAR.GZ bundles, custom reports, and 5651 archives.
func (h *Handler) handleStorageFilesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	categoryFilter := strings.TrimSpace(r.URL.Query().Get("category"))
	allFiles := collectStoredArtifactFiles(h.resolveArchiveDir(), resolveSupportBundlesDir(), resolveCustomReportsDir(), time.Now().UTC())

	filtered := make([]StoredArtifactFile, 0, len(allFiles))
	var totalBytes uint64
	for _, f := range allFiles {
		if categoryFilter != "" && categoryFilter != "all" && f.Category != categoryFilter {
			continue
		}
		filtered = append(filtered, f)
		totalBytes += f.SizeBytes
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"files":                       filtered,
		"total_count":                 len(filtered),
		"total_bytes":                 totalBytes,
		"custom_report_auto_del_days": 4,
	})
}

// handleStorageFileDelete removes a specific tar/custom export/archive file or runs a bulk purge to reclaim disk space.
func (h *Handler) handleStorageFileDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		FileKey       string `json:"file_key"`
		Action        string `json:"action"` // purge_custom_exports, purge_support_tars, purge_expired_reports, purge_old_5651_archives
		RetentionDays int    `json:"retention_days,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	archiveDir := h.resolveArchiveDir()
	supportDir := resolveSupportBundlesDir()
	reportsDir := resolveCustomReportsDir()

	// Bulk actions
	switch strings.TrimSpace(req.Action) {
	case "purge_custom_exports":
		deleted, freed, _ := PruneExpiredCustomExportsAndReports(r.Context(), h.pgDB, archiveDir, reportsDir, time.Nanosecond, time.Now().UTC().Add(time.Hour))
		h.recordAudit(r, "STORAGE_BULK_PURGE", "system/storage/exports", "SUCCESS", map[string]interface{}{
			"action":        "purge_custom_exports",
			"deleted_files": deleted,
			"freed_bytes":   freed,
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"deleted_count": deleted,
			"freed_bytes":   freed,
			"action":        "purge_custom_exports",
		})
		return

	case "purge_support_tars":
		deleted := 0
		var freed uint64
		if _, err := os.Stat(supportDir); err == nil {
			_ = filepath.WalkDir(supportDir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d == nil || d.IsDir() {
					return nil
				}
				info, iErr := d.Info()
				if iErr != nil {
					return nil
				}
				sz := uint64(info.Size())
				if rmErr := os.Remove(path); rmErr == nil {
					deleted++
					freed += sz
					if h.pgDB != nil {
						h.pgDB.DeleteSupportBundleByPath(r.Context(), path)
					}
				}
				return nil
			})
		}
		h.recordAudit(r, "STORAGE_BULK_PURGE", "system/storage/support_tars", "SUCCESS", map[string]interface{}{
			"action":        "purge_support_tars",
			"deleted_files": deleted,
			"freed_bytes":   freed,
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"deleted_count": deleted,
			"freed_bytes":   freed,
			"action":        "purge_support_tars",
		})
		return

	case "purge_expired_reports":
		deleted, freed, expHist := PruneExpiredCustomExportsAndReports(r.Context(), h.pgDB, archiveDir, reportsDir, CustomReportRetention, time.Now().UTC())
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"deleted_count":   deleted,
			"freed_bytes":     freed,
			"expired_history": expHist,
			"action":          "purge_expired_reports",
		})
		return

	case "purge_old_5651_archives":
		retDays := req.RetentionDays
		if retDays <= 0 {
			retDays = h.resolve5651RetentionDays(r.Context())
		}
		if retDays <= 0 {
			retDays = Default5651ArchiveRetentionDays
		}
		deleted, freed, dbRows := PruneOld5651Archives(r.Context(), h.pgDB, archiveDir, retDays, time.Now().UTC())
		h.recordAudit(r, "STORAGE_BULK_PURGE", "system/storage/5651_archives", "SUCCESS", map[string]interface{}{
			"action":         "purge_old_5651_archives",
			"retention_days": retDays,
			"deleted_files":  deleted,
			"freed_bytes":    freed,
			"db_rows":        dbRows,
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"deleted_count":  deleted,
			"freed_bytes":    freed,
			"db_rows":        dbRows,
			"retention_days": retDays,
			"action":         "purge_old_5651_archives",
		})
		return
	}

	// Single-file delete
	category, fullPath, err := resolveSafeArtifactPath(req.FileKey, archiveDir, supportDir, reportsDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	info, err := os.Stat(fullPath)
	if err != nil || info.IsDir() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
		return
	}
	freed := uint64(info.Size())
	if err := os.Remove(fullPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed deleting file: " + err.Error()})
		return
	}
	if h.pgDB != nil {
		if category == "support_tar" {
			h.pgDB.DeleteSupportBundleByPath(r.Context(), fullPath)
		} else if category == "custom_export" || category == "archive_5651" {
			h.pgDB.DeleteArchiveByPath(r.Context(), fullPath)
		}
	}

	h.recordAudit(r, "STORAGE_FILE_DELETED", "system/storage/files", "SUCCESS", map[string]interface{}{
		"file_key":    req.FileKey,
		"category":    category,
		"freed_bytes": freed,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"deleted":       true,
		"deleted_count": 1,
		"freed_bytes":   freed,
		"file_key":      req.FileKey,
	})
}

// handleStorageOptimize applies ClickHouse index/TTL/recompression optimizations, prunes
// expired 4-day custom exports/reports, and cleans expired PostgreSQL operational table bloat.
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

	delCustom, freedCustom, expHist := PruneExpiredCustomExportsAndReports(
		ctx, h.pgDB, h.resolveArchiveDir(), resolveCustomReportsDir(), CustomReportRetention, time.Now().UTC(),
	)
	retDays := h.resolve5651RetentionDays(ctx)
	delOld5651, freedOld5651, _ := PruneOld5651Archives(ctx, h.pgDB, h.resolveArchiveDir(), retDays, time.Now().UTC())

	if chErr != nil && chRes == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": chErr.Error()})
		return
	}

	actions := []string{}
	reclaimed := int64(freedCustom) + int64(freedOld5651)
	if chRes != nil {
		actions = append(actions, chRes.Actions...)
		reclaimed += chRes.ReclaimedBytes
	}
	if delCustom > 0 || expHist > 0 {
		actions = append(actions, fmt.Sprintf("Auto-purged %d expired (>4d) custom export/report file(s) and %d report history entry(ies)", delCustom, expHist))
	}
	if delOld5651 > 0 {
		actions = append(actions, fmt.Sprintf("Pruned %d 5651 archive file(s) older than %d days (%d bytes freed)", delOld5651, retDays, freedOld5651))
	}

	h.recordAudit(r, "STORAGE_OPTIMIZED", "system/storage", "SUCCESS", map[string]interface{}{
		"reclaimed_bytes": reclaimed,
		"actions":         actions,
		"pg_pruned":       pgRes,
		"custom_purged":   delCustom,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":        "optimized",
		"clickhouse":    chRes,
		"postgres":      pgRes,
		"custom_purged": delCustom,
		"custom_freed":  freedCustom,
		"actions":       actions,
	})
}

// startStorageHygieneLoop runs hourly 4-day auto-expiry of custom exports & reports
// and daily cleanup of bounded PostgreSQL operational tables.
func (h *Handler) startStorageHygieneLoop(ctx context.Context) {
	go func() {
		// Initial 4-day custom export/report cleanup shortly after boot
		initTimer := time.NewTimer(15 * time.Second)
		select {
		case <-ctx.Done():
			initTimer.Stop()
			return
		case <-initTimer.C:
			// One-time migration: switch existing default interval from hourly -> daily once
			if h.pgDB != nil {
				mCtx, mCancel := context.WithTimeout(ctx, 5*time.Second)
				if settings, err := h.pgDB.GetSettings(mCtx); err == nil && settings != nil {
					if settings["archive_daily_default_v1"] != "done" {
						_ = h.pgDB.SaveSetting(mCtx, "archive_interval", "daily")
						if strings.TrimSpace(settings["archive_retention_days"]) == "" {
							_ = h.pgDB.SaveSetting(mCtx, "archive_retention_days", strconv.Itoa(Default5651ArchiveRetentionDays))
						}
						_ = h.pgDB.SaveSetting(mCtx, "archive_daily_default_v1", "done")
						log.Printf("[Storage Hygiene] Migrated default 5651 archive interval to daily and retention to %d days", Default5651ArchiveRetentionDays)
					}
				}
				mCancel()
			}

			del, freed, hist := PruneExpiredCustomExportsAndReports(ctx, h.pgDB, h.resolveArchiveDir(), resolveCustomReportsDir(), CustomReportRetention, time.Now().UTC())
			if del > 0 || hist > 0 {
				log.Printf("[Storage Hygiene] Startup 4-day cleanup removed %d custom export/report file(s) (%d bytes) and %d expired report records", del, freed, hist)
			}

			retDays := h.resolve5651RetentionDays(ctx)
			del5651, freed5651, db5651 := PruneOld5651Archives(ctx, h.pgDB, h.resolveArchiveDir(), retDays, time.Now().UTC())
			if del5651 > 0 || db5651 > 0 {
				log.Printf("[Storage Hygiene] Startup %d-day 5651 retention removed %d file(s) (%d bytes) and %d catalog row(s)", retDays, del5651, freed5651, db5651)
			}

			// One-time throttled ClickHouse historical compaction (runs once on upgrade to deduplicate & ZSTD(3)-compact existing parts)
			if h.chClient != nil && h.pgDB != nil {
				cCtx, cCancel := context.WithTimeout(ctx, 5*time.Second)
				alreadyDone := false
				if settings, err := h.pgDB.GetSettings(cCtx); err == nil && settings != nil && settings["ch_retroactive_compact_v1"] == "done" {
					alreadyDone = true
				}
				cCancel()
				if !alreadyDone {
					go func() {
						delay := time.NewTimer(30 * time.Second)
						select {
						case <-ctx.Done():
							delay.Stop()
							return
						case <-delay.C:
							started, _ := h.startClickHouseHistoricalCompactionJob(true)
							if started {
								log.Printf("[Storage Hygiene] Triggered one-time throttled ClickHouse historical compaction job")
							}
						}
					}()
				}
			}
		}

		hourlyTicker := time.NewTicker(1 * time.Hour)
		dailyTicker := time.NewTicker(24 * time.Hour)
		defer hourlyTicker.Stop()
		defer dailyTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-hourlyTicker.C:
				del, freed, hist := PruneExpiredCustomExportsAndReports(ctx, h.pgDB, h.resolveArchiveDir(), resolveCustomReportsDir(), CustomReportRetention, time.Now().UTC())
				if del > 0 || hist > 0 {
					log.Printf("[Storage Hygiene] 4-day auto-expiry removed %d custom export/report file(s) (%d bytes) and %d expired report records", del, freed, hist)
				}
			case <-dailyTicker.C:
				retDays := h.resolve5651RetentionDays(ctx)
				del5651, freed5651, db5651 := PruneOld5651Archives(ctx, h.pgDB, h.resolveArchiveDir(), retDays, time.Now().UTC())
				if del5651 > 0 || db5651 > 0 {
					log.Printf("[Storage Hygiene] Daily %d-day 5651 retention removed %d file(s) (%d bytes) and %d catalog row(s)", retDays, del5651, freed5651, db5651)
				}
				if h.pgDB == nil {
					continue
				}
				runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				res, _ := h.pgDB.PruneOperationalTables(runCtx, 30, 90, 180)
				cancel()
				total := res.TasksDeleted + res.SessionsDeleted + res.FIMEventsPruned + res.USBEventsPruned + res.NetConnsPruned + res.DNSQueriesPruned
				if total > 0 {
					log.Printf("[Storage Hygiene] Pruned %d expired PostgreSQL operational rows (tasks=%d, sessions=%d, fim=%d, usb=%d, net=%d, dns=%d)",
						total, res.TasksDeleted, res.SessionsDeleted, res.FIMEventsPruned, res.USBEventsPruned, res.NetConnsPruned, res.DNSQueriesPruned)
				}
			}
		}
	}()
}
