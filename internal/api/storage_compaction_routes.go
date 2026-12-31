package api

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/syslog-platform/logger/internal/archive"
	"github.com/syslog-platform/logger/internal/database/clickhouse"
)

// CompactionJobStatus tracks the live state of an asynchronous ClickHouse historical compaction run.
type CompactionJobStatus struct {
	State      string                                 `json:"state"` // idle, running, completed, failed
	Stage      string                                 `json:"stage,omitempty"`
	Percent    int                                    `json:"percent"`
	Message    string                                 `json:"message,omitempty"`
	StartedAt  *time.Time                             `json:"started_at,omitempty"`
	FinishedAt *time.Time                             `json:"finished_at,omitempty"`
	Error      string                                 `json:"error,omitempty"`
	Result     *clickhouse.HistoricalCompactionResult `json:"result,omitempty"`
}

var (
	compactionJobMu sync.RWMutex
	compactionJob   = CompactionJobStatus{State: "idle"}
)

func getCompactionJobStatus() CompactionJobStatus {
	compactionJobMu.RLock()
	defer compactionJobMu.RUnlock()
	cp := compactionJob
	return cp
}

// handleStorageCompressionSettings gets or updates 5651 archive compression, compact JSONL, and interval settings.
// GET /api/v1/system/storage/compression-settings (authenticated)
// PUT /api/v1/system/storage/compression-settings (Root Super Admin)
func (h *Handler) handleStorageCompressionSettings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	switch r.Method {
	case http.MethodGet:
		cfg := archive.DefaultCompressionSettings()
		if h.archEngine != nil {
			cfg = h.archEngine.GetCompressionSettings(ctx)
		} else if h.pgDB != nil {
			if settings, err := h.pgDB.GetSettings(ctx); err == nil && settings != nil {
				if v := strings.ToLower(strings.TrimSpace(settings["archive_compression"])); v == archive.CompressionGzip || v == archive.CompressionZstd {
					cfg.Format = v
				}
				if v := strings.ToLower(strings.TrimSpace(settings["archive_compact_jsonl"])); v == "false" || v == "0" {
					cfg.CompactJSONL = false
				}
				if v := strings.ToLower(strings.TrimSpace(settings["archive_interval"])); v == "daily" || v == "hourly" {
					cfg.Interval = v
				}
				if v := strings.TrimSpace(settings["archive_retention_days"]); v != "" {
					if d, err := strconv.Atoi(v); err == nil && d >= 0 {
						cfg.RetentionDays = d
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, cfg)

	case http.MethodPut, http.MethodPost:
		var req archive.CompressionSettings
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		fmtVal := strings.ToLower(strings.TrimSpace(req.Format))
		if fmtVal != archive.CompressionZstd && fmtVal != archive.CompressionGzip {
			fmtVal = archive.CompressionZstd
		}
		intVal := strings.ToLower(strings.TrimSpace(req.Interval))
		if intVal != "hourly" && intVal != "daily" {
			intVal = "daily"
		}
		retDays := req.RetentionDays
		if retDays < 0 {
			retDays = 30
		}
		compactStr := "true"
		if !req.CompactJSONL {
			compactStr = "false"
		}
		if h.pgDB != nil {
			for k, v := range map[string]string{
				"archive_compression":    fmtVal,
				"archive_compact_jsonl":  compactStr,
				"archive_interval":       intVal,
				"archive_retention_days": strconv.Itoa(retDays),
			} {
				if err := h.pgDB.SaveSetting(ctx, k, v); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed saving compression settings: " + err.Error()})
					return
				}
			}
		}
		h.recordAudit(r, "STORAGE_COMPRESSION_SETTINGS_UPDATED", "system/storage/compression-settings", "SUCCESS", map[string]interface{}{
			"archive_compression":    fmtVal,
			"archive_compact_jsonl":  req.CompactJSONL,
			"archive_interval":       intVal,
			"archive_retention_days": retDays,
		})
		writeJSON(w, http.StatusOK, archive.CompressionSettings{
			Format:        fmtVal,
			CompactJSONL:  req.CompactJSONL,
			Interval:      intVal,
			RetentionDays: retDays,
		})

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// startClickHouseHistoricalCompactionJob launches the throttled ClickHouse historical compaction job
// if not already running. Returns (started, currentStatus).
func (h *Handler) startClickHouseHistoricalCompactionJob(markSettingDone bool) (bool, CompactionJobStatus) {
	if h.chClient == nil {
		return false, getCompactionJobStatus()
	}
	compactionJobMu.Lock()
	if compactionJob.State == "running" {
		snap := compactionJob
		compactionJobMu.Unlock()
		return false, snap
	}
	now := time.Now().UTC()
	compactionJob = CompactionJobStatus{
		State:     "running",
		Stage:     "init",
		Percent:   2,
		Message:   "Starting throttled ClickHouse historical compaction...",
		StartedAt: &now,
	}
	snap := compactionJob
	compactionJobMu.Unlock()

	go func() {
		jobCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()

		res, err := h.chClient.CompactHistoricalData(jobCtx, func(stage string, pct int, msg string) {
			compactionJobMu.Lock()
			compactionJob.Stage = stage
			compactionJob.Percent = pct
			compactionJob.Message = msg
			compactionJobMu.Unlock()
		})

		fin := time.Now().UTC()
		compactionJobMu.Lock()
		compactionJob.FinishedAt = &fin
		compactionJob.Result = res
		if err != nil {
			compactionJob.State = "failed"
			compactionJob.Error = err.Error()
		} else {
			compactionJob.State = "completed"
			compactionJob.Percent = 100
			compactionJob.Stage = "done"
			compactionJob.Message = "Historical ClickHouse compaction completed"
		}
		compactionJobMu.Unlock()

		if err == nil {
			if res != nil {
				log.Printf("[Storage Compaction] ClickHouse historical compaction finished: before=%d after=%d reclaimed=%d deduped=%d partitions=%d",
					res.BytesBefore, res.BytesAfter, res.ReclaimedBytes, res.DedupedRows, res.PartitionsCompacted)
			}
			if markSettingDone && h.pgDB != nil {
				sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = h.pgDB.SaveSetting(sCtx, "ch_retroactive_compact_v1", "done")
				sCancel()
			}
		} else {
			log.Printf("[Storage Compaction] ClickHouse historical compaction error: %v", err)
		}
	}()

	return true, snap
}

// handleStorageCompactHistory runs or reports status of the throttled ClickHouse historical compaction job.
// GET  /api/v1/system/storage/compact-history -> returns current CompactionJobStatus
// POST /api/v1/system/storage/compact-history -> launches background compaction job (Root Super Admin)
func (h *Handler) handleStorageCompactHistory(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, getCompactionJobStatus())
		return

	case http.MethodPost:
		if h.chClient == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ClickHouse client unavailable"})
			return
		}
		started, snap := h.startClickHouseHistoricalCompactionJob(true)
		if !started {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"error":  "historical compaction job is already running",
				"status": snap,
			})
			return
		}
		h.recordAudit(r, "STORAGE_COMPACT_HISTORY_STARTED", "system/storage/compact-history", "SUCCESS", nil)
		writeJSON(w, http.StatusAccepted, snap)

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handleStorageRecompressArchives transcodes existing .jsonl.gz / _evidence.log.gz archives to Zstandard (.zst).
// Real KamuSM-sealed archives are strictly protected by default (allow_reseal=false).
// POST /api/v1/system/storage/recompress-archives
func (h *Handler) handleStorageRecompressArchives(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.archEngine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "archive engine unavailable"})
		return
	}

	var req struct {
		AllowReseal  bool  `json:"allow_reseal"`
		CompactJSONL *bool `json:"compact_jsonl"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	compact := true
	if req.CompactJSONL != nil {
		compact = *req.CompactJSONL
	}

	ctx, cancel := contextWithTimeout(r, 15*time.Minute)
	defer cancel()

	res, err := h.archEngine.RecompressExistingArchives(ctx, req.AllowReseal, compact)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "STORAGE_ARCHIVES_RECOMPRESSED", "system/storage/recompress-archives", "SUCCESS", map[string]interface{}{
		"allow_reseal":         req.AllowReseal,
		"recompressed_count":   res.RecompressedCount,
		"skipped_sealed_count": res.SkippedSealedCount,
		"reclaimed_bytes":      res.ReclaimedBytes,
	})

	writeJSON(w, http.StatusOK, res)
}

// handleStorageReclaimPostgres prunes expired operational telemetry & resolved SIEM alerts,
// trims oversized evidence payloads, and runs VACUUM (or opt-in VACUUM FULL) to shrink disk usage.
// POST /api/v1/system/storage/reclaim-postgres
func (h *Handler) handleStorageReclaimPostgres(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.pgDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PostgreSQL unavailable"})
		return
	}

	var req struct {
		SIEMResolvedDays int  `json:"siem_resolved_days"`
		DeepVacuumFull   bool `json:"deep_vacuum_full"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.SIEMResolvedDays <= 0 {
		req.SIEMResolvedDays = 30
	}

	ctx, cancel := contextWithTimeout(r, 10*time.Minute)
	defer cancel()

	res, err := h.pgDB.ReclaimPostgresStorage(ctx, req.SIEMResolvedDays, req.DeepVacuumFull)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "STORAGE_POSTGRES_RECLAIMED", "system/storage/reclaim-postgres", "SUCCESS", map[string]interface{}{
		"vacuum_mode":     res.VacuumMode,
		"reclaimed_bytes": res.ReclaimedBytes,
		"pruned":          res.Pruned,
	})

	writeJSON(w, http.StatusOK, res)
}
