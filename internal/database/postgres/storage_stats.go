package postgres

import (
	"context"
	"fmt"
	"time"
)

// PGTableStorageInfo describes a PostgreSQL table's total on-disk footprint (table + indexes + TOAST).
type PGTableStorageInfo struct {
	TableName  string `json:"table_name"`
	TotalBytes uint64 `json:"total_bytes"`
	LiveRows   int64  `json:"live_rows"`
}

// ArchiveCoverage5651 summarizes sealed 5651 legal archive coverage in PostgreSQL log_archives.
type ArchiveCoverage5651 struct {
	SealedCount       int64      `json:"sealed_count"`
	SealedDays        int64      `json:"sealed_days"`
	SealedTotalBytes  int64      `json:"sealed_total_bytes"`
	EarliestArchiveAt *time.Time `json:"earliest_archive_at,omitempty"`
	LatestArchiveAt   *time.Time `json:"latest_archive_at,omitempty"`
}

// PGPruneResult summarizes rows pruned from bounded operational tables.
type PGPruneResult struct {
	TasksDeleted         int64 `json:"tasks_deleted"`
	SessionsDeleted      int64 `json:"sessions_deleted"`
	FIMEventsPruned      int64 `json:"fim_events_pruned"`
	USBEventsPruned      int64 `json:"usb_events_pruned"`
	NetConnsPruned       int64 `json:"net_conns_pruned"`
	DNSQueriesPruned     int64 `json:"dns_queries_pruned"`
	SIEMAlertsPruned     int64 `json:"siem_alerts_pruned"`
	SIEMEvidenceTrimmed  int64 `json:"siem_evidence_trimmed"`
}

// PGReclaimResult reports PostgreSQL pruning + VACUUM physical disk reclamation results.
type PGReclaimResult struct {
	BytesBefore    uint64        `json:"bytes_before"`
	BytesAfter     uint64        `json:"bytes_after"`
	ReclaimedBytes int64         `json:"reclaimed_bytes"`
	VacuumMode     string        `json:"vacuum_mode"`
	Pruned         PGPruneResult `json:"pruned"`
	Actions        []string      `json:"actions"`
	DurationMs     int64         `json:"duration_ms"`
}

// GetArchiveCoverage5651 counts distinct days and total bytes of sealed 5651 archives.
func (db *DB) GetArchiveCoverage5651(ctx context.Context, tenantSlug string) ArchiveCoverage5651 {
	var cov ArchiveCoverage5651
	if db == nil || db.pool == nil {
		return cov
	}
	var earliest, latest *time.Time
	_ = db.pool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(DISTINCT DATE(start_timestamp AT TIME ZONE 'UTC')),
			COALESCE(SUM(archive_size), 0),
			MIN(start_timestamp),
			MAX(end_timestamp)
		FROM log_archives
		WHERE ($1 = '' OR $1 = 'all' OR tenant_slug = $1)
	`, tenantSlug).Scan(&cov.SealedCount, &cov.SealedDays, &cov.SealedTotalBytes, &earliest, &latest)
	cov.EarliestArchiveAt = earliest
	cov.LatestArchiveAt = latest
	return cov
}

// DeleteArchiveByPath removes matching log_archives metadata rows when an archive or export file is deleted.
func (db *DB) DeleteArchiveByPath(ctx context.Context, fullPath string) {
	if db == nil || db.pool == nil || fullPath == "" {
		return
	}
	_, _ = db.pool.Exec(ctx, `DELETE FROM log_archives WHERE archive_path = $1`, fullPath)
}

// DeleteArchivesOlderThan removes log_archives rows whose time window ended before cutoff.
func (db *DB) DeleteArchivesOlderThan(ctx context.Context, cutoff time.Time) int64 {
	if db == nil || db.pool == nil {
		return 0
	}
	tag, err := db.pool.Exec(ctx, `DELETE FROM log_archives WHERE end_timestamp < $1`, cutoff)
	if err != nil {
		return 0
	}
	return tag.RowsAffected()
}

// UpdateArchiveCompressionMetadata updates archive path, compressed byte size, and SHA-256 after safe recompression.
func (db *DB) UpdateArchiveCompressionMetadata(ctx context.Context, id string, newPath string, newSize int64, newHash string) error {
	if db == nil || db.pool == nil {
		return nil
	}
	_, err := db.pool.Exec(ctx, `
		UPDATE log_archives
		SET archive_path = $2,
		    archive_size = $3,
		    hash_value = $4
		WHERE id = $1
	`, id, newPath, newSize, newHash)
	return err
}

// DeleteSupportBundleByPath removes matching support_bundles metadata rows when a diagnostic tar.gz is deleted.
func (db *DB) DeleteSupportBundleByPath(ctx context.Context, fullPath string) {
	if db == nil || db.pool == nil || fullPath == "" {
		return
	}
	_, _ = db.pool.Exec(ctx, `DELETE FROM support_bundles WHERE file_path = $1`, fullPath)
}

// GetStorageBreakdown returns total PostgreSQL database size and top 10 largest tables.
func (db *DB) GetStorageBreakdown(ctx context.Context) (uint64, []PGTableStorageInfo, error) {
	if db == nil || db.pool == nil {
		return 0, nil, nil
	}

	var totalBytes uint64
	if err := db.pool.QueryRow(ctx, `SELECT COALESCE(pg_database_size(current_database()), 0)`).Scan(&totalBytes); err != nil {
		return 0, nil, err
	}

	rows, err := db.pool.Query(ctx, `
		SELECT
			relname,
			COALESCE(pg_total_relation_size(relid), 0) AS total_bytes,
			COALESCE(n_live_tup, 0) AS live_rows
		FROM pg_stat_user_tables
		ORDER BY total_bytes DESC
		LIMIT 10
	`)
	if err != nil {
		return totalBytes, nil, nil
	}
	defer rows.Close()

	var tables []PGTableStorageInfo
	for rows.Next() {
		var t PGTableStorageInfo
		if rows.Scan(&t.TableName, &t.TotalBytes, &t.LiveRows) == nil {
			tables = append(tables, t)
		}
	}
	return totalBytes, tables, nil
}

// PruneOperationalTables enforces retention bounds on high-churn PostgreSQL operational tables
// (completed endpoint tasks, closed remote sessions, and old FIM/USB event history).
func (db *DB) PruneOperationalTables(ctx context.Context, taskDays, sessionDays, eventDays int) (PGPruneResult, error) {
	var res PGPruneResult
	if db == nil || db.pool == nil {
		return res, nil
	}
	if taskDays <= 0 {
		taskDays = 30
	}
	if sessionDays <= 0 {
		sessionDays = 90
	}
	if eventDays <= 0 {
		eventDays = 180
	}

	if tag, err := db.pool.Exec(ctx, fmt.Sprintf(`
		DELETE FROM endpoint_tasks
		WHERE status IN ('completed', 'failed', 'cancelled')
		  AND scheduled_at < NOW() - INTERVAL '%d days'
	`, taskDays)); err == nil {
		res.TasksDeleted = tag.RowsAffected()
	}

	if tag, err := db.pool.Exec(ctx, fmt.Sprintf(`
		DELETE FROM remote_access_sessions
		WHERE status IN ('closed', 'failed', 'terminated')
		  AND started_at < NOW() - INTERVAL '%d days'
	`, sessionDays)); err == nil {
		res.SessionsDeleted = tag.RowsAffected()
	}

	if tag, err := db.pool.Exec(ctx, fmt.Sprintf(`
		DELETE FROM endpoint_fim_events
		WHERE detected_at < NOW() - INTERVAL '%d days'
	`, eventDays)); err == nil {
		res.FIMEventsPruned = tag.RowsAffected()
	}

	if tag, err := db.pool.Exec(ctx, fmt.Sprintf(`
		DELETE FROM endpoint_usb_events
		WHERE event_time < NOW() - INTERVAL '%d days'
	`, eventDays)); err == nil {
		res.USBEventsPruned = tag.RowsAffected()
	}

	// Keep high-volume endpoint telemetry tables (network flows & DNS queries) bounded to 14 days
	if tag, err := db.pool.Exec(ctx, `
		DELETE FROM endpoint_network_connections
		WHERE timestamp < NOW() - INTERVAL '14 days'
	`); err == nil {
		res.NetConnsPruned = tag.RowsAffected()
	}
	if tag, err := db.pool.Exec(ctx, `
		DELETE FROM endpoint_dns_queries
		WHERE timestamp < NOW() - INTERVAL '14 days'
	`); err == nil {
		res.DNSQueriesPruned = tag.RowsAffected()
	}

	return res, nil
}

// ReclaimPostgresStorage prunes expired operational telemetry & resolved SIEM alerts,
// trims oversized alert evidence payloads, and runs VACUUM (or VACUUM FULL) to return freed pages to the OS.
func (db *DB) ReclaimPostgresStorage(ctx context.Context, siemResolvedDays int, deepVacuumFull bool) (*PGReclaimResult, error) {
	start := time.Now()
	out := &PGReclaimResult{
		VacuumMode: "VACUUM ANALYZE",
		Actions:    []string{},
	}
	if db == nil || db.pool == nil {
		return out, fmt.Errorf("postgres unavailable")
	}
	if siemResolvedDays <= 0 {
		siemResolvedDays = 30
	}

	out.BytesBefore, _, _ = db.GetStorageBreakdown(ctx)

	pruned, _ := db.PruneOperationalTables(ctx, 30, 90, 180)

	// Prune old resolved/closed/ignored SIEM alerts beyond retention window
	if tag, err := db.pool.Exec(ctx, fmt.Sprintf(`
		DELETE FROM siem_alerts
		WHERE status IN ('RESOLVED', 'CLOSED', 'IGNORED')
		  AND last_seen < NOW() - INTERVAL '%d days'
	`, siemResolvedDays)); err == nil {
		pruned.SIEMAlertsPruned = tag.RowsAffected()
	}

	// Cap oversized evidence_logs JSON arrays (> 5 entries) on alerts older than 3 days to curb TOAST bloat
	if tag, err := db.pool.Exec(ctx, `
		UPDATE siem_alerts
		SET evidence_logs = (
			SELECT jsonb_agg(elem)
			FROM (
				SELECT elem
				FROM jsonb_array_elements(evidence_logs::jsonb) WITH ORDINALITY AS t(elem, ord)
				WHERE ord <= 5
			) sub
		)::text
		WHERE last_seen < NOW() - INTERVAL '3 days'
		  AND evidence_logs IS NOT NULL
		  AND length(evidence_logs) > 4096
		  AND left(ltrim(evidence_logs), 1) = '['
	`); err == nil {
		pruned.SIEMEvidenceTrimmed = tag.RowsAffected()
	}

	out.Pruned = pruned
	if pruned.NetConnsPruned > 0 || pruned.DNSQueriesPruned > 0 {
		out.Actions = append(out.Actions, fmt.Sprintf("Pruned %d network flows & %d DNS queries (>14d)", pruned.NetConnsPruned, pruned.DNSQueriesPruned))
	}
	if pruned.SIEMAlertsPruned > 0 {
		out.Actions = append(out.Actions, fmt.Sprintf("Pruned %d resolved/closed SIEM alerts (>%dd)", pruned.SIEMAlertsPruned, siemResolvedDays))
	}
	if pruned.SIEMEvidenceTrimmed > 0 {
		out.Actions = append(out.Actions, fmt.Sprintf("Trimmed oversized evidence_logs on %d historical SIEM alerts", pruned.SIEMEvidenceTrimmed))
	}

	tables := []string{
		"siem_alerts",
		"endpoint_network_connections",
		"endpoint_dns_queries",
		"endpoint_vulnerability_findings",
		"endpoint_fim_events",
		"endpoint_usb_events",
		"endpoint_tasks",
		"log_archives",
	}
	vacCmd := "VACUUM (ANALYZE)"
	if deepVacuumFull {
		vacCmd = "VACUUM (FULL, ANALYZE)"
		out.VacuumMode = "VACUUM FULL ANALYZE"
	}
	vacuumed := 0
	for _, tbl := range tables {
		if ctx.Err() != nil {
			break
		}
		if _, err := db.pool.Exec(ctx, fmt.Sprintf("%s %s", vacCmd, tbl)); err == nil {
			vacuumed++
		}
	}
	out.Actions = append(out.Actions, fmt.Sprintf("Ran %s on %d PostgreSQL table(s)", out.VacuumMode, vacuumed))

	out.BytesAfter, _, _ = db.GetStorageBreakdown(ctx)
	out.ReclaimedBytes = int64(out.BytesBefore) - int64(out.BytesAfter)
	out.DurationMs = time.Since(start).Milliseconds()
	return out, nil
}
