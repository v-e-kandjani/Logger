package postgres

import (
	"context"
)

// PGTableStorageInfo describes a PostgreSQL table's total on-disk footprint (table + indexes + TOAST).
type PGTableStorageInfo struct {
	TableName  string `json:"table_name"`
	TotalBytes uint64 `json:"total_bytes"`
	LiveRows   int64  `json:"live_rows"`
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
