package postgres

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
)

// EnsureRemoteAccessSchema creates the audited remote access sessions table.
func (db *DB) EnsureRemoteAccessSchema(ctx context.Context) error {
	schema := `
	CREATE TABLE IF NOT EXISTS remote_access_sessions (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		tenant_slug VARCHAR(64) NOT NULL DEFAULT 'default',
		agent_id UUID NOT NULL REFERENCES endpoint_agents(id) ON DELETE CASCADE,
		agent_uuid VARCHAR(128) NOT NULL,
		hostname VARCHAR(255) NOT NULL DEFAULT '',
		protocol VARCHAR(32) NOT NULL DEFAULT 'shell',
		target_port INT NOT NULL DEFAULT 0,
		started_by VARCHAR(128) NOT NULL DEFAULT 'admin',
		source_ip VARCHAR(64) NOT NULL DEFAULT '',
		status VARCHAR(32) NOT NULL DEFAULT 'pending',
		bytes_tx BIGINT NOT NULL DEFAULT 0,
		bytes_rx BIGINT NOT NULL DEFAULT 0,
		started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		connected_at TIMESTAMPTZ,
		ended_at TIMESTAMPTZ,
		error_message TEXT DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_remote_sessions_tenant ON remote_access_sessions(tenant_slug, started_at DESC);
	CREATE INDEX IF NOT EXISTS idx_remote_sessions_agent ON remote_access_sessions(agent_id, started_at DESC);
	`
	_, err := db.pool.Exec(ctx, schema)
	return err
}

// CreateRemoteAccessSession inserts a new remote access audit record.
func (db *DB) CreateRemoteAccessSession(ctx context.Context, s *models.RemoteAccessSession) error {
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	if s.TenantSlug == "" || s.TenantSlug == "all" {
		s.TenantSlug = "default"
	}
	if s.StartedAt.IsZero() {
		s.StartedAt = time.Now().UTC()
	}
	_, err := db.pool.Exec(ctx, `
		INSERT INTO remote_access_sessions (
			id, tenant_slug, agent_id, agent_uuid, hostname, protocol, target_port,
			started_by, source_ip, status, started_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, s.ID, s.TenantSlug, s.AgentID, s.AgentUUID, s.Hostname, s.Protocol, s.TargetPort,
		s.StartedBy, s.SourceIP, s.Status, s.StartedAt)
	return err
}

// MarkRemoteAccessSessionActive marks a session as connected when the agent tunnel attaches.
func (db *DB) MarkRemoteAccessSessionActive(ctx context.Context, id uuid.UUID) error {
	_, err := db.pool.Exec(ctx, `
		UPDATE remote_access_sessions
		SET status = 'active', connected_at = COALESCE(connected_at, NOW())
		WHERE id = $1
	`, id)
	return err
}

// FinishRemoteAccessSession records final status, byte counts, and end timestamp.
func (db *DB) FinishRemoteAccessSession(ctx context.Context, id uuid.UUID, status string, txBytes, rxBytes int64, errMsg string) error {
	_, err := db.FinishRemoteAccessSessionScoped(ctx, "", id, status, txBytes, rxBytes, errMsg)
	return err
}

// FinishRemoteAccessSessionScoped updates a remote session record only when it belongs to tenantSlug.
func (db *DB) FinishRemoteAccessSessionScoped(ctx context.Context, tenantSlug string, id uuid.UUID, status string, txBytes, rxBytes int64, errMsg string) (bool, error) {
	if status == "" {
		status = "closed"
	}
	res, err := db.pool.Exec(ctx, `
		UPDATE remote_access_sessions
		SET status = $3,
		    bytes_tx = CASE WHEN $4 > 0 THEN $4 ELSE bytes_tx END,
		    bytes_rx = CASE WHEN $5 > 0 THEN $5 ELSE bytes_rx END,
		    error_message = COALESCE(NULLIF($6, ''), error_message),
		    ended_at = COALESCE(ended_at, NOW())
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
	`, id, tenantSlug, status, txBytes, rxBytes, errMsg)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() > 0, nil
}

// ListRemoteAccessSessions lists recent and active remote shell/RDP/SSH sessions for a tenant.
func (db *DB) ListRemoteAccessSessions(ctx context.Context, tenantSlug string, limit int) ([]models.RemoteAccessSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.pool.Query(ctx, `
		SELECT id, tenant_slug, agent_id, agent_uuid, hostname, protocol, target_port,
		       started_by, source_ip, status, bytes_tx, bytes_rx,
		       started_at, connected_at, ended_at, COALESCE(error_message, '')
		FROM remote_access_sessions
		WHERE ($1 = '' OR $1 = 'all' OR tenant_slug = $1)
		ORDER BY started_at DESC
		LIMIT $2
	`, tenantSlug, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []models.RemoteAccessSession
	for rows.Next() {
		var s models.RemoteAccessSession
		if err := rows.Scan(
			&s.ID, &s.TenantSlug, &s.AgentID, &s.AgentUUID, &s.Hostname, &s.Protocol,
			&s.TargetPort, &s.StartedBy, &s.SourceIP, &s.Status, &s.BytesTX, &s.BytesRX,
			&s.StartedAt, &s.ConnectedAt, &s.EndedAt, &s.ErrorMessage,
		); err == nil {
			items = append(items, s)
		}
	}
	if items == nil {
		items = []models.RemoteAccessSession{}
	}
	return items, nil
}
