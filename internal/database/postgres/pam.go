package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
)

// EnsurePAMSchema creates the encrypted Light PAM credential vault table.
func (db *DB) EnsurePAMSchema(ctx context.Context) error {
	schema := `
	CREATE TABLE IF NOT EXISTS pam_credentials (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		tenant_slug VARCHAR(64) NOT NULL DEFAULT 'default',
		name VARCHAR(128) NOT NULL,
		description TEXT DEFAULT '',
		protocol VARCHAR(24) NOT NULL DEFAULT 'rdp',
		username VARCHAR(128) NOT NULL,
		domain VARCHAR(128) DEFAULT '',
		password_enc TEXT DEFAULT '',
		private_key_enc TEXT DEFAULT '',
		agent_id UUID REFERENCES endpoint_agents(id) ON DELETE SET NULL,
		group_id UUID REFERENCES endpoint_agent_groups(id) ON DELETE SET NULL,
		last_used_at TIMESTAMPTZ,
		use_count INT NOT NULL DEFAULT 0,
		created_by VARCHAR(128) DEFAULT 'admin',
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_pam_credentials_tenant ON pam_credentials(tenant_slug);
	CREATE INDEX IF NOT EXISTS idx_pam_credentials_agent ON pam_credentials(agent_id);
	CREATE INDEX IF NOT EXISTS idx_pam_credentials_group ON pam_credentials(group_id);
	`
	_, err := db.pool.Exec(ctx, schema)
	return err
}

// ListPAMCredentials returns masked credential metadata (NEVER plaintext or encrypted secrets)
// ordered so credentials bound to the requested agent or its group appear first.
func (db *DB) ListPAMCredentials(ctx context.Context, tenantSlug, protocol, search string, agentID *uuid.UUID) ([]models.PAMCredential, error) {
	where := []string{"($1 = '' OR $1 = 'all' OR c.tenant_slug = $1)"}
	args := []any{tenantSlug}
	idx := 2

	if protocol != "" && protocol != "all" {
		where = append(where, fmt.Sprintf("(c.protocol = $%d OR c.protocol = 'both')", idx))
		args = append(args, strings.ToLower(strings.TrimSpace(protocol)))
		idx++
	}
	if strings.TrimSpace(search) != "" {
		where = append(where, fmt.Sprintf("(c.name ILIKE '%%' || $%d || '%%' OR c.username ILIKE '%%' || $%d || '%%' OR c.domain ILIKE '%%' || $%d || '%%' OR COALESCE(a.hostname,'') ILIKE '%%' || $%d || '%%' OR COALESCE(g.name,'') ILIKE '%%' || $%d || '%%')", idx, idx, idx, idx, idx))
		args = append(args, strings.TrimSpace(search))
		idx++
	}

	// If querying for a specific endpoint (e.g. from RDP/SSH launcher), return credentials bound to that agent,
	// its group, or shared tenant-wide credentials (agent_id IS NULL AND group_id IS NULL).
	orderClause := "c.updated_at DESC, c.name ASC"
	if agentID != nil && *agentID != uuid.Nil {
		where = append(where, fmt.Sprintf(`(
			c.agent_id = $%d
			OR (c.group_id IS NOT NULL AND c.group_id = (SELECT group_id FROM endpoint_agents WHERE id = $%d))
			OR (c.agent_id IS NULL AND c.group_id IS NULL)
		)`, idx, idx))
		orderClause = fmt.Sprintf(`
			CASE
				WHEN c.agent_id = $%d THEN 0
				WHEN c.group_id IS NOT NULL THEN 1
				ELSE 2
			END ASC, c.use_count DESC, c.name ASC
		`, idx)
		args = append(args, *agentID)
	}

	query := fmt.Sprintf(`
		SELECT
			c.id, c.tenant_slug, c.name, COALESCE(c.description, ''), c.protocol,
			c.username, COALESCE(c.domain, ''),
			(c.password_enc != '') AS has_password,
			(c.private_key_enc != '') AS has_private_key,
			c.agent_id, COALESCE(a.hostname, ''),
			c.group_id, COALESCE(g.name, ''),
			c.last_used_at, c.use_count, COALESCE(c.created_by, 'admin'),
			c.created_at, c.updated_at
		FROM pam_credentials c
		LEFT JOIN endpoint_agents a ON c.agent_id = a.id
		LEFT JOIN endpoint_agent_groups g ON c.group_id = g.id
		WHERE %s
		ORDER BY %s
		LIMIT 200
	`, strings.Join(where, " AND "), orderClause)

	rows, err := db.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []models.PAMCredential
	for rows.Next() {
		var c models.PAMCredential
		if err := rows.Scan(
			&c.ID, &c.TenantSlug, &c.Name, &c.Description, &c.Protocol,
			&c.Username, &c.Domain, &c.HasPassword, &c.HasPrivateKey,
			&c.AgentID, &c.AgentHostname, &c.GroupID, &c.GroupName,
			&c.LastUsedAt, &c.UseCount, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
		); err == nil {
			items = append(items, c)
		}
	}
	if items == nil {
		items = []models.PAMCredential{}
	}
	return items, nil
}

// GetPAMCredentialSecrets fetches metadata + encrypted secret blobs for backend-only decryption.
func (db *DB) GetPAMCredentialSecrets(ctx context.Context, tenantSlug string, id uuid.UUID) (*models.PAMCredential, string, string, error) {
	var (
		c          models.PAMCredential
		passEnc    string
		privKeyEnc string
	)
	err := db.pool.QueryRow(ctx, `
		SELECT
			c.id, c.tenant_slug, c.name, COALESCE(c.description, ''), c.protocol,
			c.username, COALESCE(c.domain, ''),
			COALESCE(c.password_enc, ''), COALESCE(c.private_key_enc, ''),
			c.agent_id, COALESCE(a.hostname, ''),
			c.group_id, COALESCE(g.name, ''),
			c.last_used_at, c.use_count, COALESCE(c.created_by, 'admin'),
			c.created_at, c.updated_at
		FROM pam_credentials c
		LEFT JOIN endpoint_agents a ON c.agent_id = a.id
		LEFT JOIN endpoint_agent_groups g ON c.group_id = g.id
		WHERE c.id = $1 AND ($2 = '' OR $2 = 'all' OR c.tenant_slug = $2)
	`, id, tenantSlug).Scan(
		&c.ID, &c.TenantSlug, &c.Name, &c.Description, &c.Protocol,
		&c.Username, &c.Domain, &passEnc, &privKeyEnc,
		&c.AgentID, &c.AgentHostname, &c.GroupID, &c.GroupName,
		&c.LastUsedAt, &c.UseCount, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return nil, "", "", errors.New("credential not found")
	}
	c.HasPassword = passEnc != ""
	c.HasPrivateKey = privKeyEnc != ""
	return &c, passEnc, privKeyEnc, nil
}

// CreatePAMCredential inserts a newly encrypted vault credential.
func (db *DB) CreatePAMCredential(ctx context.Context, c *models.PAMCredential, passEnc, privKeyEnc string) (*models.PAMCredential, error) {
	if c.ID == uuid.Nil {
		c.ID = uuid.New()
	}
	if c.TenantSlug == "" || c.TenantSlug == "all" {
		c.TenantSlug = "default"
	}
	c.Name = strings.TrimSpace(c.Name)
	c.Username = strings.TrimSpace(c.Username)
	if c.Name == "" || c.Username == "" {
		return nil, errors.New("name and username are required")
	}
	proto := strings.ToLower(strings.TrimSpace(c.Protocol))
	if proto != "rdp" && proto != "ssh" && proto != "both" && proto != "winrm" && proto != "other" {
		proto = "rdp"
	}
	c.Protocol = proto
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	c.HasPassword = passEnc != ""
	c.HasPrivateKey = privKeyEnc != ""

	_, err := db.pool.Exec(ctx, `
		INSERT INTO pam_credentials (
			id, tenant_slug, name, description, protocol, username, domain,
			password_enc, private_key_enc, agent_id, group_id, created_by, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
	`, c.ID, c.TenantSlug, c.Name, strings.TrimSpace(c.Description), c.Protocol,
		c.Username, strings.TrimSpace(c.Domain), passEnc, privKeyEnc,
		c.AgentID, c.GroupID, c.CreatedBy, c.CreatedAt, c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// UpdatePAMCredential modifies credential metadata and optionally rotates encrypted password/private key.
func (db *DB) UpdatePAMCredential(ctx context.Context, tenantSlug string, c *models.PAMCredential, passEnc string, updatePass bool, privKeyEnc string, updateKey bool) error {
	c.Name = strings.TrimSpace(c.Name)
	c.Username = strings.TrimSpace(c.Username)
	if c.Name == "" || c.Username == "" {
		return errors.New("name and username are required")
	}
	res, err := db.pool.Exec(ctx, `
		UPDATE pam_credentials
		SET name = $3,
		    description = $4,
		    protocol = $5,
		    username = $6,
		    domain = $7,
		    password_enc = CASE WHEN $8 THEN $9 ELSE password_enc END,
		    private_key_enc = CASE WHEN $10 THEN $11 ELSE private_key_enc END,
		    agent_id = $12,
		    group_id = $13,
		    updated_at = NOW()
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
	`, c.ID, tenantSlug, c.Name, strings.TrimSpace(c.Description), c.Protocol,
		c.Username, strings.TrimSpace(c.Domain), updatePass, passEnc,
		updateKey, privKeyEnc, c.AgentID, c.GroupID)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return errors.New("credential not found")
	}
	return nil
}

// DeletePAMCredential removes a saved credential from the vault.
func (db *DB) DeletePAMCredential(ctx context.Context, tenantSlug string, id uuid.UUID) error {
	res, err := db.pool.Exec(ctx, `
		DELETE FROM pam_credentials
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
	`, id, tenantSlug)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return errors.New("credential not found")
	}
	return nil
}

// RecordPAMCredentialUse increments use_count and updates last_used_at.
func (db *DB) RecordPAMCredentialUse(ctx context.Context, id uuid.UUID) {
	_, _ = db.pool.Exec(ctx, `
		UPDATE pam_credentials
		SET use_count = use_count + 1, last_used_at = NOW()
		WHERE id = $1
	`, id)
}
