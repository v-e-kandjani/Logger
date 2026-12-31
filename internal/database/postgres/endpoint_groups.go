package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
)

// EndpointGroupWithMembers extends EndpointAgentGroup with member agent UUIDs for UI group management.
type EndpointGroupWithMembers struct {
	models.EndpointAgentGroup
	MemberAgentIDs []uuid.UUID `json:"member_agent_ids"`
}

// ListEndpointGroups returns all endpoint groups for a tenant with assigned policy name and member counts.
func (db *DB) ListEndpointGroups(ctx context.Context, tenantSlug string) ([]EndpointGroupWithMembers, error) {
	rows, err := db.pool.Query(ctx, `
		SELECT
			g.id, g.tenant_slug, g.name, COALESCE(g.description, ''), g.policy_id,
			COALESCE(p.name, '') AS policy_name,
			g.created_at, g.updated_at,
			COALESCE(COUNT(a.id), 0) AS agent_count,
			COALESCE(ARRAY_AGG(a.id) FILTER (WHERE a.id IS NOT NULL), '{}') AS member_ids
		FROM endpoint_agent_groups g
		LEFT JOIN endpoint_policies p ON g.policy_id = p.id
		LEFT JOIN endpoint_agents a ON a.group_id = g.id
		WHERE ($1 = '' OR $1 = 'all' OR g.tenant_slug = $1)
		GROUP BY g.id, g.tenant_slug, g.name, g.description, g.policy_id, p.name, g.created_at, g.updated_at
		ORDER BY g.name ASC
	`, tenantSlug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EndpointGroupWithMembers
	for rows.Next() {
		var g EndpointGroupWithMembers
		var memberIDs []uuid.UUID
		if err := rows.Scan(
			&g.ID, &g.TenantSlug, &g.Name, &g.Description, &g.PolicyID,
			&g.PolicyName, &g.CreatedAt, &g.UpdatedAt, &g.AgentCount, &memberIDs,
		); err == nil {
			if memberIDs == nil {
				memberIDs = []uuid.UUID{}
			}
			g.MemberAgentIDs = memberIDs
			out = append(out, g)
		}
	}
	if out == nil {
		out = []EndpointGroupWithMembers{}
	}
	return out, nil
}

// CreateEndpointGroup inserts a new logical endpoint group and optionally assigns initial members.
func (db *DB) CreateEndpointGroup(ctx context.Context, tenantSlug, name, description string, policyID *uuid.UUID, memberIDs []uuid.UUID) (*EndpointGroupWithMembers, error) {
	if tenantSlug == "" || tenantSlug == "all" {
		tenantSlug = "default"
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("group name is required")
	}

	if policyID != nil {
		var ok int
		if err := db.pool.QueryRow(ctx, `
			SELECT 1 FROM endpoint_policies
			WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
		`, *policyID, tenantSlug).Scan(&ok); err != nil {
			return nil, errors.New("policy not found in tenant")
		}
	}

	var g EndpointGroupWithMembers
	err := db.pool.QueryRow(ctx, `
		INSERT INTO endpoint_agent_groups (tenant_slug, name, description, policy_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NOW(), NOW())
		RETURNING id, tenant_slug, name, COALESCE(description, ''), policy_id, created_at, updated_at
	`, tenantSlug, name, strings.TrimSpace(description), policyID).Scan(
		&g.ID, &g.TenantSlug, &g.Name, &g.Description, &g.PolicyID, &g.CreatedAt, &g.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("creating endpoint group: %w", err)
	}

	if len(memberIDs) > 0 {
		cnt, _ := db.SetEndpointGroupMembers(ctx, tenantSlug, g.ID, memberIDs)
		g.AgentCount = cnt
		g.MemberAgentIDs = memberIDs
	} else {
		g.MemberAgentIDs = []uuid.UUID{}
	}
	return &g, nil
}

// UpdateEndpointGroup edits group metadata/policy and resets policy_revision for members when policy changes.
func (db *DB) UpdateEndpointGroup(ctx context.Context, groupID uuid.UUID, tenantSlug, name, description string, policyID *uuid.UUID) error {
	if policyID != nil {
		var ok int
		if err := db.pool.QueryRow(ctx, `
			SELECT 1 FROM endpoint_policies
			WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
		`, *policyID, tenantSlug).Scan(&ok); err != nil {
			return errors.New("policy not found in tenant")
		}
	}
	res, err := db.pool.Exec(ctx, `
		UPDATE endpoint_agent_groups
		SET name = COALESCE(NULLIF($2, ''), name),
		    description = $3,
		    policy_id = COALESCE($4, policy_id),
		    updated_at = NOW()
		WHERE id = $1 AND ($5 = '' OR $5 = 'all' OR tenant_slug = $5)
	`, groupID, strings.TrimSpace(name), strings.TrimSpace(description), policyID, tenantSlug)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return errors.New("endpoint group not found")
	}
	if policyID != nil {
		_, _ = db.pool.Exec(ctx, `
			UPDATE endpoint_agents
			SET policy_id = $1, policy_revision = 0, updated_at = NOW()
			WHERE group_id = $2 AND ($3 = '' OR $3 = 'all' OR tenant_slug = $3)
		`, *policyID, groupID, tenantSlug)
	}
	return nil
}

// DeleteEndpointGroup removes a group and detaches its member agents cleanly within a tenant-verified transaction.
func (db *DB) DeleteEndpointGroup(ctx context.Context, groupID uuid.UUID, tenantSlug string) error {
	tx, err := db.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var ownerID uuid.UUID
	if err := tx.QueryRow(ctx, `
		SELECT id FROM endpoint_agent_groups
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
		FOR UPDATE
	`, groupID, tenantSlug).Scan(&ownerID); err != nil {
		return errors.New("endpoint group not found")
	}

	if _, err := tx.Exec(ctx, `UPDATE endpoint_agents SET group_id = NULL WHERE group_id = $1`, ownerID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM endpoint_agent_groups WHERE id = $1`, ownerID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SetEndpointGroupMembers replaces membership of a group and syncs the group's policy onto new members.
func (db *DB) SetEndpointGroupMembers(ctx context.Context, tenantSlug string, groupID uuid.UUID, agentIDs []uuid.UUID) (int, error) {
	var groupPolicyID *uuid.UUID
	var groupTenant string
	if err := db.pool.QueryRow(ctx, `
		SELECT tenant_slug, policy_id FROM endpoint_agent_groups
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
	`, groupID, tenantSlug).Scan(&groupTenant, &groupPolicyID); err != nil {
		return 0, errors.New("endpoint group not found")
	}

	// Clear existing members of this group first
	_, _ = db.pool.Exec(ctx, `UPDATE endpoint_agents SET group_id = NULL WHERE group_id = $1`, groupID)

	if len(agentIDs) == 0 {
		return 0, nil
	}

	res, err := db.pool.Exec(ctx, `
		UPDATE endpoint_agents
		SET group_id = $1,
		    policy_id = COALESCE($2, policy_id),
		    policy_revision = CASE WHEN $2 IS NOT NULL THEN 0 ELSE policy_revision END,
		    updated_at = NOW()
		WHERE id = ANY($3) AND tenant_slug = $4
	`, groupID, groupPolicyID, agentIDs, groupTenant)
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected()), nil
}

// AssignGroupPolicy assigns an existing policy to one or more groups and propagates it to all member agents.
func (db *DB) AssignGroupPolicy(ctx context.Context, tenantSlug string, groupIDs []uuid.UUID, policyID uuid.UUID) ([]string, error) {
	if len(groupIDs) == 0 || policyID == uuid.Nil {
		return nil, errors.New("group_ids and policy_id are required")
	}
	var ok int
	if err := db.pool.QueryRow(ctx, `
		SELECT 1 FROM endpoint_policies
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
	`, policyID, tenantSlug).Scan(&ok); err != nil {
		return nil, errors.New("policy not found in tenant")
	}
	_, err := db.pool.Exec(ctx, `
		UPDATE endpoint_agent_groups
		SET policy_id = $1, updated_at = NOW()
		WHERE id = ANY($2) AND ($3 = '' OR $3 = 'all' OR tenant_slug = $3)
	`, policyID, groupIDs, tenantSlug)
	if err != nil {
		return nil, err
	}

	rows, err := db.pool.Query(ctx, `
		UPDATE endpoint_agents
		SET policy_id = $1, policy_revision = 0, updated_at = NOW()
		WHERE group_id = ANY($2) AND ($3 = '' OR $3 = 'all' OR tenant_slug = $3)
		RETURNING agent_uuid
	`, policyID, groupIDs, tenantSlug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var uuids []string
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil && u != "" {
			uuids = append(uuids, u)
		}
	}
	return uuids, nil
}

// MergeModulePolicyConfig overlays either FIM or USB/DLP fields onto a base EndpointPolicyConfig cleanly.
func MergeModulePolicyConfig(base, overlay models.EndpointPolicyConfig, module string) models.EndpointPolicyConfig {
	merged := base
	// Ensure base defaults are sane if empty
	if merged.HeartbeatIntervalSec < 5 {
		merged.HeartbeatIntervalSec = 30
	}
	if merged.InventoryIntervalSec < 60 {
		merged.InventoryIntervalSec = 3600
	}
	if merged.PatchScanIntervalSec < 600 {
		merged.PatchScanIntervalSec = 14400
	}
	if merged.VulnScanIntervalSec < 600 {
		merged.VulnScanIntervalSec = 14400
	}
	if merged.MaxCPUPercent <= 0 {
		merged.MaxCPUPercent = 10
	}
	if merged.MaxRAMMB <= 0 {
		merged.MaxRAMMB = 150
	}
	if merged.SpoolMaxDiskMB <= 0 {
		merged.SpoolMaxDiskMB = 500
	}
	if merged.SpoolMaxAgeHours <= 0 {
		merged.SpoolMaxAgeHours = 72
	}
	if len(merged.EventChannels) == 0 {
		merged.EventChannels = []string{"System", "Application", "Security"}
	}
	if merged.UpdateChannel == "" {
		merged.UpdateChannel = "stable"
	}

	m := strings.ToLower(strings.TrimSpace(module))
	if m == "fim" || m == "both" {
		merged.FIMEnabled = overlay.FIMEnabled
		if overlay.FIMScanIntervalSec >= 30 {
			merged.FIMScanIntervalSec = overlay.FIMScanIntervalSec
		} else if merged.FIMScanIntervalSec < 30 {
			merged.FIMScanIntervalSec = 300
		}
		merged.FIMPaths = overlay.FIMPaths
		merged.FIMExcludePaths = overlay.FIMExcludePaths
		merged.FIMRegistryKeys = overlay.FIMRegistryKeys
		if overlay.FIMSeverityThreshold != "" {
			merged.FIMSeverityThreshold = strings.ToUpper(overlay.FIMSeverityThreshold)
		} else if merged.FIMSeverityThreshold == "" {
			merged.FIMSeverityThreshold = "MEDIUM"
		}
	}

	if m == "dlp" || m == "usb" || m == "both" {
		merged.USBControlEnabled = overlay.USBControlEnabled
		mode := strings.ToLower(strings.TrimSpace(overlay.USBStorageMode))
		if mode != "allow" && mode != "read_only" && mode != "block" {
			mode = "allow"
		}
		merged.USBStorageMode = mode
		merged.USBEnforceWhitelist = overlay.USBEnforceWhitelist
		merged.USBAlertOnInsertion = overlay.USBAlertOnInsertion
		if overlay.USBScanIntervalSec >= 5 {
			merged.USBScanIntervalSec = overlay.USBScanIntervalSec
		} else if merged.USBScanIntervalSec < 5 {
			merged.USBScanIntervalSec = 30
		}
		merged.USBAllowedDevices = overlay.USBAllowedDevices
		merged.USBBlockedClasses = overlay.USBBlockedClasses
	}

	return merged
}

// ApplyModulePolicyToTargets creates/updates a FIM or DLP policy and pushes it to specific endpoints, groups, or all endpoints.
func (db *DB) ApplyModulePolicyToTargets(
	ctx context.Context,
	tenantSlug string,
	policyID *uuid.UUID,
	module string,
	policyName string,
	description string,
	overlayCfg models.EndpointPolicyConfig,
	targetScope string, // endpoints, groups, all
	agentIDs []uuid.UUID,
	groupIDs []uuid.UUID,
) (*models.EndpointPolicy, []string, error) {
	if tenantSlug == "" || tenantSlug == "all" {
		tenantSlug = "default"
	}

	// Load base config from existing policy (if editing) or tenant default policy
	var baseCfg models.EndpointPolicyConfig
	if policyID != nil && *policyID != uuid.Nil {
		existing, err := db.GetEndpointPolicy(ctx, *policyID, tenantSlug)
		if err != nil {
			return nil, nil, errors.New("policy not found in tenant")
		}
		if existing != nil && existing.PolicyConfig != nil {
			baseCfg = *existing.PolicyConfig
		}
	} else {
		var raw []byte
		if err := db.pool.QueryRow(ctx, `
			SELECT config_json FROM endpoint_policies
			WHERE tenant_slug = $1 AND is_default = TRUE
			LIMIT 1
		`, tenantSlug).Scan(&raw); err == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, &baseCfg)
		}
	}

	mergedCfg := MergeModulePolicyConfig(baseCfg, overlayCfg, module)

	var (
		savedPolicy *models.EndpointPolicy
		err         error
	)
	if policyID != nil && *policyID != uuid.Nil {
		existing, gErr := db.GetEndpointPolicy(ctx, *policyID, tenantSlug)
		if gErr != nil {
			return nil, nil, gErr
		}
		name := strings.TrimSpace(policyName)
		if name == "" {
			name = existing.Name
		}
		desc := strings.TrimSpace(description)
		if desc == "" {
			desc = existing.Description
		}
		savedPolicy, err = db.UpdateEndpointPolicy(ctx, *policyID, tenantSlug, name, desc, mergedCfg, existing.IsDefault)
	} else {
		name := strings.TrimSpace(policyName)
		if name == "" {
			name = strings.ToUpper(module) + " Security Policy"
		}
		savedPolicy, err = db.CreateEndpointPolicy(ctx, tenantSlug, name, strings.TrimSpace(description), mergedCfg, false)
	}
	if err != nil {
		return nil, nil, err
	}

	var affectedUUIDs []string
	collectUUIDs := func(q string, args ...any) {
		rows, qErr := db.pool.Query(ctx, q, args...)
		if qErr != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var u string
			if rows.Scan(&u) == nil && u != "" {
				affectedUUIDs = append(affectedUUIDs, u)
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(targetScope)) {
	case "groups":
		if len(groupIDs) > 0 {
			uuids, aErr := db.AssignGroupPolicy(ctx, tenantSlug, groupIDs, savedPolicy.ID)
			if aErr != nil {
				return savedPolicy, nil, aErr
			}
			affectedUUIDs = append(affectedUUIDs, uuids...)
		}
	case "all":
		_, _ = db.pool.Exec(ctx, `
			UPDATE endpoint_agent_groups SET policy_id = $1, updated_at = NOW()
			WHERE tenant_slug = $2
		`, savedPolicy.ID, tenantSlug)
		collectUUIDs(`
			UPDATE endpoint_agents
			SET policy_id = $1, policy_revision = 0, updated_at = NOW()
			WHERE tenant_slug = $2
			RETURNING agent_uuid
		`, savedPolicy.ID, tenantSlug)
	default: // endpoints
		if len(agentIDs) > 0 {
			collectUUIDs(`
				UPDATE endpoint_agents
				SET policy_id = $1, policy_revision = 0, updated_at = NOW()
				WHERE id = ANY($2) AND tenant_slug = $3
				RETURNING agent_uuid
			`, savedPolicy.ID, agentIDs, tenantSlug)
		}
	}

	// Refresh count
	_ = db.pool.QueryRow(ctx, `SELECT COUNT(*) FROM endpoint_agents WHERE policy_id = $1`, savedPolicy.ID).Scan(&savedPolicy.AgentCount)
	return savedPolicy, affectedUUIDs, nil
}
