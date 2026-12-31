package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
)

// EnsurePatchMonSchema adds PatchMon-compatible columns and the automated patch schedules table.
func (db *DB) EnsurePatchMonSchema(ctx context.Context) error {
	schema := `
	ALTER TABLE endpoint_patches_current ADD COLUMN IF NOT EXISTS current_version VARCHAR(128) DEFAULT '';
	ALTER TABLE endpoint_patches_current ADD COLUMN IF NOT EXISTS available_version VARCHAR(128) DEFAULT '';
	ALTER TABLE endpoint_patches_current ADD COLUMN IF NOT EXISTS package_manager VARCHAR(32) DEFAULT '';
	ALTER TABLE endpoint_patches_current ADD COLUMN IF NOT EXISTS is_security BOOLEAN NOT NULL DEFAULT FALSE;
	ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS package_manager VARCHAR(32) DEFAULT '';

	CREATE TABLE IF NOT EXISTS endpoint_patch_schedules (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		tenant_slug VARCHAR(64) NOT NULL DEFAULT 'default',
		name VARCHAR(128) NOT NULL,
		description TEXT DEFAULT '',
		scope VARCHAR(32) NOT NULL DEFAULT 'security_only',
		frequency VARCHAR(32) NOT NULL DEFAULT 'weekly',
		run_hour INT NOT NULL DEFAULT 3,
		day_of_week INT NOT NULL DEFAULT 0,
		target_os VARCHAR(32) NOT NULL DEFAULT 'all',
		auto_reboot BOOLEAN NOT NULL DEFAULT FALSE,
		dry_run_first BOOLEAN NOT NULL DEFAULT TRUE,
		is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
		last_run_at TIMESTAMPTZ,
		next_run_at TIMESTAMPTZ,
		created_by VARCHAR(128) DEFAULT 'admin',
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_patch_schedules_tenant ON endpoint_patch_schedules(tenant_slug);
	CREATE INDEX IF NOT EXISTS idx_patch_schedules_next_run ON endpoint_patch_schedules(is_enabled, next_run_at);
	`
	_, err := db.pool.Exec(ctx, schema)
	return err
}

// ComputeNextScheduleRun calculates the next UTC execution time for a patch schedule.
func ComputeNextScheduleRun(now time.Time, frequency string, runHour, dayOfWeek int) time.Time {
	now = now.UTC()
	if runHour < 0 || runHour > 23 {
		runHour = 3
	}
	if dayOfWeek < 0 || dayOfWeek > 6 {
		dayOfWeek = 0
	}

	candidate := time.Date(now.Year(), now.Month(), now.Day(), runHour, 0, 0, 0, time.UTC)
	switch strings.ToLower(strings.TrimSpace(frequency)) {
	case "daily":
		if !candidate.After(now) {
			candidate = candidate.AddDate(0, 0, 1)
		}
		return candidate
	case "monthly":
		candidate = time.Date(now.Year(), now.Month(), 1, runHour, 0, 0, 0, time.UTC)
		if !candidate.After(now) {
			candidate = candidate.AddDate(0, 1, 0)
		}
		return candidate
	case "patch_tuesday":
		// Second Tuesday of the month (+ 1 day stabilization buffer = Wednesday 03:00 UTC)
		first := time.Date(now.Year(), now.Month(), 1, runHour, 0, 0, 0, time.UTC)
		offsetToTuesday := (int(time.Tuesday) - int(first.Weekday()) + 7) % 7
		secondTuesday := first.AddDate(0, 0, offsetToTuesday+7)
		target := secondTuesday.AddDate(0, 0, 1)
		if !target.After(now) {
			nextMonth := first.AddDate(0, 1, 0)
			off := (int(time.Tuesday) - int(nextMonth.Weekday()) + 7) % 7
			target = nextMonth.AddDate(0, 0, off+8)
		}
		return target
	default: // weekly
		daysAhead := (dayOfWeek - int(candidate.Weekday()) + 7) % 7
		candidate = candidate.AddDate(0, 0, daysAhead)
		if !candidate.After(now) {
			candidate = candidate.AddDate(0, 0, 7)
		}
		return candidate
	}
}

// ListFleetPatchHosts returns PatchMon-style per-host pending update counts across the fleet
// using a single aggregated LEFT JOIN instead of per-row correlated subqueries.
func (db *DB) ListFleetPatchHosts(ctx context.Context, tenantSlug, search string) ([]models.FleetPatchHostSummary, error) {
	query := `
		SELECT
			a.id,
			a.hostname,
			COALESCE(a.ip_address, ''),
			COALESCE(a.os_type, ''),
			COALESCE(a.os_name, ''),
			COALESCE(a.kernel_version, ''),
			COALESCE(a.agent_version, ''),
			COALESCE(a.status, 'offline'),
			COALESCE(NULLIF(a.package_manager, ''), COALESCE(ps.pm, '')),
			COALESCE(ps.sec_updates, 0) AS sec_updates,
			COALESCE(ps.reg_updates, 0) AS reg_updates,
			COALESCE(ps.total_updates, 0) AS total_updates,
			COALESCE(ps.installed_cnt, 0) AS installed_cnt,
			COALESCE(ps.reboot_req, FALSE) AS reboot_req,
			a.last_inventory
		FROM endpoint_agents a
		LEFT JOIN (
			SELECT
				agent_id,
				MAX(NULLIF(package_manager, '')) AS pm,
				COUNT(*) FILTER (WHERE status = 'missing' AND (is_security = TRUE OR severity IN ('CRITICAL', 'HIGH'))) AS sec_updates,
				COUNT(*) FILTER (WHERE status = 'missing' AND NOT (is_security = TRUE OR severity IN ('CRITICAL', 'HIGH'))) AS reg_updates,
				COUNT(*) FILTER (WHERE status = 'missing') AS total_updates,
				COUNT(*) FILTER (WHERE status = 'installed') AS installed_cnt,
				COALESCE(bool_or(requires_reboot) FILTER (WHERE status IN ('missing', 'pending_reboot')), FALSE) AS reboot_req
			FROM endpoint_patches_current
			GROUP BY agent_id
		) ps ON ps.agent_id = a.id
		WHERE ($1 = '' OR $1 = 'all' OR a.tenant_slug = $1)
		  AND ($2 = '' OR a.hostname ILIKE '%' || $2 || '%' OR a.ip_address ILIKE '%' || $2 || '%' OR a.os_name ILIKE '%' || $2 || '%')
		ORDER BY sec_updates DESC, total_updates DESC, a.hostname ASC
		LIMIT 200
	`
	rows, err := db.pool.Query(ctx, query, tenantSlug, strings.TrimSpace(search))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []models.FleetPatchHostSummary
	for rows.Next() {
		var h models.FleetPatchHostSummary
		if err := rows.Scan(
			&h.AgentID, &h.Hostname, &h.IPAddress, &h.OSType, &h.OSName,
			&h.KernelVersion, &h.AgentVersion, &h.Status, &h.PackageManager,
			&h.SecurityUpdates, &h.RegularUpdates, &h.TotalUpdates,
			&h.InstalledCount, &h.RebootRequired, &h.LastInventory,
		); err == nil {
			hosts = append(hosts, h)
		}
	}
	if hosts == nil {
		hosts = []models.FleetPatchHostSummary{}
	}
	return hosts, nil
}

// ListPatchSchedules returns all automated patch maintenance schedules for a tenant.
func (db *DB) ListPatchSchedules(ctx context.Context, tenantSlug string) ([]models.PatchSchedule, error) {
	rows, err := db.pool.Query(ctx, `
		SELECT id, tenant_slug, name, description, scope, frequency, run_hour, day_of_week,
		       target_os, auto_reboot, dry_run_first, is_enabled, last_run_at, next_run_at,
		       created_by, created_at, updated_at
		FROM endpoint_patch_schedules
		WHERE ($1 = '' OR $1 = 'all' OR tenant_slug = $1)
		ORDER BY created_at DESC
	`, tenantSlug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []models.PatchSchedule
	for rows.Next() {
		var s models.PatchSchedule
		if err := rows.Scan(
			&s.ID, &s.TenantSlug, &s.Name, &s.Description, &s.Scope, &s.Frequency,
			&s.RunHour, &s.DayOfWeek, &s.TargetOS, &s.AutoReboot, &s.DryRunFirst,
			&s.IsEnabled, &s.LastRunAt, &s.NextRunAt, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt,
		); err == nil {
			items = append(items, s)
		}
	}
	if items == nil {
		items = []models.PatchSchedule{}
	}
	return items, nil
}

// CreatePatchSchedule inserts a new maintenance window schedule.
func (db *DB) CreatePatchSchedule(ctx context.Context, s *models.PatchSchedule) (*models.PatchSchedule, error) {
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	if s.TenantSlug == "" || s.TenantSlug == "all" {
		s.TenantSlug = "default"
	}
	if s.Scope != "all" {
		s.Scope = "security_only"
	}
	if s.Frequency == "" {
		s.Frequency = "weekly"
	}
	if s.TargetOS == "" {
		s.TargetOS = "all"
	}
	now := time.Now().UTC()
	next := ComputeNextScheduleRun(now, s.Frequency, s.RunHour, s.DayOfWeek)
	s.NextRunAt = &next
	s.CreatedAt = now
	s.UpdatedAt = now

	_, err := db.pool.Exec(ctx, `
		INSERT INTO endpoint_patch_schedules (
			id, tenant_slug, name, description, scope, frequency, run_hour, day_of_week,
			target_os, auto_reboot, dry_run_first, is_enabled, next_run_at, created_by, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
	`, s.ID, s.TenantSlug, s.Name, s.Description, s.Scope, s.Frequency, s.RunHour, s.DayOfWeek,
		s.TargetOS, s.AutoReboot, s.DryRunFirst, s.IsEnabled, s.NextRunAt, s.CreatedBy, s.CreatedAt, s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// TogglePatchSchedule flips is_enabled on a maintenance schedule.
func (db *DB) TogglePatchSchedule(ctx context.Context, tenantSlug string, id uuid.UUID) (bool, error) {
	var newState bool
	err := db.pool.QueryRow(ctx, `
		UPDATE endpoint_patch_schedules
		SET is_enabled = NOT is_enabled, updated_at = NOW()
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
		RETURNING is_enabled
	`, id, tenantSlug).Scan(&newState)
	return newState, err
}

// DeletePatchSchedule removes a maintenance schedule.
func (db *DB) DeletePatchSchedule(ctx context.Context, tenantSlug string, id uuid.UUID) error {
	_, err := db.pool.Exec(ctx, `
		DELETE FROM endpoint_patch_schedules
		WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2)
	`, id, tenantSlug)
	return err
}

// RunDuePatchSchedules executes any enabled maintenance schedules whose next_run_at has arrived.
func (db *DB) RunDuePatchSchedules(ctx context.Context) int {
	rows, err := db.pool.Query(ctx, `
		SELECT id, tenant_slug, name, scope, frequency, run_hour, day_of_week, target_os, auto_reboot, dry_run_first
		FROM endpoint_patch_schedules
		WHERE is_enabled = TRUE AND next_run_at IS NOT NULL AND next_run_at <= NOW()
	`)
	if err != nil {
		return 0
	}
	defer rows.Close()

	var due []models.PatchSchedule
	for rows.Next() {
		var s models.PatchSchedule
		if err := rows.Scan(&s.ID, &s.TenantSlug, &s.Name, &s.Scope, &s.Frequency, &s.RunHour, &s.DayOfWeek, &s.TargetOS, &s.AutoReboot, &s.DryRunFirst); err == nil {
			due = append(due, s)
		}
	}
	rows.Close()

	dispatched := 0
	now := time.Now().UTC()
	for _, s := range due {
		// Atomically claim and advance next_run_at BEFORE dispatching tasks so a timeout or
		// concurrent scheduler tick can never double-dispatch upgrades/reboots to the fleet.
		next := ComputeNextScheduleRun(now.Add(time.Minute), s.Frequency, s.RunHour, s.DayOfWeek)
		claimRes, claimErr := db.pool.Exec(ctx, `
			UPDATE endpoint_patch_schedules
			SET last_run_at = $1, next_run_at = $2, updated_at = $1
			WHERE id = $3 AND is_enabled = TRUE AND next_run_at IS NOT NULL AND next_run_at <= $1
		`, now, next, s.ID)
		if claimErr != nil || claimRes.RowsAffected() == 0 {
			continue
		}

		taskType := "patch_upgrade_security"
		if s.Scope == "all" {
			taskType = "patch_upgrade_all"
		}
		if s.DryRunFirst {
			taskType = "patch_dry_run"
		}

		agentRows, aErr := db.pool.Query(ctx, `
			SELECT id, tenant_slug
			FROM endpoint_agents
			WHERE tenant_slug = $1
			  AND ($2 = 'all' OR LOWER(os_type) = LOWER($2))
			  AND last_seen > NOW() - INTERVAL '15 minutes'
		`, s.TenantSlug, s.TargetOS)
		if aErr == nil {
			for agentRows.Next() {
				var aid uuid.UUID
				var tSlug string
				if agentRows.Scan(&aid, &tSlug) == nil {
					payloadJSON, _ := json.Marshal(map[string]interface{}{
						"scope":        s.Scope,
						"auto_reboot":  s.AutoReboot,
						"reboot_after": s.AutoReboot,
						"schedule_id":  s.ID.String(),
					})
					task := &models.EndpointTask{
						ID:          uuid.New(),
						TenantSlug:  tSlug,
						AgentID:     aid,
						TaskType:    taskType,
						PayloadJSON: payloadJSON,
						Status:      "pending",
						CreatedBy:   "schedule:" + s.Name,
						ScheduledAt: now,
					}
					if _, cErr := db.CreateEndpointTask(ctx, task); cErr == nil {
						dispatched++
					}
				}
			}
			agentRows.Close()
		}
	}
	return dispatched
}

// ApproveDryRunTask converts a completed patch_dry_run task into a live patch upgrade task.
func (db *DB) ApproveDryRunTask(ctx context.Context, tenantSlug string, dryRunTaskID uuid.UUID, rebootAfter bool, user string) (*models.EndpointTask, error) {
	dryTask, err := db.GetEndpointTask(ctx, tenantSlug, dryRunTaskID)
	if err != nil || dryTask == nil {
		return nil, fmt.Errorf("dry-run task not found")
	}
	if dryTask.TaskType != "patch_dry_run" {
		return nil, errors.New("only patch_dry_run tasks can be approved")
	}

	var dryPayload struct {
		Scope    string   `json:"scope"`
		Packages []string `json:"packages"`
	}
	_ = json.Unmarshal(dryTask.PayloadJSON, &dryPayload)

	liveType := "patch_upgrade_security"
	if dryPayload.Scope == "all" {
		liveType = "patch_upgrade_all"
	}

	livePayload, _ := json.Marshal(map[string]interface{}{
		"scope":                dryPayload.Scope,
		"packages":             dryPayload.Packages,
		"reboot_after":         rebootAfter,
		"approved_dry_run_id":  dryRunTaskID.String(),
		"approved_by":          user,
	})

	task := &models.EndpointTask{
		ID:          uuid.New(),
		TenantSlug:  dryTask.TenantSlug,
		AgentID:     dryTask.AgentID,
		TaskType:    liveType,
		PayloadJSON: livePayload,
		Status:      "pending",
		CreatedBy:   user,
		ScheduledAt: time.Now().UTC(),
	}
	return db.CreateEndpointTask(ctx, task)
}
