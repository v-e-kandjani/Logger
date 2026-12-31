package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
)

// startPatchScheduleLoop runs due PatchMon maintenance window policies every minute.
func (h *Handler) startPatchScheduleLoop(ctx context.Context) {
	if h.pgDB == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				if count := h.pgDB.RunDuePatchSchedules(runCtx); count > 0 {
					log.Printf("[PatchMon Scheduler] Dispatched %d scheduled patch task(s)", count)
				}
				cancel()
			}
		}
	}()
}

// handleEndpointPatchHosts returns PatchMon-style per-host pending update counts.
func (h *Handler) handleEndpointPatchHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	tenant := h.tenantScope(r)
	search := r.URL.Query().Get("search")
	hosts, err := h.pgDB.ListFleetPatchHosts(r.Context(), tenant, search)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"hosts": hosts,
		"total": len(hosts),
	})
}

// handleEndpointPatchDryRun queues a non-destructive patch simulation task for a host.
func (h *Handler) handleEndpointPatchDryRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AgentID  string   `json:"agent_id"`
		Scope    string   `json:"scope"`    // security_only, all
		Packages []string `json:"packages"` // optional specific package names
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	agentID, err := uuid.Parse(strings.TrimSpace(req.AgentID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid agent_id"})
		return
	}
	if req.Scope != "all" {
		req.Scope = "security_only"
	}

	tenant := h.tenantScope(r)
	username := h.currentUsername(r)
	task, err := h.pgDB.DispatchActiveResponseTask(
		r.Context(), tenant, agentID, "patch_dry_run",
		map[string]interface{}{
			"scope":    req.Scope,
			"packages": req.Packages,
		},
		username,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "ENDPOINT_PATCH_DRYRUN_DISPATCHED", "endpoint/patches", "SUCCESS", map[string]interface{}{
		"agent_id": agentID.String(),
		"task_id":  task.ID.String(),
		"scope":    req.Scope,
		"packages": len(req.Packages),
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "queued",
		"task_id": task.ID.String(),
		"scope":   req.Scope,
		"message": fmt.Sprintf("Dry-run simulation (%s) queued for endpoint.", req.Scope),
	})
}

// handleEndpointPatchApproveDryRun promotes a completed dry-run task into a live patch upgrade.
func (h *Handler) handleEndpointPatchApproveDryRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DryRunTaskID string `json:"dry_run_task_id"`
		RebootAfter  bool   `json:"reboot_after"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	dryID, err := uuid.Parse(strings.TrimSpace(req.DryRunTaskID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dry_run_task_id"})
		return
	}

	tenant := h.tenantScope(r)
	username := h.currentUsername(r)
	liveTask, err := h.pgDB.ApproveDryRunTask(r.Context(), tenant, dryID, req.RebootAfter, username)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "ENDPOINT_PATCH_DRYRUN_APPROVED", "endpoint/patches", "SUCCESS", map[string]interface{}{
		"dry_run_task_id": dryID.String(),
		"live_task_id":    liveTask.ID.String(),
		"task_type":       liveTask.TaskType,
		"approved_by":     username,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":       "queued",
		"task_id":      liveTask.ID.String(),
		"task_type":    liveTask.TaskType,
		"dry_run_id":   dryID.String(),
		"message":      "Dry-run approved; live patch upgrade queued.",
	})
}

// handleEndpointPatchUpgradeHost dispatches a live security-only or full upgrade for one host.
func (h *Handler) handleEndpointPatchUpgradeHost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AgentID     string   `json:"agent_id"`
		Scope       string   `json:"scope"` // security_only, all
		Packages    []string `json:"packages"`
		RebootAfter bool     `json:"reboot_after"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	agentID, err := uuid.Parse(strings.TrimSpace(req.AgentID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid agent_id"})
		return
	}
	taskType := "patch_upgrade_security"
	if req.Scope == "all" {
		taskType = "patch_upgrade_all"
	}

	tenant := h.tenantScope(r)
	username := h.currentUsername(r)
	task, err := h.pgDB.DispatchActiveResponseTask(
		r.Context(), tenant, agentID, taskType,
		map[string]interface{}{
			"scope":        req.Scope,
			"packages":     req.Packages,
			"reboot_after": req.RebootAfter,
		},
		username,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "ENDPOINT_HOST_PATCH_UPGRADE", "endpoint/patches", "SUCCESS", map[string]interface{}{
		"agent_id":     agentID.String(),
		"task_id":      task.ID.String(),
		"task_type":    taskType,
		"reboot_after": req.RebootAfter,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "queued",
		"task_id":   task.ID.String(),
		"task_type": taskType,
		"message":   fmt.Sprintf("Remote %s upgrade queued.", taskType),
	})
}

// handleEndpointPatchSchedules lists or creates automated PatchMon maintenance schedules.
func (h *Handler) handleEndpointPatchSchedules(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenantScope(r)
	switch r.Method {
	case http.MethodGet:
		items, err := h.pgDB.ListPatchSchedules(r.Context(), tenant)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"schedules": items,
			"total":     len(items),
		})
	case http.MethodPost:
		var req models.PatchSchedule
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "schedule name is required"})
			return
		}
		req.TenantSlug = tenant
		req.CreatedBy = h.currentUsername(r)
		req.IsEnabled = true
		created, err := h.pgDB.CreatePatchSchedule(r.Context(), &req)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		h.recordAudit(r, "PATCH_SCHEDULE_CREATED", "endpoint/patch_schedules", "SUCCESS", map[string]interface{}{
			"schedule_id": created.ID.String(),
			"name":        created.Name,
			"scope":       created.Scope,
			"frequency":   created.Frequency,
		})
		writeJSON(w, http.StatusCreated, created)
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handleEndpointPatchScheduleToggle flips is_enabled on a patch schedule.
func (h *Handler) handleEndpointPatchScheduleToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	id, err := uuid.Parse(strings.TrimSpace(req.ID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid schedule id"})
		return
	}
	tenant := h.tenantScope(r)
	enabled, err := h.pgDB.TogglePatchSchedule(r.Context(), tenant, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.recordAudit(r, "PATCH_SCHEDULE_TOGGLED", "endpoint/patch_schedules/"+id.String(), "SUCCESS", map[string]interface{}{
		"is_enabled": enabled,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"id": id.String(), "is_enabled": enabled})
}

// handleEndpointPatchScheduleDelete removes a patch schedule by ID.
func (h *Handler) handleEndpointPatchScheduleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/endpoint/patches/schedules/")
	id, err := uuid.Parse(strings.TrimSpace(idStr))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid schedule id"})
		return
	}
	tenant := h.tenantScope(r)
	if err := h.pgDB.DeletePatchSchedule(r.Context(), tenant, id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.recordAudit(r, "PATCH_SCHEDULE_DELETED", "endpoint/patch_schedules/"+id.String(), "SUCCESS", nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}
