package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/tunnel"
)

// handleEndpointGroups lists or creates endpoint groups (for FIM, DLP, and central policy targeting).
func (h *Handler) handleEndpointGroups(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenantScope(r)
	switch r.Method {
	case http.MethodGet:
		groups, err := h.pgDB.ListEndpointGroups(r.Context(), tenant)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"groups": groups,
			"total":  len(groups),
		})

	case http.MethodPost:
		var req struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			PolicyID    string   `json:"policy_id"`
			AgentIDs    []string `json:"agent_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		var polID *uuid.UUID
		if strings.TrimSpace(req.PolicyID) != "" {
			if parsed, err := uuid.Parse(strings.TrimSpace(req.PolicyID)); err == nil {
				polID = &parsed
			}
		}
		var memberIDs []uuid.UUID
		for _, idStr := range req.AgentIDs {
			if parsed, err := uuid.Parse(strings.TrimSpace(idStr)); err == nil {
				memberIDs = append(memberIDs, parsed)
			}
		}
		created, err := h.pgDB.CreateEndpointGroup(r.Context(), tenant, req.Name, req.Description, polID, memberIDs)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		h.recordAudit(r, "ENDPOINT_GROUP_CREATED", "endpoint/groups", "SUCCESS", map[string]interface{}{
			"group_id":     created.ID.String(),
			"name":         created.Name,
			"member_count": created.AgentCount,
		})
		writeJSON(w, http.StatusCreated, created)

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handleEndpointGroupDetail updates or deletes a specific endpoint group.
func (h *Handler) handleEndpointGroupDetail(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenantScope(r)
	idStr := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/endpoint/groups/"), "/")
	groupID, err := uuid.Parse(idStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid group UUID"})
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			PolicyID    string `json:"policy_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		var polID *uuid.UUID
		if strings.TrimSpace(req.PolicyID) != "" {
			if parsed, err := uuid.Parse(strings.TrimSpace(req.PolicyID)); err == nil {
				polID = &parsed
			}
		}
		if err := h.pgDB.UpdateEndpointGroup(r.Context(), groupID, tenant, req.Name, req.Description, polID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		h.recordAudit(r, "ENDPOINT_GROUP_UPDATED", "endpoint/groups/"+groupID.String(), "SUCCESS", map[string]interface{}{
			"name": req.Name,
		})
		writeJSON(w, http.StatusOK, map[string]bool{"updated": true})

	case http.MethodDelete:
		if err := h.pgDB.DeleteEndpointGroup(r.Context(), groupID, tenant); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		h.recordAudit(r, "ENDPOINT_GROUP_DELETED", "endpoint/groups/"+groupID.String(), "SUCCESS", nil)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handleEndpointGroupMembers sets the endpoint membership of a group.
func (h *Handler) handleEndpointGroupMembers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GroupID  string   `json:"group_id"`
		AgentIDs []string `json:"agent_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	groupID, err := uuid.Parse(strings.TrimSpace(req.GroupID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid group_id"})
		return
	}
	var ids []uuid.UUID
	for _, s := range req.AgentIDs {
		if parsed, pErr := uuid.Parse(strings.TrimSpace(s)); pErr == nil {
			ids = append(ids, parsed)
		}
	}
	tenant := h.tenantScope(r)
	count, err := h.pgDB.SetEndpointGroupMembers(r.Context(), tenant, groupID, ids)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	h.recordAudit(r, "ENDPOINT_GROUP_MEMBERS_UPDATED", "endpoint/groups/"+groupID.String(), "SUCCESS", map[string]interface{}{
		"member_count": count,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"group_id":     groupID.String(),
		"member_count": count,
	})
}

// handleEndpointGroupAssignPolicy assigns an existing policy to one or more groups and wakes online agents.
func (h *Handler) handleEndpointGroupAssignPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GroupID  string   `json:"group_id"`
		GroupIDs []string `json:"group_ids"`
		PolicyID string   `json:"policy_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	policyID, err := uuid.Parse(strings.TrimSpace(req.PolicyID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy_id"})
		return
	}
	rawGroups := req.GroupIDs
	if strings.TrimSpace(req.GroupID) != "" {
		rawGroups = append(rawGroups, req.GroupID)
	}
	var gIDs []uuid.UUID
	for _, g := range rawGroups {
		if parsed, pErr := uuid.Parse(strings.TrimSpace(g)); pErr == nil {
			gIDs = append(gIDs, parsed)
		}
	}
	tenant := h.tenantScope(r)
	uuids, err := h.pgDB.AssignGroupPolicy(r.Context(), tenant, gIDs, policyID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	h.wakeTunnelAgents(uuids)

	h.recordAudit(r, "ENDPOINT_GROUP_POLICY_ASSIGNED", "endpoint/groups", "SUCCESS", map[string]interface{}{
		"policy_id":      policyID.String(),
		"groups_count":   len(gIDs),
		"affected_hosts": len(uuids),
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "assigned",
		"groups_count":   len(gIDs),
		"affected_hosts": len(uuids),
	})
}

// handleEndpointApplyModulePolicy creates/updates a FIM or USB/DLP policy and pushes it to endpoints, groups, or all.
func (h *Handler) handleEndpointApplyModulePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PolicyID    string                      `json:"policy_id"`
		Module      string                      `json:"module"`       // fim, dlp, both
		Name        string                      `json:"name"`
		Description string                      `json:"description"`
		TargetScope string                      `json:"target_scope"` // endpoints, groups, all
		AgentIDs    []string                    `json:"agent_ids"`
		GroupIDs    []string                    `json:"group_ids"`
		Config      models.EndpointPolicyConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	mod := strings.ToLower(strings.TrimSpace(req.Module))
	if mod != "fim" && mod != "dlp" && mod != "usb" && mod != "both" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "module must be fim, dlp, or both"})
		return
	}

	var polID *uuid.UUID
	if strings.TrimSpace(req.PolicyID) != "" {
		if parsed, err := uuid.Parse(strings.TrimSpace(req.PolicyID)); err == nil {
			polID = &parsed
		}
	}
	var aIDs, gIDs []uuid.UUID
	for _, s := range req.AgentIDs {
		if parsed, err := uuid.Parse(strings.TrimSpace(s)); err == nil {
			aIDs = append(aIDs, parsed)
		}
	}
	for _, s := range req.GroupIDs {
		if parsed, err := uuid.Parse(strings.TrimSpace(s)); err == nil {
			gIDs = append(gIDs, parsed)
		}
	}

	tenant := h.tenantScope(r)
	saved, affectedUUIDs, err := h.pgDB.ApplyModulePolicyToTargets(
		r.Context(), tenant, polID, mod, req.Name, req.Description, req.Config,
		req.TargetScope, aIDs, gIDs,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// Push sub-second policy refresh to every online affected agent via outbound control tunnel
	woken := h.wakeTunnelAgents(affectedUUIDs)

	h.recordAudit(r, "ENDPOINT_MODULE_POLICY_APPLIED", "endpoint/policies/"+mod, "SUCCESS", map[string]interface{}{
		"module":         mod,
		"policy_id":      saved.ID.String(),
		"policy_name":    saved.Name,
		"revision":       saved.Revision,
		"target_scope":   req.TargetScope,
		"affected_hosts": len(affectedUUIDs),
		"woken_live":     woken,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "applied",
		"policy":         saved,
		"affected_hosts": len(affectedUUIDs),
		"woken_live":     woken,
		"message":        fmt.Sprintf("%s policy %q (rev %d) applied to %d endpoint(s).", strings.ToUpper(mod), saved.Name, saved.Revision, len(affectedUUIDs)),
	})
}

func (h *Handler) wakeTunnelAgents(agentUUIDs []string) int {
	if h.tunnelHub == nil || len(agentUUIDs) == 0 {
		return 0
	}
	woken := 0
	for _, u := range agentUUIDs {
		if h.tunnelHub.DispatchControl(u, tunnel.ControlMessage{Type: "wake_tasks"}) == nil {
			woken++
		}
	}
	return woken
}
