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
	"github.com/gorilla/websocket"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/tunnel"
)

var agentTunnelUpgrader = websocket.Upgrader{
	// Agents authenticate with a strong enrolled Bearer token (non-browser WebSocket client).
	CheckOrigin: func(r *http.Request) bool { return true },
}

// handleAgentControlWS accepts the agent's persistent outbound control WebSocket (/api/agent/v1/control).
func (h *Handler) handleAgentControlWS(w http.ResponseWriter, r *http.Request) {
	authAgent, ok := authenticatedAgentFromContext(r.Context())
	if !ok || authAgent == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "agent auth required"})
		return
	}
	if h.tunnelHub == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tunnel hub unavailable"})
		return
	}

	conn, err := agentTunnelUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	log.Printf("[TunnelHub] Agent control channel connected: %s (%s)", authAgent.Hostname, authAgent.AgentUUID)
	h.tunnelHub.ServeControlLoop(r.Context(), authAgent.AgentUUID, conn)
	log.Printf("[TunnelHub] Agent control channel disconnected: %s (%s)", authAgent.Hostname, authAgent.AgentUUID)
}

// handleAgentTunnelConnect accepts an agent's per-session outbound data WebSocket (/api/agent/v1/tunnel/connect?session_id=...).
func (h *Handler) handleAgentTunnelConnect(w http.ResponseWriter, r *http.Request) {
	authAgent, ok := authenticatedAgentFromContext(r.Context())
	if !ok || authAgent == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "agent auth required"})
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if sessionID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "session_id is required"})
		return
	}
	if h.tunnelHub == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tunnel hub unavailable"})
		return
	}

	conn, err := agentTunnelUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	if err := h.tunnelHub.AttachAgentStream(sessionID, authAgent.AgentUUID, conn); err != nil {
		_ = conn.WriteJSON(tunnel.ShellFrame{Type: "error", Error: err.Error()})
		_ = conn.Close()
		return
	}
	// Ownership of conn is now transferred to the waiting browser/proxy bridge goroutine.
}

// handleRemoteShellStart creates an audited interactive shell session and wakes the agent instantaneously.
func (h *Handler) handleRemoteShellStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
		Cols    int    `json:"cols"`
		Rows    int    `json:"rows"`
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
	if req.Cols <= 0 || req.Cols > 400 {
		req.Cols = 120
	}
	if req.Rows <= 0 || req.Rows > 120 {
		req.Rows = 32
	}

	tenant := h.tenantScope(r)
	agent, err := h.pgDB.GetAgentByID(r.Context(), agentID, tenant)
	if err != nil || agent == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "endpoint agent not found"})
		return
	}

	username := h.currentUsername(r)
	sourceIP := getClientIP(r)
	sessionID := uuid.New()

	idleTimeout := tunnel.DefaultIdleTimeout
	maxTenantSessions := 0
	if pamCfg, _ := h.pgDB.GetPAMSettings(r.Context(), tenant); pamCfg != nil {
		if pamCfg.IdleTimeoutMinutes >= 5 {
			idleTimeout = time.Duration(pamCfg.IdleTimeoutMinutes) * time.Minute
		}
		if pamCfg.MaxConcurrentSessions > 0 {
			maxTenantSessions = pamCfg.MaxConcurrentSessions
		}
	}

	ts := &tunnel.Session{
		ID:                sessionID,
		TenantSlug:        agent.TenantSlug,
		AgentID:           agent.ID,
		AgentUUID:         agent.AgentUUID,
		Hostname:          agent.Hostname,
		Protocol:          "shell",
		TargetPort:        0,
		CreatedBy:         username,
		SourceIP:          sourceIP,
		CreatedAt:         time.Now().UTC(),
		IdleTimeout:       idleTimeout,
		MaxTenantSessions: maxTenantSessions,
	}
	if err := h.tunnelHub.CreateSession(ts); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		return
	}

	dbSess := &models.RemoteAccessSession{
		ID:         sessionID,
		TenantSlug: agent.TenantSlug,
		AgentID:    agent.ID,
		AgentUUID:  agent.AgentUUID,
		Hostname:   agent.Hostname,
		Protocol:   "shell",
		TargetPort: 0,
		StartedBy:  username,
		SourceIP:   sourceIP,
		Status:     "pending",
		StartedAt:  ts.CreatedAt,
	}
	_ = h.pgDB.CreateRemoteAccessSession(r.Context(), dbSess)

	// Push sub-second open_shell over control channel; fallback to remote task queue if control WS is reconnecting
	dispatchedVia := "control_ws"
	if err := h.tunnelHub.DispatchControl(agent.AgentUUID, tunnel.ControlMessage{
		Type:      "open_shell",
		SessionID: sessionID.String(),
		Cols:      req.Cols,
		Rows:      req.Rows,
	}); err != nil {
		dispatchedVia = "task_fallback"
		_, tErr := h.pgDB.DispatchActiveResponseTask(
			r.Context(), agent.TenantSlug, agent.ID, "remote_shell",
			map[string]interface{}{
				"session_id": sessionID.String(),
				"cols":       req.Cols,
				"rows":       req.Rows,
			},
			username,
		)
		if tErr != nil {
			h.tunnelHub.RemoveSession(sessionID.String())
			_ = h.pgDB.FinishRemoteAccessSession(r.Context(), sessionID, "failed", 0, 0, tErr.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent tunnel offline and task queue failed: " + tErr.Error()})
			return
		}
	}

	h.recordAudit(r, "REMOTE_SHELL_STARTED", "endpoint/remote/shell", "SUCCESS", map[string]interface{}{
		"session_id":     sessionID.String(),
		"agent_id":       agent.ID.String(),
		"hostname":       agent.Hostname,
		"started_by":     username,
		"source_ip":      sourceIP,
		"dispatched_via": dispatchedVia,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id":     sessionID.String(),
		"hostname":       agent.Hostname,
		"os_type":        agent.OSType,
		"ws_path":        fmt.Sprintf("/api/v1/endpoint/remote/shell/ws?session_id=%s", sessionID.String()),
		"dispatched_via": dispatchedVia,
		"tunnel_online":  h.tunnelHub.IsAgentOnline(agent.AgentUUID),
	})
}

// handleRemoteShellWS upgrades the analyst's browser WebSocket and bridges it to the agent's PTY shell tunnel.
func (h *Handler) handleRemoteShellWS(w http.ResponseWriter, r *http.Request) {
	sessionIDStr := strings.TrimSpace(r.URL.Query().Get("session_id"))
	sessionID, err := uuid.Parse(sessionIDStr)
	if err != nil {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}

	sess, ok := h.tunnelHub.GetSession(sessionIDStr)
	if !ok || sess == nil || sess.Protocol != "shell" {
		http.Error(w, "remote shell session not found or expired", http.StatusNotFound)
		return
	}

	tenant := h.tenantScope(r)
	if tenant != "" && tenant != "all" && sess.TenantSlug != tenant {
		http.Error(w, "forbidden: tenant mismatch", http.StatusForbidden)
		return
	}

	browserConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer browserConn.Close()
	defer h.tunnelHub.RemoveSession(sessionIDStr)

	bridgeCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	h.tunnelHub.SetSessionCancel(sessionIDStr, cancel)

	// Wait up to 35s (sub-second via control WS, or next heartbeat if task fallback)
	agentConn, err := h.tunnelHub.WaitForAgentStream(bridgeCtx, sessionIDStr, 35*time.Second)
	if err != nil {
		_ = browserConn.WriteJSON(tunnel.ShellFrame{Type: "error", Error: err.Error()})
		_ = h.pgDB.FinishRemoteAccessSession(context.Background(), sessionID, "failed", 0, 0, err.Error())
		return
	}
	defer agentConn.Close()

	_ = h.pgDB.MarkRemoteAccessSessionActive(context.Background(), sessionID)

	txBytes, rxBytes := tunnel.BridgeWebSockets(bridgeCtx, browserConn, agentConn, sess.IdleTimeout)

	finalStatus := "closed"
	if bridgeCtx.Err() != nil {
		finalStatus = "terminated"
	}
	_ = h.pgDB.FinishRemoteAccessSession(context.Background(), sessionID, finalStatus, txBytes, rxBytes, "")
}

// handleRemoteSessionsList lists recent and active remote access sessions and online tunnel statuses.
func (h *Handler) handleRemoteSessionsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	tenant := h.tenantScope(r)
	sessions, err := h.pgDB.ListRemoteAccessSessions(r.Context(), tenant, 60)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"sessions":            sessions,
		"total":               len(sessions),
		"tunnel_online_uuids": h.tunnelHub.OnlineAgentUUIDs(),
	})
}

// handleRemoteSessionTerminate forcefully closes an active remote shell/RDP/SSH session.
func (h *Handler) handleRemoteSessionTerminate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	sessID, err := uuid.Parse(strings.TrimSpace(req.SessionID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid session_id"})
		return
	}

	tenant := h.tenantScope(r)
	if liveSess, ok := h.tunnelHub.GetSession(sessID.String()); ok {
		if tenant != "" && tenant != "all" && liveSess.TenantSlug != tenant {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: tenant mismatch"})
			return
		}
	}

	terminated := h.tunnelHub.TerminateSession(sessID.String())
	updated, dbErr := h.pgDB.FinishRemoteAccessSessionScoped(r.Context(), tenant, sessID, "terminated", 0, 0, "Terminated by "+h.currentUsername(r))
	if dbErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": dbErr.Error()})
		return
	}
	if !terminated && !updated {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remote session not found"})
		return
	}

	h.recordAudit(r, "REMOTE_SESSION_TERMINATED", "endpoint/remote/sessions/"+sessID.String(), "SUCCESS", map[string]interface{}{
		"session_id":  sessID.String(),
		"terminated":  terminated,
		"terminated_by": h.currentUsername(r),
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": sessID.String(),
		"terminated": terminated,
	})
}
