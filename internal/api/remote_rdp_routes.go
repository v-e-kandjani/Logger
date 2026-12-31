package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/tunnel"
)

var safeFilenameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func requestHostnameOnly(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		return h
	}
	return host
}

// handleRemoteCapabilities reports whether native TCP proxy and HTML5 guacd RDP/SSH are ready.
func (h *Handler) handleRemoteCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	guacdAddr := tunnel.GuacdAddress()
	html5OK := tunnel.CheckGuacdAvailable(guacdAddr, 1200*time.Millisecond)
	minP, maxP := h.tcpProxyMgr.PortRange()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"native_rdp_available": true,
		"native_ssh_available": true,
		"html5_rdp_available":  html5OK,
		"guacd_addr":           guacdAddr,
		"proxy_port_min":       minP,
		"proxy_port_max":       maxP,
	})
}

// handleRemoteNativeProxyStart starts a short-lived IP-locked TCP proxy for native RDP (.rdp) or SSH clients.
func (h *Handler) handleRemoteNativeProxyStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AgentID      string `json:"agent_id"`
		Protocol     string `json:"protocol"`    // rdp (default), ssh
		TargetPort   int    `json:"target_port"` // optional override (validated against allowlist)
		Username     string `json:"username"`    // optional prefill for .rdp file / ssh command
		CredentialID string `json:"credential_id"`
		Reason       string `json:"reason"`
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

	// Optional Light PAM credential prefill & policy enforcement
	tenant := h.tenantScope(r)
	pamCfg, _ := h.pgDB.GetPAMSettings(r.Context(), tenant)
	if pamCfg != nil && pamCfg.RequireReason && strings.TrimSpace(req.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Access reason / ticket justification is required by PAM policy."})
		return
	}
	if credStr := strings.TrimSpace(req.CredentialID); credStr != "" {
		if credID, cErr := uuid.Parse(credStr); cErr == nil {
			if cred, _, _, gErr := h.pgDB.GetPAMCredentialSecrets(r.Context(), tenant, credID); gErr == nil && cred != nil {
				if cred.Domain != "" && strings.ToLower(req.Protocol) != "ssh" {
					req.Username = cred.Domain + `\` + cred.Username
				} else {
					req.Username = cred.Username
				}
				h.pgDB.RecordPAMCredentialUse(r.Context(), credID)
				h.recordAudit(r, "PAM_CREDENTIAL_USED", "pam/credentials/"+credID.String(), "SUCCESS", map[string]interface{}{
					"credential_name": cred.Name,
					"protocol":        req.Protocol,
					"agent_id":        agentID.String(),
				})
			}
		}
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	targetPort := req.TargetPort
	dbProtocol := "rdp_native"
	switch proto {
	case "ssh":
		dbProtocol = "ssh"
		if targetPort == 0 {
			targetPort = 22
		}
	default:
		proto = "rdp"
		dbProtocol = "rdp_native"
		if targetPort == 0 {
			targetPort = 3389
		}
	}

	allowedPortsCSV := ""
	if pamCfg != nil {
		allowedPortsCSV = pamCfg.AllowedPorts
	}
	if !tunnel.ValidateTunnelPortAgainstPolicy(targetPort, allowedPortsCSV) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("target_port %d is not permitted by remote administration allowlist or PAM policy", targetPort)})
		return
	}

	agent, err := h.pgDB.GetAgentByID(r.Context(), agentID, tenant)
	if err != nil || agent == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "endpoint agent not found"})
		return
	}

	username := h.currentUsername(r)
	sourceIP := getClientIP(r)
	sessionID := uuid.New()

	idleTimeout := tunnel.DefaultIdleTimeout
	allowedIP := sourceIP
	maxTenantSessions := 0
	if pamCfg != nil {
		if pamCfg.IdleTimeoutMinutes >= 5 {
			idleTimeout = time.Duration(pamCfg.IdleTimeoutMinutes) * time.Minute
		}
		if !pamCfg.NativeProxyIPLock {
			allowedIP = ""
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
		Protocol:          dbProtocol,
		TargetPort:        targetPort,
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
		Protocol:   dbProtocol,
		TargetPort: targetPort,
		StartedBy:  username,
		SourceIP:   sourceIP,
		Status:     "pending",
		StartedAt:  ts.CreatedAt,
	}
	_ = h.pgDB.CreateRemoteAccessSession(r.Context(), dbSess)

	entry, err := h.tcpProxyMgr.StartNativeProxy(
		h.tunnelHub,
		ts,
		allowedIP,
		func() {
			_ = h.pgDB.MarkRemoteAccessSessionActive(context.Background(), sessionID)
		},
		func(status string, tx, rx int64, errMsg string) {
			_ = h.pgDB.FinishRemoteAccessSession(context.Background(), sessionID, status, tx, rx, errMsg)
		},
	)
	if err != nil {
		h.tunnelHub.RemoveSession(sessionID.String())
		_ = h.pgDB.FinishRemoteAccessSession(r.Context(), sessionID, "failed", 0, 0, err.Error())
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}

	// Dispatch outbound open_tcp command to agent immediately (task fallback if control WS offline)
	dispatchedVia := "control_ws"
	if err := h.tunnelHub.DispatchControl(agent.AgentUUID, tunnel.ControlMessage{
		Type:       "open_tcp",
		SessionID:  sessionID.String(),
		TargetHost: "127.0.0.1",
		TargetPort: targetPort,
	}); err != nil {
		dispatchedVia = "task_fallback"
		_, tErr := h.pgDB.DispatchActiveResponseTask(
			r.Context(), agent.TenantSlug, agent.ID, "remote_tcp",
			map[string]interface{}{
				"session_id":  sessionID.String(),
				"target_host": "127.0.0.1",
				"target_port": targetPort,
			},
			username,
		)
		if tErr != nil {
			h.tunnelHub.TerminateSession(sessionID.String())
			_ = h.pgDB.FinishRemoteAccessSession(r.Context(), sessionID, "failed", 0, 0, tErr.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent tunnel offline and task queue failed: " + tErr.Error()})
			return
		}
	}

	publicHost := requestHostnameOnly(r)
	if publicHost == "" {
		publicHost = "127.0.0.1"
	}

	h.recordAudit(r, "REMOTE_NATIVE_PROXY_STARTED", "endpoint/remote/"+dbProtocol, "SUCCESS", map[string]interface{}{
		"session_id":     sessionID.String(),
		"agent_id":       agent.ID.String(),
		"hostname":       agent.Hostname,
		"protocol":       dbProtocol,
		"target_port":    targetPort,
		"proxy_port":     entry.ListenPort,
		"allowed_ip":     allowedIP,
		"dispatched_via": dispatchedVia,
		"reason":         strings.TrimSpace(req.Reason),
	})

	sshUser := strings.TrimSpace(req.Username)
	if sshUser == "" {
		sshUser = "root"
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id":       sessionID.String(),
		"hostname":         agent.Hostname,
		"protocol":         dbProtocol,
		"proxy_host":       publicHost,
		"proxy_port":       entry.ListenPort,
		"allowed_ip":       allowedIP,
		"expires_at":       entry.ExpiresAt,
		"dispatched_via":   dispatchedVia,
		"rdp_download_url": fmt.Sprintf("/api/v1/endpoint/remote/rdp/file?session_id=%s&username=%s", url.QueryEscape(sessionID.String()), url.QueryEscape(strings.TrimSpace(req.Username))),
		"ssh_command":      fmt.Sprintf("ssh -p %d %s@%s", entry.ListenPort, sshUser, publicHost),
	})
}

// handleRemoteRDPFileDownload serves a ready-to-launch Microsoft Remote Desktop (.rdp) file.
func (h *Handler) handleRemoteRDPFileDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	entry, ok := h.tcpProxyMgr.GetEntry(sessionID)
	if !ok || entry == nil {
		http.Error(w, "RDP proxy session not found or expired", http.StatusNotFound)
		return
	}
	tenant := h.tenantScope(r)
	if tenant != "" && tenant != "all" && entry.TenantSlug != tenant {
		http.Error(w, "forbidden: tenant mismatch", http.StatusForbidden)
		return
	}

	host := requestHostnameOnly(r)
	if host == "" {
		host = "127.0.0.1"
	}
	rdpUser := strings.TrimSpace(r.URL.Query().Get("username"))
	content := tunnel.BuildRDPFileContent(host, entry.ListenPort, rdpUser)

	safeHost := safeFilenameRe.ReplaceAllString(entry.Hostname, "-")
	if safeHost == "" {
		safeHost = "endpoint"
	}
	w.Header().Set("Content-Type", "application/x-rdp; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safeHost+"-logseal.rdp"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
}

// handleRemoteHTML5Start creates an ephemeral in-memory HTML5 RDP/SSH session backed by Apache Guacamole guacd.
func (h *Handler) handleRemoteHTML5Start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AgentID      string `json:"agent_id"`
		Protocol     string `json:"protocol"` // rdp (default), ssh
		TargetPort   int    `json:"target_port"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		Domain       string `json:"domain"`
		CredentialID string `json:"credential_id"` // Light PAM zero-exposure server-side injection
		Width        int    `json:"width"`
		Height       int    `json:"height"`
		DPI          int    `json:"dpi"`
		Security     string `json:"security"` // any, nla, tls, rdp
		Reason       string `json:"reason"`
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

	tenant := h.tenantScope(r)
	pamCfg, _ := h.pgDB.GetPAMSettings(r.Context(), tenant)
	if pamCfg != nil && pamCfg.RequireReason && strings.TrimSpace(req.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Access reason / ticket justification is required by PAM policy."})
		return
	}
	if strings.TrimSpace(req.Security) == "" && pamCfg != nil && pamCfg.DefaultRDPSecurity != "" {
		req.Security = pamCfg.DefaultRDPSecurity
	}

	// Zero-Exposure Light PAM Injection: decrypt credential purely in backend RAM (never sent to browser)
	var plainPrivKey string
	if credStr := strings.TrimSpace(req.CredentialID); credStr != "" {
		credID, cErr := uuid.Parse(credStr)
		if cErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential_id"})
			return
		}
		if h.pamVault == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PAM vault unavailable"})
			return
		}
		cred, passEnc, privEnc, gErr := h.pgDB.GetPAMCredentialSecrets(r.Context(), tenant, credID)
		if gErr != nil || cred == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "saved PAM credential not found"})
			return
		}
		plainPass, dErr := h.pamVault.Decrypt(passEnc)
		if dErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed decrypting PAM credential"})
			return
		}
		if privEnc != "" {
			pk, pkErr := h.pamVault.Decrypt(privEnc)
			if pkErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed decrypting PAM private key"})
				return
			}
			plainPrivKey = pk
		}
		req.Username = cred.Username
		req.Password = plainPass
		req.Domain = cred.Domain
		h.pgDB.RecordPAMCredentialUse(r.Context(), credID)
		h.recordAudit(r, "PAM_CREDENTIAL_USED", "pam/credentials/"+credID.String(), "SUCCESS", map[string]interface{}{
			"credential_name": cred.Name,
			"protocol":        req.Protocol,
			"agent_id":        agentID.String(),
			"mode":            "html5_zero_exposure",
			"has_private_key": plainPrivKey != "",
		})
	}

	guacdAddr := tunnel.GuacdAddress()
	if !tunnel.CheckGuacdAvailable(guacdAddr, 1500*time.Millisecond) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": fmt.Sprintf("Apache Guacamole daemon (guacd) is not reachable at %s. Start the guacd sidecar via docker compose up -d or use Native RDP (.rdp) mode.", guacdAddr),
		})
		return
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	targetPort := req.TargetPort
	dbProtocol := "rdp_html5"
	if proto == "ssh" {
		dbProtocol = "ssh_html5"
		if targetPort == 0 {
			targetPort = 22
		}
	} else {
		proto = "rdp"
		if targetPort == 0 {
			targetPort = 3389
		}
	}
	allowedPortsCSV := ""
	if pamCfg != nil {
		allowedPortsCSV = pamCfg.AllowedPorts
	}
	if !tunnel.ValidateTunnelPortAgainstPolicy(targetPort, allowedPortsCSV) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("target_port %d is not permitted by remote administration allowlist or PAM policy", targetPort)})
		return
	}

	agent, err := h.pgDB.GetAgentByID(r.Context(), agentID, tenant)
	if err != nil || agent == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "endpoint agent not found"})
		return
	}

	if req.Width <= 0 || req.Width > 4096 {
		req.Width = 1280
	}
	if req.Width < 640 {
		req.Width = 640
	}
	req.Width &^= 1
	if req.Height <= 0 || req.Height > 2160 {
		req.Height = 800
	}
	if req.Height < 480 {
		req.Height = 480
	}
	req.Height &^= 1
	if req.DPI < 72 || req.DPI > 240 {
		req.DPI = 96
	}

	username := h.currentUsername(r)
	sourceIP := getClientIP(r)
	sessionID := uuid.New()

	idleTimeout := tunnel.DefaultIdleTimeout
	disableClipboard := false
	maxTenantSessions := 0
	if pamCfg != nil {
		if pamCfg.IdleTimeoutMinutes >= 5 {
			idleTimeout = time.Duration(pamCfg.IdleTimeoutMinutes) * time.Minute
		}
		disableClipboard = !pamCfg.EnableClipboard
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
		Protocol:          dbProtocol,
		TargetPort:        targetPort,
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

	// Store ephemeral credentials in RAM only (consumed once when WS connects; never logged or persisted)
	h.guacStore.Put(&tunnel.GuacConnectParams{
		SessionID:        sessionID.String(),
		TenantSlug:       agent.TenantSlug,
		Protocol:         proto,
		Username:         req.Username,
		Password:         req.Password,
		PrivateKey:       plainPrivKey,
		Domain:           req.Domain,
		Width:            req.Width,
		Height:           req.Height,
		DPI:              req.DPI,
		Security:         req.Security,
		IgnoreCert:       true,
		DisableClipboard: disableClipboard,
		ExpiresAt:        time.Now().UTC().Add(2 * time.Minute),
	})

	dbSess := &models.RemoteAccessSession{
		ID:         sessionID,
		TenantSlug: agent.TenantSlug,
		AgentID:    agent.ID,
		AgentUUID:  agent.AgentUUID,
		Hostname:   agent.Hostname,
		Protocol:   dbProtocol,
		TargetPort: targetPort,
		StartedBy:  username,
		SourceIP:   sourceIP,
		Status:     "pending",
		StartedAt:  ts.CreatedAt,
	}
	_ = h.pgDB.CreateRemoteAccessSession(r.Context(), dbSess)

	dispatchedVia := "control_ws"
	if err := h.tunnelHub.DispatchControl(agent.AgentUUID, tunnel.ControlMessage{
		Type:       "open_tcp",
		SessionID:  sessionID.String(),
		TargetHost: "127.0.0.1",
		TargetPort: targetPort,
	}); err != nil {
		dispatchedVia = "task_fallback"
		_, tErr := h.pgDB.DispatchActiveResponseTask(
			r.Context(), agent.TenantSlug, agent.ID, "remote_tcp",
			map[string]interface{}{
				"session_id":  sessionID.String(),
				"target_host": "127.0.0.1",
				"target_port": targetPort,
			},
			username,
		)
		if tErr != nil {
			h.tunnelHub.RemoveSession(sessionID.String())
			_, _ = h.guacStore.Take(sessionID.String())
			_ = h.pgDB.FinishRemoteAccessSession(r.Context(), sessionID, "failed", 0, 0, tErr.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent tunnel offline and task queue failed: " + tErr.Error()})
			return
		}
	}

	h.recordAudit(r, "REMOTE_HTML5_STARTED", "endpoint/remote/"+dbProtocol, "SUCCESS", map[string]interface{}{
		"session_id":     sessionID.String(),
		"agent_id":       agent.ID.String(),
		"hostname":       agent.Hostname,
		"protocol":       dbProtocol,
		"target_port":    targetPort,
		"rdp_username":   req.Username,
		"source_ip":      sourceIP,
		"dispatched_via": dispatchedVia,
		"reason":         strings.TrimSpace(req.Reason),
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id":     sessionID.String(),
		"hostname":       agent.Hostname,
		"protocol":       dbProtocol,
		"width":          req.Width,
		"height":         req.Height,
		"dispatched_via": dispatchedVia,
		"ws_path":        fmt.Sprintf("/api/v1/endpoint/remote/rdp/ws?session_id=%s", sessionID.String()),
	})
}

// handleRemoteHTML5WS upgrades the browser WebSocket and bridges Guacamole protocol via guacd -> agent tunnel.
func (h *Handler) handleRemoteHTML5WS(w http.ResponseWriter, r *http.Request) {
	sessionIDStr := strings.TrimSpace(r.URL.Query().Get("session_id"))
	sessionID, err := uuid.Parse(sessionIDStr)
	if err != nil {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}

	sess, ok := h.tunnelHub.GetSession(sessionIDStr)
	if !ok || sess == nil {
		http.Error(w, "remote HTML5 session not found or expired", http.StatusNotFound)
		return
	}

	tenant := h.tenantScope(r)
	if tenant != "" && tenant != "all" && sess.TenantSlug != tenant {
		http.Error(w, "forbidden: tenant mismatch", http.StatusForbidden)
		return
	}

	params, ok := h.guacStore.Take(sessionIDStr)
	if !ok || params == nil {
		http.Error(w, "session credentials expired or already consumed", http.StatusGone)
		return
	}

	browserWS, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer browserWS.Close()
	defer h.tunnelHub.RemoveSession(sessionIDStr)

	bridgeCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	h.tunnelHub.SetSessionCancel(sessionIDStr, cancel)

	_ = h.pgDB.MarkRemoteAccessSessionActive(context.Background(), sessionID)

	tx, rx, bridgeErr := tunnel.BridgeGuacamoleWS(
		bridgeCtx,
		tunnel.GuacdAddress(),
		tunnel.GuacdBridgeHost(),
		params,
		browserWS,
		h.tunnelHub,
		sessionIDStr,
		sess.IdleTimeout,
	)

	finalStatus := "closed"
	errMsg := ""
	if bridgeErr != nil {
		finalStatus = "failed"
		errMsg = bridgeErr.Error()
		_ = browserWS.WriteMessage(websocket.TextMessage, []byte(tunnel.EncodeInstruction("error", errMsg, "519")))
	} else if bridgeCtx.Err() != nil {
		finalStatus = "terminated"
	}
	_ = h.pgDB.FinishRemoteAccessSession(context.Background(), sessionID, finalStatus, tx, rx, errMsg)
}
