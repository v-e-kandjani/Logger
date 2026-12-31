package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/tunnel"
)

// handlePAMCredentials lists or creates encrypted Light PAM vault credentials.
func (h *Handler) handlePAMCredentials(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenantScope(r)
	switch r.Method {
	case http.MethodGet:
		proto := strings.TrimSpace(r.URL.Query().Get("protocol"))
		search := strings.TrimSpace(r.URL.Query().Get("search"))
		var agentUUID *uuid.UUID
		if aStr := strings.TrimSpace(r.URL.Query().Get("agent_id")); aStr != "" {
			if parsed, err := uuid.Parse(aStr); err == nil {
				agentUUID = &parsed
			}
		}
		items, err := h.pgDB.ListPAMCredentials(r.Context(), tenant, proto, search, agentUUID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"credentials": items,
			"total":       len(items),
		})

	case http.MethodPost:
		var req struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Protocol    string `json:"protocol"`
			Username    string `json:"username"`
			Domain      string `json:"domain"`
			Password    string `json:"password"`
			PrivateKey  string `json:"private_key"`
			AgentID     string `json:"agent_id"`
			GroupID     string `json:"group_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if h.pamVault == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PAM vault unavailable"})
			return
		}

		passEnc, err := h.pamVault.Encrypt(req.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed encrypting password"})
			return
		}
		privEnc, err := h.pamVault.Encrypt(req.PrivateKey)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed encrypting private key"})
			return
		}

		cred := &models.PAMCredential{
			TenantSlug:  tenant,
			Name:        req.Name,
			Description: req.Description,
			Protocol:    req.Protocol,
			Username:    req.Username,
			Domain:      req.Domain,
			CreatedBy:   h.currentUsername(r),
		}
		if aStr := strings.TrimSpace(req.AgentID); aStr != "" {
			if parsed, pErr := uuid.Parse(aStr); pErr == nil {
				cred.AgentID = &parsed
			}
		}
		if gStr := strings.TrimSpace(req.GroupID); gStr != "" {
			if parsed, pErr := uuid.Parse(gStr); pErr == nil {
				cred.GroupID = &parsed
			}
		}

		created, err := h.pgDB.CreatePAMCredential(r.Context(), cred, passEnc, privEnc)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		h.recordAudit(r, "PAM_CREDENTIAL_CREATED", "pam/credentials/"+created.ID.String(), "SUCCESS", map[string]interface{}{
			"credential_id": created.ID.String(),
			"name":          created.Name,
			"protocol":      created.Protocol,
			"username":      created.Username,
		})
		writeJSON(w, http.StatusCreated, created)

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handlePAMCredentialDetail updates or deletes a specific PAM vault credential.
func (h *Handler) handlePAMCredentialDetail(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenantScope(r)
	idStr := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/pam/credentials/"), "/")
	credID, err := uuid.Parse(idStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential UUID"})
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req struct {
			Name        string  `json:"name"`
			Description string  `json:"description"`
			Protocol    string  `json:"protocol"`
			Username    string  `json:"username"`
			Domain      string  `json:"domain"`
			Password    *string `json:"password"`
			PrivateKey  *string `json:"private_key"`
			AgentID     string  `json:"agent_id"`
			GroupID     string  `json:"group_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if h.pamVault == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PAM vault unavailable"})
			return
		}

		var passEnc, privEnc string
		var updatePass, updateKey bool
		if req.Password != nil && *req.Password != "" {
			enc, encErr := h.pamVault.Encrypt(*req.Password)
			if encErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed encrypting password"})
				return
			}
			passEnc = enc
			updatePass = true
		}
		if req.PrivateKey != nil && *req.PrivateKey != "" {
			enc, encErr := h.pamVault.Encrypt(*req.PrivateKey)
			if encErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed encrypting private key"})
				return
			}
			privEnc = enc
			updateKey = true
		}

		cred := &models.PAMCredential{
			ID:          credID,
			Name:        req.Name,
			Description: req.Description,
			Protocol:    req.Protocol,
			Username:    req.Username,
			Domain:      req.Domain,
		}
		if aStr := strings.TrimSpace(req.AgentID); aStr != "" {
			if parsed, pErr := uuid.Parse(aStr); pErr == nil {
				cred.AgentID = &parsed
			}
		}
		if gStr := strings.TrimSpace(req.GroupID); gStr != "" {
			if parsed, pErr := uuid.Parse(gStr); pErr == nil {
				cred.GroupID = &parsed
			}
		}

		if err := h.pgDB.UpdatePAMCredential(r.Context(), tenant, cred, passEnc, updatePass, privEnc, updateKey); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		h.recordAudit(r, "PAM_CREDENTIAL_UPDATED", "pam/credentials/"+credID.String(), "SUCCESS", map[string]interface{}{
			"name":             cred.Name,
			"password_rotated": updatePass,
		})
		writeJSON(w, http.StatusOK, map[string]bool{"updated": true})

	case http.MethodDelete:
		if err := h.pgDB.DeletePAMCredential(r.Context(), tenant, credID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		h.recordAudit(r, "PAM_CREDENTIAL_DELETED", "pam/credentials/"+credID.String(), "SUCCESS", nil)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handlePAMCredentialReveal decrypts a stored secret for an authorized operator with mandatory audit logging.
func (h *Handler) handlePAMCredentialReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	credID, err := uuid.Parse(strings.TrimSpace(req.ID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential id"})
		return
	}
	if h.pamVault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PAM vault unavailable"})
		return
	}

	tenant := h.tenantScope(r)
	if pamCfg, sErr := h.pgDB.GetPAMSettings(r.Context(), tenant); sErr == nil && pamCfg != nil {
		if !pamCfg.AllowCredentialReveal {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Manual password reveal is disabled by PAM Zero-Exposure policy. Use server-side auto-injection in HTML5 RDP/SSH."})
			return
		}
		if pamCfg.RequireReason && strings.TrimSpace(req.Reason) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Access reason / ticket justification is required by PAM policy."})
			return
		}
	}

	cred, passEnc, privEnc, err := h.pgDB.GetPAMCredentialSecrets(r.Context(), tenant, credID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	password, err := h.pamVault.Decrypt(passEnc)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed decrypting credential"})
		return
	}
	privateKey, err := h.pamVault.Decrypt(privEnc)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed decrypting private key"})
		return
	}

	h.pgDB.RecordPAMCredentialUse(r.Context(), credID)
	h.recordAudit(r, "PAM_CREDENTIAL_REVEALED", "pam/credentials/"+credID.String(), "SUCCESS", map[string]interface{}{
		"credential_id": credID.String(),
		"name":          cred.Name,
		"username":      cred.Username,
		"revealed_by":   h.currentUsername(r),
		"source_ip":     getClientIP(r),
		"reason":        strings.TrimSpace(req.Reason),
	})

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":          cred.ID.String(),
		"name":        cred.Name,
		"username":    cred.Username,
		"domain":      cred.Domain,
		"password":    password,
		"private_key": privateKey,
	})
}

// handlePAMSettings reads or updates per-tenant Remote Connection & Light PAM governance policies.
func (h *Handler) handlePAMSettings(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenantScope(r)
	switch r.Method {
	case http.MethodGet:
		cfg, err := h.pgDB.GetPAMSettings(r.Context(), tenant)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		guacdAddr := tunnel.GuacdAddress()
		guacdOK := tunnel.CheckGuacdAvailable(guacdAddr, 1200*time.Millisecond)
		minP, maxP := h.tcpProxyMgr.PortRange()
		keySource := "unavailable"
		if h.pamVault != nil {
			keySource = h.pamVault.KeySource()
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"settings": cfg,
			"diagnostics": map[string]interface{}{
				"guacd_available": guacdOK,
				"guacd_addr":      guacdAddr,
				"proxy_port_min":  minP,
				"proxy_port_max":  maxP,
				"vault_cipher":    "AES-256-GCM",
				"vault_key_source": keySource,
			},
		})

	case http.MethodPut:
		var req models.PAMSettings
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		req.TenantSlug = tenant
		req.UpdatedBy = h.currentUsername(r)
		saved, err := h.pgDB.UpsertPAMSettings(r.Context(), &req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		h.recordAudit(r, "PAM_SETTINGS_UPDATED", "pam/settings", "SUCCESS", map[string]interface{}{
			"default_resolution":      saved.DefaultResolution,
			"default_rdp_security":    saved.DefaultRDPSecurity,
			"idle_timeout_minutes":    saved.IdleTimeoutMinutes,
			"max_concurrent_sessions": saved.MaxConcurrentSessions,
			"enable_clipboard":        saved.EnableClipboard,
			"allow_credential_reveal": saved.AllowCredentialReveal,
			"require_reason":          saved.RequireReason,
			"native_proxy_ip_lock":    saved.NativeProxyIPLock,
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"updated":  true,
			"settings": saved,
		})

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}
