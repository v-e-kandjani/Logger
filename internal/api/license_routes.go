package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/syslog-platform/logger/internal/license"
)

// resolveTenantModules fetches the configured sub-tenant module subset (empty = inherit platform modules).
func (h *Handler) resolveTenantModules(r *http.Request) (tenantSlug string, isRoot bool, tenantMods []string) {
	tenantSlug = h.tenantScope(r)
	if tenantSlug == "" || tenantSlug == "all" || tenantSlug == "default" {
		return "default", true, nil
	}
	if h.pgDB == nil {
		return tenantSlug, false, nil
	}
	t, err := h.pgDB.GetTenantBySlug(r.Context(), tenantSlug)
	if err != nil || t == nil {
		return tenantSlug, false, nil
	}
	return tenantSlug, false, t.EnabledModules
}

// requireModule enforces modular licensing across both platform license and MSSP sub-tenant entitlements.
func (h *Handler) requireModule(moduleID string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.licenseMgr != nil {
			_, isRoot, tenantMods := h.resolveTenantModules(r)
			if !h.licenseMgr.IsModuleAllowed(moduleID, tenantMods, isRoot) {
				writeJSON(w, http.StatusPaymentRequired, map[string]interface{}{
					"error":  fmt.Sprintf("Module '%s' is not enabled in the active license for this organization.", moduleID),
					"code":   "MODULE_NOT_LICENSED",
					"module": moduleID,
				})
				return
			}
		}
		next(w, r)
	}
}

// handleLicenseStatus returns platform offline license status + effective modules for the active tenant.
func (h *Handler) handleLicenseStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.licenseMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "license manager unavailable"})
		return
	}
	st := h.licenseMgr.Status()
	tenantSlug, isRoot, tenantMods := h.resolveTenantModules(r)
	effective := h.licenseMgr.EffectiveModules(tenantMods, isRoot)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"platform":           st,
		"active_tenant_slug": tenantSlug,
		"is_root_tenant":     isRoot,
		"tenant_modules":     tenantMods,
		"effective_modules":  effective,
	})
}

// handleLicenseActivate cryptographically verifies and activates an offline Ed25519 license key.
func (h *Handler) handleLicenseActivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.licenseMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "license manager unavailable"})
		return
	}
	var req struct {
		LicenseKey string `json:"license_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if strings.TrimSpace(req.LicenseKey) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "license_key is required"})
		return
	}

	st, err := h.licenseMgr.ActivateOfflineKey(req.LicenseKey)
	if err != nil {
		h.recordAudit(r, "LICENSE_ACTIVATION_FAILED", "system/license", "FAILED", map[string]interface{}{
			"error": err.Error(),
		})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if st.DeploymentMode == license.ModeSingle && h.pgDB != nil {
		h.pgDB.SyncSingleCustomerRootTenant(r.Context(), st.CustomerName, st.SubCompany)
	}

	h.recordAudit(r, "LICENSE_ACTIVATED", "system/license", "SUCCESS", map[string]interface{}{
		"license_id":      st.LicenseID,
		"customer_name":   st.CustomerName,
		"sub_company":     st.SubCompany,
		"deployment_mode": st.DeploymentMode,
		"modules":         st.Modules,
		"expires_at":      st.ExpiresAt,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"activated": true,
		"platform":  st,
	})
}

// handleLicenseDeactivate removes the installed offline license file and reverts to evaluation mode.
func (h *Handler) handleLicenseDeactivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.licenseMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "license manager unavailable"})
		return
	}
	st := h.licenseMgr.DeactivateLicense()
	h.recordAudit(r, "LICENSE_DEACTIVATED", "system/license", "SUCCESS", nil)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"deactivated": true,
		"platform":    st,
	})
}

// handleLicenseDeploymentMode configures MSSP vs Single-Customer + Sub-Company mode (before signed license lock).
func (h *Handler) handleLicenseDeploymentMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.licenseMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "license manager unavailable"})
		return
	}
	var req struct {
		DeploymentMode string `json:"deployment_mode"`
		CustomerName   string `json:"customer_name"`
		SubCompany     string `json:"sub_company"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	st, err := h.licenseMgr.SetDeploymentProfile(req.DeploymentMode, req.CustomerName, req.SubCompany)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if st.DeploymentMode == license.ModeSingle && h.pgDB != nil {
		h.pgDB.SyncSingleCustomerRootTenant(r.Context(), st.CustomerName, st.SubCompany)
	}
	h.recordAudit(r, "DEPLOYMENT_MODE_UPDATED", "system/license", "SUCCESS", map[string]interface{}{
		"deployment_mode": st.DeploymentMode,
		"customer_name":   st.CustomerName,
		"sub_company":     st.SubCompany,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"updated":  true,
		"platform": st,
	})
}

// handleLicenseOfflineRequest generates an offline .req payload bound to this server's MachineID.
func (h *Handler) handleLicenseOfflineRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.licenseMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "license manager unavailable"})
		return
	}
	var req struct {
		DeploymentMode string   `json:"deployment_mode"`
		CustomerName   string   `json:"customer_name"`
		SubCompany     string   `json:"sub_company"`
		Modules        []string `json:"modules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	doc, err := h.licenseMgr.BuildOfflineRequest(req.DeploymentMode, req.CustomerName, req.SubCompany, req.Modules)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"request_json": doc,
		"machine_id":   h.licenseMgr.MachineID(),
		"filename":     "logseal-license-request.req",
	})
}

// handleLicensePublicKey installs a custom offline Ed25519 vendor public verification key.
func (h *Handler) handleLicensePublicKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.licenseMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "license manager unavailable"})
		return
	}
	var req struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := h.licenseMgr.SetPublicKey(req.PublicKey); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	h.recordAudit(r, "LICENSE_PUBKEY_UPDATED", "system/license", "SUCCESS", nil)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"updated":  true,
		"platform": h.licenseMgr.Status(),
	})
}
