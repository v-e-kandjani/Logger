package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/syslog-platform/logger/internal/ueba"
)

// handleUEBAStats returns aggregate KPI metrics for UEBA dashboard
func (h *Handler) handleUEBAStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := h.tenantScope(r)
	stats, err := h.pgDB.GetUEBAStats(r.Context(), tenant)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, stats)
}

// handleUEBARiskLeaderboard returns top high-risk identities
func (h *Handler) handleUEBARiskLeaderboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := h.tenantScope(r)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 10
	}

	items, err := h.pgDB.GetUEBARiskLeaderboard(r.Context(), tenant, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"items": items,
		"total": len(items),
	})
}

// handleUEBAProfiles returns paginated behavioral baseline profiles
func (h *Handler) handleUEBAProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := h.tenantScope(r)
	search := r.URL.Query().Get("search")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if limit <= 0 {
		limit = 20
	}
	if page <= 0 {
		page = 1
	}
	offset := (page - 1) * limit

	profiles, total, err := h.pgDB.ListUEBAProfiles(r.Context(), tenant, search, limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"profiles": profiles,
		"total":    total,
		"page":     page,
		"limit":    limit,
	})
}

// handleUEBAAnomalies returns paginated detected behavioral anomalies
func (h *Handler) handleUEBAAnomalies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := h.tenantScope(r)
	username := r.URL.Query().Get("username")
	anomalyType := r.URL.Query().Get("type")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if limit <= 0 {
		limit = 50
	}
	if page <= 0 {
		page = 1
	}
	offset := (page - 1) * limit

	anomalies, total, err := h.pgDB.ListUEBAAnomalies(r.Context(), tenant, username, anomalyType, limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"anomalies": anomalies,
		"total":     total,
		"page":      page,
		"limit":     limit,
	})
}

// handleUEBASimulate enables security operators to simulate a synthetic UEBA anomaly for testing
func (h *Handler) handleUEBASimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if h.uebaEngine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "UEBA engine not initialized"})
		return
	}

	var req struct {
		Username    string `json:"username"`
		AnomalyType string `json:"anomaly_type"`
		SourceIP    string `json:"source_ip"`
		DeviceName  string `json:"device_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}

	tenant := h.tenantScope(r)
	anomaly, err := h.uebaEngine.SimulateAnomaly(r.Context(), tenant, req.Username, req.AnomalyType, req.SourceIP, req.DeviceName)
	if err != nil {
		h.recordAudit(r, "UEBA_SIMULATE_ANOMALY", "ueba/simulate", "FAILED", map[string]interface{}{
			"username":     req.Username,
			"anomaly_type": req.AnomalyType,
			"error":        err.Error(),
		})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "UEBA_SIMULATE_ANOMALY", "ueba/simulate", "SUCCESS", map[string]interface{}{
		"username":     req.Username,
		"anomaly_type": req.AnomalyType,
		"source_ip":    req.SourceIP,
		"tenant":       tenant,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "simulated",
		"anomaly": anomaly,
	})
}

// handleUEBAResetRisk allows operators to acknowledge/clear risk score for a user
func (h *Handler) handleUEBAResetRisk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
		return
	}

	tenant := h.tenantScope(r)
	if err := h.pgDB.ResetUEBARiskScore(r.Context(), tenant, req.Username); err != nil {
		h.recordAudit(r, "UEBA_RESET_RISK", "ueba/user/"+req.Username, "FAILED", map[string]interface{}{
			"username": req.Username,
			"tenant":   tenant,
			"error":    err.Error(),
		})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.recordAudit(r, "UEBA_RESET_RISK", "ueba/user/"+req.Username, "SUCCESS", map[string]interface{}{
		"username": req.Username,
		"tenant":   tenant,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "success",
		"username": req.Username,
		"message":  "Risk score successfully reset to 0",
	})
}

// handleUEBAGeoIPStatus returns active offline GeoIP resolver mode and entry count
func (h *Handler) handleUEBAGeoIPStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.uebaEngine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "UEBA engine not initialized"})
		return
	}
	writeJSON(w, http.StatusOK, h.uebaEngine.GeoIPStatus())
}

// handleUEBAGeoIPUpload validates and hot-reloads an offline CIDR GeoIP CSV database
func (h *Handler) handleUEBAGeoIPUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.uebaEngine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "UEBA engine not initialized"})
		return
	}

	// Limit upload to 32 MB
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed parsing multipart upload: " + err.Error()})
		return
	}

	file, _, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "csv file field 'file' is required"})
		return
	}
	defer file.Close()

	raw, err := io.ReadAll(file)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading uploaded file"})
		return
	}

	resolver, err := ueba.ParseCSVGeoResolver(bytes.NewReader(raw))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid GeoIP CSV format: " + err.Error()})
		return
	}
	if resolver.EntryCount() == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no valid CIDR rows found (expected: cidr,country,city,latitude,longitude)"})
		return
	}

	targetPath := filepath.Join("config", "geoip.csv")
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed preparing config directory: " + err.Error()})
		return
	}
	if err := os.WriteFile(targetPath, raw, 0o644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed saving GeoIP CSV: " + err.Error()})
		return
	}

	if h.pgDB != nil {
		_ = h.pgDB.SaveSetting(r.Context(), "ueba_geoip_db_path", targetPath)
	}
	h.uebaEngine.SetGeoResolverWithSource(resolver, targetPath)

	h.recordAudit(r, "UEBA_GEOIP_UPLOAD", "ueba/geoip", "SUCCESS", map[string]interface{}{
		"path":        targetPath,
		"entry_count": resolver.EntryCount(),
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "loaded",
		"geoip":  h.uebaEngine.GeoIPStatus(),
	})
}
