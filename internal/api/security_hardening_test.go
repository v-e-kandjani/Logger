package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/archive"
	"github.com/syslog-platform/logger/internal/database/postgres"
	"github.com/syslog-platform/logger/internal/license"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/tunnel"
)

func newTestSessionCookie(h *Handler, username, role, tenant string, isTenantAdmin bool) *http.Cookie {
	tok := h.sessions.Create(&models.User{
		ID:            uuid.New(),
		Username:      username,
		FullName:      username,
		Role:          role,
		TenantSlug:    tenant,
		IsTenantAdmin: isTenantAdmin,
		IsEnabled:     true,
	})
	return &http.Cookie{Name: SessionCookieName, Value: tok}
}

func TestRequireAgentAuthAndAntiSpoofing(t *testing.T) {
	validToken := "lp_agt_supersecret_token_123"
	validHash := postgres.HashToken(validToken)
	enrolledAgent := &authenticatedAgent{
		ID:         uuid.New(),
		AgentUUID:  "agent-uuid-alpha",
		TenantSlug: "acme",
		Hostname:   "host-alpha",
		IPAddress:  "10.0.1.5",
		OSType:     "linux",
	}

	h := &Handler{
		sessions: NewSessionManager(),
		agentTokenVerifier: func(ctx context.Context, tokenHash string) (*authenticatedAgent, error) {
			if tokenHash == validHash {
				return enrolledAgent, nil
			}
			return nil, errors.New("not found")
		},
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	t.Run("RejectsMissingBearerToken", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/agent/v1/config?agent_uuid=agent-uuid-alpha", nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for missing token, got %d", w.Code)
		}
	})

	t.Run("RejectsInvalidBearerToken", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/agent/v1/config?agent_uuid=agent-uuid-alpha", nil)
		r.Header.Set("Authorization", "Bearer lp_agt_wrong_token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for invalid token, got %d", w.Code)
		}
	})

	t.Run("RejectsQueryUUIDSpoofing", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/agent/v1/config?agent_uuid=agent-uuid-victim", nil)
		r.Header.Set("Authorization", "Bearer "+validToken)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for mismatched query agent_uuid, got %d", w.Code)
		}
	})

	t.Run("RejectsHeaderUUIDSpoofing", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/agent/v1/config", nil)
		r.Header.Set("Authorization", "Bearer "+validToken)
		r.Header.Set("X-Agent-UUID", "agent-uuid-victim")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for mismatched X-Agent-UUID header, got %d", w.Code)
		}
	})

	t.Run("RejectsBodyUUIDSpoofingOnHeartbeat", func(t *testing.T) {
		body, _ := json.Marshal(models.AgentHeartbeatRequest{
			AgentUUID: "agent-uuid-victim",
			Hostname:  "spoofed-host",
		})
		r := httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+validToken)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for mismatched body agent_uuid, got %d", w.Code)
		}
	})

	t.Run("AllowsValidAuthenticatedAgent", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/agent/v1/config?agent_uuid=agent-uuid-alpha", nil)
		r.Header.Set("Authorization", "Bearer "+validToken)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for valid authenticated agent, got %d", w.Code)
		}
	})
}

func TestRBACRoleEnforcement(t *testing.T) {
	h := &Handler{
		sessions: NewSessionManager(),
	}

	okHandler := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}

	roCookie := newTestSessionCookie(h, "readonly1", "Read Only", "default", false)
	auditorCookie := newTestSessionCookie(h, "auditor1", "Auditor", "default", false)
	operatorCookie := newTestSessionCookie(h, "operator1", "Operator", "default", false)
	analystCookie := newTestSessionCookie(h, "analyst1", "Security Analyst", "default", false)
	tenantAdminCookie := newTestSessionCookie(h, "tadmin1", "Super Administrator", "customer-a", true)
	rootAdminCookie := newTestSessionCookie(h, "admin", "Super Administrator", "default", false)

	rootOnly := h.requireRootSuperAdmin(okHandler)
	writeRootOnly := h.requireWriteRootSuperAdmin(okHandler)
	analystOrAdmin := h.requireRoles(okHandler, "Security Analyst", "TenantAdmin")
	operatorWrite := h.requireWriteRoles(okHandler, "Operator", "TenantAdmin")

	cases := []struct {
		name     string
		handler  http.HandlerFunc
		method   string
		cookie   *http.Cookie
		wantCode int
	}{
		{"ReadOnlyBlockedOnRootOnly", rootOnly, http.MethodPost, roCookie, http.StatusForbidden},
		{"AuditorBlockedOnRootOnly", rootOnly, http.MethodPost, auditorCookie, http.StatusForbidden},
		{"AnalystBlockedOnRootOnly", rootOnly, http.MethodPost, analystCookie, http.StatusForbidden},
		{"TenantSuperAdminBlockedOnRootOnly", rootOnly, http.MethodPost, tenantAdminCookie, http.StatusForbidden},
		{"RootSuperAdminAllowedOnRootOnly", rootOnly, http.MethodPost, rootAdminCookie, http.StatusOK},

		{"ReadOnlyAllowedOnWriteRootGET", writeRootOnly, http.MethodGet, roCookie, http.StatusOK},
		{"ReadOnlyBlockedOnWriteRootPOST", writeRootOnly, http.MethodPost, roCookie, http.StatusForbidden},
		{"RootSuperAdminAllowedOnWriteRootPOST", writeRootOnly, http.MethodPost, rootAdminCookie, http.StatusOK},

		{"ReadOnlyBlockedOnAnalystAction", analystOrAdmin, http.MethodPost, roCookie, http.StatusForbidden},
		{"AuditorBlockedOnAnalystAction", analystOrAdmin, http.MethodPost, auditorCookie, http.StatusForbidden},
		{"OperatorBlockedOnAnalystAction", analystOrAdmin, http.MethodPost, operatorCookie, http.StatusForbidden},
		{"AnalystAllowedOnAnalystAction", analystOrAdmin, http.MethodPost, analystCookie, http.StatusOK},
		{"TenantAdminAllowedOnAnalystAction", analystOrAdmin, http.MethodPost, tenantAdminCookie, http.StatusOK},

		{"ReadOnlyAllowedOnOperatorWriteGET", operatorWrite, http.MethodGet, roCookie, http.StatusOK},
		{"ReadOnlyBlockedOnOperatorWritePOST", operatorWrite, http.MethodPost, roCookie, http.StatusForbidden},
		{"OperatorAllowedOnOperatorWritePOST", operatorWrite, http.MethodPost, operatorCookie, http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/api/v1/test", nil)
			if tc.cookie != nil {
				r.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			tc.handler(w, r)
			if w.Code != tc.wantCode {
				t.Errorf("expected HTTP %d, got %d (body: %s)", tc.wantCode, w.Code, w.Body.String())
			}
		})
	}

	t.Run("HandleTenantsFailsClosedWithoutSession", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/tenants", nil)
		w := httptest.NewRecorder()
		h.handleTenants(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when session missing on handleTenants, got %d", w.Code)
		}
	})

	t.Run("HandleTenantPruneBlocksRootReadOnly", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/prune", nil)
		r.AddCookie(roCookie)
		w := httptest.NewRecorder()
		h.handleTenantPrune(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for root Read Only user on handleTenantPrune, got %d", w.Code)
		}
	})
}

func TestCrossTenantExportIsolation(t *testing.T) {
	mgr := archive.NewExportJobManager(nil)
	now := time.Now().UTC()

	globalJob, err := mgr.StartJob(archive.CustomRangeOptions{
		Start:  now.Add(-time.Hour),
		End:    now,
		Format: "bundle",
		Tenant: "", // Global root export
	})
	if err != nil {
		t.Fatalf("failed creating global export job: %v", err)
	}
	tenantAJob, err := mgr.StartJob(archive.CustomRangeOptions{
		Start:  now.Add(-time.Hour),
		End:    now,
		Format: "bundle",
		Tenant: "tenant-a",
	})
	if err != nil {
		t.Fatalf("failed creating tenant-a export job: %v", err)
	}

	h := &Handler{
		sessions:     NewSessionManager(),
		exportJobMgr: mgr,
	}

	tenantACookie := newTestSessionCookie(h, "user-a", "Security Analyst", "tenant-a", false)
	tenantBCookie := newTestSessionCookie(h, "user-b", "Security Analyst", "tenant-b", false)
	rootCookie := newTestSessionCookie(h, "admin", "Super Administrator", "default", false)

	t.Run("TenantBCannotReadGlobalRootExportStatus", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/archives/export-custom/status?job_id="+globalJob.ID, nil)
		r.AddCookie(tenantBCookie)
		w := httptest.NewRecorder()
		h.handleExportCustomStatus(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant-b accessing global export status, got %d", w.Code)
		}
	})

	t.Run("TenantBCannotDownloadGlobalRootExport", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/archives/export-custom/download?job_id="+globalJob.ID, nil)
		r.AddCookie(tenantBCookie)
		w := httptest.NewRecorder()
		h.handleExportCustomDownload(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant-b downloading global export, got %d", w.Code)
		}
	})

	t.Run("TenantBCannotAccessTenantAExport", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/archives/export-custom/status?job_id="+tenantAJob.ID, nil)
		r.AddCookie(tenantBCookie)
		w := httptest.NewRecorder()
		h.handleExportCustomStatus(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant-b accessing tenant-a export, got %d", w.Code)
		}
	})

	t.Run("TenantACanAccessOwnExportStatus", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/archives/export-custom/status?job_id="+tenantAJob.ID, nil)
		r.AddCookie(tenantACookie)
		w := httptest.NewRecorder()
		h.handleExportCustomStatus(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for tenant-a accessing own export, got %d", w.Code)
		}
	})

	t.Run("RootOperatorCanAccessGlobalExportStatus", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/archives/export-custom/status?job_id="+globalJob.ID, nil)
		r.AddCookie(rootCookie)
		w := httptest.NewRecorder()
		h.handleExportCustomStatus(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for root accessing global export, got %d", w.Code)
		}
	})

	t.Run("AsyncExportCustomBindsTenantScope", func(t *testing.T) {
		payload := map[string]any{
			"start":  now.Add(-time.Hour).Format(time.RFC3339),
			"end":    now.Format(time.RFC3339),
			"format": "bundle",
		}
		body, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/archives/export-custom", bytes.NewReader(body))
		r.AddCookie(tenantACookie)
		w := httptest.NewRecorder()
		h.handleExportCustomRange(w, r)
		if w.Code != http.StatusAccepted {
			t.Fatalf("expected 202 for async custom export, got %d (body: %s)", w.Code, w.Body.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		jobID, _ := resp["job_id"].(string)
		job, ok := mgr.GetJob(jobID)
		if !ok {
			t.Fatalf("created job %q not found", jobID)
		}
		if gotTenant := job.Snapshot().Options.Tenant; gotTenant != "tenant-a" {
			t.Fatalf("expected async custom export tenant to be 'tenant-a', got %q", gotTenant)
		}
	})
}

func TestGetClientIPSpoofingResistance(t *testing.T) {
	_, proxyNet, _ := net.ParseCIDR("10.10.0.0/24")
	trusted := []*net.IPNet{proxyNet}

	t.Run("IgnoresSpoofedXFFFromUntrustedPeer", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/edge/heartbeat", nil)
		r.RemoteAddr = "203.0.113.42:54321"
		r.Header.Set("X-Forwarded-For", "10.0.0.5")
		if got := getClientIPWithTrustedProxies(r, trusted); got != "203.0.113.42" {
			t.Fatalf("expected untrusted peer IP 203.0.113.42, got %q", got)
		}
	})

	t.Run("HonorsValidXFFFromLoopbackProxy", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/edge/heartbeat", nil)
		r.RemoteAddr = "127.0.0.1:41234"
		r.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
		if got := getClientIPWithTrustedProxies(r, trusted); got != "198.51.100.7" {
			t.Fatalf("expected forwarded client IP 198.51.100.7, got %q", got)
		}
	})

	t.Run("HonorsValidXFFFromConfiguredTrustedProxy", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/edge/heartbeat", nil)
		r.RemoteAddr = "10.10.0.5:443"
		r.Header.Set("X-Forwarded-For", "198.51.100.9")
		if got := getClientIPWithTrustedProxies(r, trusted); got != "198.51.100.9" {
			t.Fatalf("expected forwarded client IP 198.51.100.9, got %q", got)
		}
	})

	t.Run("RejectsMalformedXFFEvenFromTrustedProxy", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/edge/heartbeat", nil)
		r.RemoteAddr = "10.10.0.5:443"
		r.Header.Set("X-Forwarded-For", "' OR 1=1--")
		if got := getClientIPWithTrustedProxies(r, trusted); got != "10.10.0.5" {
			t.Fatalf("expected fallback to peer IP 10.10.0.5 on malformed XFF, got %q", got)
		}
	})
}

func TestCheckWebSocketOrigin(t *testing.T) {
	cases := []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{"NoOriginNonBrowser", "siem.local:8443", "", true},
		{"SameOriginHTTPS", "siem.local:8443", "https://siem.local:8443", true},
		{"SameOriginCaseInsensitive", "SIEM.LOCAL:8080", "http://siem.local:8080", true},
		{"CrossOriginEvilSite", "siem.local:8443", "https://evil.example.com", false},
		{"CrossOriginDifferentPort", "siem.local:8443", "https://siem.local:9999", false},
		{"MalformedOrigin", "siem.local:8443", "://bad-origin", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/logs/live", nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if got := checkWebSocketOrigin(r); got != tc.want {
				t.Errorf("checkWebSocketOrigin(host=%q, origin=%q) = %v, want %v", tc.host, tc.origin, got, tc.want)
			}
		})
	}
}

func TestAuthRateLimiter(t *testing.T) {
	rl := NewAuthRateLimiter(3, 1*time.Minute)
	key := "login:203.0.113.10"

	for i := 0; i < 3; i++ {
		if ok, _ := rl.Allow(key); !ok {
			t.Fatalf("expected attempt %d to be allowed", i+1)
		}
		rl.RecordFailure(key)
	}

	if ok, retry := rl.Allow(key); ok || retry < 1 {
		t.Fatalf("expected 4th attempt to be blocked with retryAfter >= 1, got ok=%v retry=%d", ok, retry)
	}

	rl.Reset(key)
	if ok, _ := rl.Allow(key); !ok {
		t.Fatal("expected key to be allowed after Reset")
	}

	// Concurrent race check
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_, _ = rl.Allow("login:198.51.100.1")
				rl.RecordFailure("login:198.51.100.1")
				if i%10 == 0 {
					rl.Reset("login:198.51.100.1")
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestIsHTTPSRequest(t *testing.T) {
	rPlain := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	if isHTTPSRequest(rPlain) {
		t.Fatal("expected plain HTTP request to return false")
	}

	rProxy := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	rProxy.Header.Set("X-Forwarded-Proto", "https")
	if !isHTTPSRequest(rProxy) {
		t.Fatal("expected X-Forwarded-Proto: https to return true")
	}

	rTLS := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	rTLS.TLS = &tls.ConnectionState{}
	if !isHTTPSRequest(rTLS) {
		t.Fatal("expected direct TLS request to return true")
	}
}

func TestLicenseAndStorageOptimizeRequireRootSuperAdmin(t *testing.T) {
	h := &Handler{
		sessions: NewSessionManager(),
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// Sub-tenant Super Admin and TenantAdmin must be blocked with 403 on global license/storage-optimize routes
	subSuperCookie := newTestSessionCookie(h, "sub-super", "Super Administrator", "acme-sub", false)
	tenantAdminCookie := newTestSessionCookie(h, "tenant-admin", "TenantAdmin", "acme-sub", true)
	rootSuperCookie := newTestSessionCookie(h, "root-admin", "Super Administrator", "default", false)

	routes := []string{
		"/api/v1/license/activate",
		"/api/v1/license/deactivate",
		"/api/v1/license/deployment-mode",
		"/api/v1/license/request",
		"/api/v1/license/public-key",
		"/api/v1/system/storage/optimize",
	}

	for _, path := range routes {
		for _, tc := range []struct {
			name   string
			cookie *http.Cookie
		}{
			{"SubTenantSuperAdmin", subSuperCookie},
			{"TenantAdmin", tenantAdminCookie},
		} {
			r := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{}`))
			r.AddCookie(tc.cookie)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s on %s: expected 403 Forbidden, got %d", tc.name, path, w.Code)
			}
		}

		// Root Super Admin passes RBAC middleware (reaches handler, never 401/403)
		rRoot := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{}`))
		rRoot.AddCookie(rootSuperCookie)
		wRoot := httptest.NewRecorder()
		mux.ServeHTTP(wRoot, rRoot)
		if wRoot.Code == http.StatusUnauthorized || wRoot.Code == http.StatusForbidden {
			t.Errorf("RootSuperAdmin on %s: expected to pass auth, got %d", path, wRoot.Code)
		}
	}
}

func TestRequireModuleGatingReturns402AcrossAllLicensedModules(t *testing.T) {
	pub, priv, err := license.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	tmpDir := t.TempDir()
	mgr := license.NewManagerWithPubKey(tmpDir, pub)

	// Sign a Single-Customer license with ONLY core_syslog (all paid modules disabled)
	keyStr, err := license.Sign(license.Payload{
		LicenseID:      "LS-CORE-ONLY",
		CustomerName:   "Core Only Co",
		DeploymentMode: license.ModeSingle,
		Modules:        []string{"core_syslog"},
	}, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := mgr.ActivateOfflineKey(keyStr); err != nil {
		t.Fatalf("ActivateOfflineKey: %v", err)
	}

	h := &Handler{
		sessions:   NewSessionManager(),
		licenseMgr: mgr,
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	rootCookie := newTestSessionCookie(h, "admin", "Super Administrator", "default", false)

	gatedRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/archives"},
		{http.MethodGet, "/api/v1/siem/overview"},
		{http.MethodGet, "/api/v1/reports/types"},
		{http.MethodGet, "/api/v1/endpoint/agents"},
		{http.MethodGet, "/api/v1/endpoint/patches/hosts"},
		{http.MethodGet, "/api/v1/endpoint/fim/summary"},
		{http.MethodGet, "/api/v1/endpoint/usb/stats"},
		{http.MethodGet, "/api/v1/endpoint/ransomware/stats"},
		{http.MethodGet, "/api/v1/pam/credentials"},
		{http.MethodGet, "/api/v1/endpoint/remote/sessions"},
		{http.MethodGet, "/api/v1/ti/stats"},
		{http.MethodGet, "/api/v1/ueba/stats"},
		{http.MethodGet, "/api/v1/soar/stats"},
	}

	for _, rt := range gatedRoutes {
		r := httptest.NewRequest(rt.method, rt.path, nil)
		r.AddCookie(rootCookie)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusPaymentRequired {
			t.Errorf("%s %s: expected 402 Payment Required when module disabled, got %d (%s)", rt.method, rt.path, w.Code, w.Body.String())
		}
	}
}

func TestRemoteSessionTenantIsolation(t *testing.T) {
	hub := tunnel.NewHub()
	sessID := uuid.New()
	if err := hub.CreateSession(&tunnel.Session{
		ID:         sessID,
		TenantSlug: "tenant-alpha",
		AgentID:    uuid.New(),
		AgentUUID:  "agent-alpha",
		Protocol:   "shell",
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	h := &Handler{
		sessions:  NewSessionManager(),
		tunnelHub: hub,
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	betaCookie := newTestSessionCookie(h, "beta-analyst", "Security Analyst", "tenant-beta", false)

	// Tenant Beta cannot attach to Tenant Alpha's remote shell WS
	rWS := httptest.NewRequest(http.MethodGet, "/api/v1/endpoint/remote/shell/ws?session_id="+sessID.String(), nil)
	rWS.AddCookie(betaCookie)
	wWS := httptest.NewRecorder()
	mux.ServeHTTP(wWS, rWS)
	if wWS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant shell WS connect, got %d", wWS.Code)
	}

	// Tenant Beta cannot terminate Tenant Alpha's live remote session
	body, _ := json.Marshal(map[string]string{"session_id": sessID.String()})
	rTerm := httptest.NewRequest(http.MethodPost, "/api/v1/endpoint/remote/sessions/terminate", bytes.NewReader(body))
	rTerm.AddCookie(betaCookie)
	wTerm := httptest.NewRecorder()
	mux.ServeHTTP(wTerm, rTerm)
	if wTerm.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant session terminate, got %d", wTerm.Code)
	}
}
