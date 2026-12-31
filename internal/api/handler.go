package api

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/syslog-platform/logger/internal/archive"
	"github.com/syslog-platform/logger/internal/cache"
	"github.com/syslog-platform/logger/internal/cve"
	"github.com/syslog-platform/logger/internal/database/clickhouse"
	"github.com/syslog-platform/logger/internal/database/postgres"
	"github.com/syslog-platform/logger/internal/governor"
	"github.com/syslog-platform/logger/internal/https"
	"github.com/syslog-platform/logger/internal/license"
	"github.com/syslog-platform/logger/internal/metrics"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/pam"
	"github.com/syslog-platform/logger/internal/quota"
	"github.com/syslog-platform/logger/internal/siem/correlation"
	"github.com/syslog-platform/logger/internal/siem/mitre"
	"github.com/syslog-platform/logger/internal/soar"
	"github.com/syslog-platform/logger/internal/syslog/detector"
	"github.com/syslog-platform/logger/internal/syslog/listener"
	"github.com/syslog-platform/logger/internal/syslog/pipeline"
	"github.com/syslog-platform/logger/internal/ti"
	"github.com/syslog-platform/logger/internal/timestamp"
	"github.com/syslog-platform/logger/internal/tunnel"
	"github.com/syslog-platform/logger/internal/ueba"
	"github.com/syslog-platform/logger/internal/version"
)

func checkWebSocketOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Non-browser clients do not send an Origin header
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

var upgrader = websocket.Upgrader{
	CheckOrigin: checkWebSocketOrigin,
}

type Handler struct {
	pipeline         *pipeline.Pipeline
	chClient         *clickhouse.Client
	pgDB             *postgres.DB
	deviceCache      *postgres.DeviceCache
	archEngine       *archive.Engine
	tsProvider       timestamp.TimestampProvider
	metricsCollector *metrics.Collector
	mitreCatalog     *mitre.Catalog
	syslogServer     *listener.Server
	exportJobMgr     *archive.ExportJobManager
	nodeName         string
	sessions         *SessionManager
	mfaTickets       *MFATicketManager
	authLimiter      *AuthRateLimiter
	httpsMgr         *https.Manager
	resultCache      *cache.ResultCache
	evidenceSealer   *archive.EvidenceSealer
	quotaEnforcer    *quota.QuotaEnforcer
	cveSyncer        *cve.Syncer
	soarEngine       *soar.Engine
	siemEngine       *correlation.Engine
	tiEngine         *ti.Engine
	uebaEngine       *ueba.Engine
	taskStreamHub    *TaskStreamHub
	tunnelHub        *tunnel.Hub
	tcpProxyMgr      *tunnel.TCPProxyManager
	guacStore        *tunnel.GuacParamStore
	pamVault         *pam.Vault
	licenseMgr       *license.Manager

	manualArchiving   atomic.Bool
	archiveMu         sync.Mutex
	lastManualArchive time.Time

	statsCacheMu    sync.RWMutex
	lastStatsTime   time.Time
	cachedLogsToday uint64
	cachedStorage   *clickhouse.StorageStats
	siemOverviewMu  sync.Mutex

	agentTokenVerifier func(ctx context.Context, tokenHash string) (*authenticatedAgent, error)
}

func (h *Handler) SetSyslogServer(s *listener.Server) {
	h.syslogServer = s
}

func (h *Handler) SetHTTPSManager(m *https.Manager) {
	h.httpsMgr = m
}

func (h *Handler) SetResultCache(c *cache.ResultCache) {
	h.resultCache = c
}

func (h *Handler) SetSOAREngine(s *soar.Engine) {
	h.soarEngine = s
}

func (h *Handler) SetSIEMEngine(e *correlation.Engine) {
	h.siemEngine = e
}

func (h *Handler) SetThreatIntelEngine(e *ti.Engine) {
	h.tiEngine = e
}

func (h *Handler) SetUEBAEngine(e *ueba.Engine) {
	h.uebaEngine = e
}

func NewHandler(
	pipe *pipeline.Pipeline,
	ch *clickhouse.Client,
	pg *postgres.DB,
	dc *postgres.DeviceCache,
	ae *archive.Engine,
	ts timestamp.TimestampProvider,
	mc *metrics.Collector,
	node string,
) *Handler {
	pamVault, _ := pam.NewVault("")
	licMgr := license.NewManager("")
	h := &Handler{
		pipeline:         pipe,
		chClient:         ch,
		pgDB:             pg,
		deviceCache:      dc,
		archEngine:       ae,
		tsProvider:       ts,
		metricsCollector: mc,
		mitreCatalog:     mitre.NewCatalog(),
		exportJobMgr:     archive.NewExportJobManager(ae),
		nodeName:         node,
		sessions:         NewSessionManager(),
		mfaTickets:       NewMFATicketManager(),
		authLimiter:      NewAuthRateLimiter(authRateLimitMaxAttempts, authRateLimitWindow),
		resultCache:      cache.GetResultCache(),
		quotaEnforcer:    quota.NewQuotaEnforcer(pg),
		taskStreamHub:    NewTaskStreamHub(),
		tunnelHub:        tunnel.NewHub(),
		tcpProxyMgr:      tunnel.NewTCPProxyManager(),
		guacStore:        tunnel.NewGuacParamStore(),
		pamVault:         pamVault,
		licenseMgr:       licMgr,
	}

	if licMgr != nil {
		h.quotaEnforcer.SetPlatformMaxEPSProvider(func() int {
			if st := licMgr.Status(); st != nil {
				return st.MaxEPS
			}
			return 0
		})
	}

	if pg != nil && licMgr != nil {
		if st := licMgr.Status(); st.DeploymentMode == license.ModeSingle && st.CustomerName != "" {
			pg.SyncSingleCustomerRootTenant(context.Background(), st.CustomerName, st.SubCompany)
		}
	}

	if ae != nil {
		h.evidenceSealer = archive.NewEvidenceSealer(ch, pg, ts, ae.BaseDir())
		h.evidenceSealer.StartHourlyScheduler(context.Background())
	}

	if pg != nil {
		h.cveSyncer = cve.NewSyncer(pg)
		go h.cveSyncer.StartScheduler(context.Background())
		h.startStorageHygieneLoop(context.Background())
		h.startPatchScheduleLoop(context.Background())
	}

	return h
}

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(SessionCookieName)
		if err != nil || cookie.Value == "" {
			h.unauthorized(w, r)
			return
		}

		session, ok := h.sessions.Get(cookie.Value)
		if !ok {
			h.unauthorized(w, r)
			return
		}

		_ = session
		next(w, r)
	}
}

func (h *Handler) unauthorized(w http.ResponseWriter, r *http.Request) {
	// API endpoints must ALWAYS return JSON 401 Unauthorized, never redirect to HTML login page
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":     "unauthorized",
			"login_url": "/login",
		})
		return
	}
	if r.URL.Path == "/" || strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{
		"error":     "unauthorized",
		"login_url": "/login",
	})
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	// Public Authentication & Health Routes
	mux.HandleFunc("/login", h.handleLoginPage)
	mux.HandleFunc("/api/v1/auth/login", h.handleLoginAPI)
	mux.HandleFunc("/api/v1/auth/login/mfa", h.handleLoginMFAAPI)
	mux.HandleFunc("/api/v1/auth/logout", h.handleLogoutAPI)
	mux.HandleFunc("/api/v1/auth/me", h.handleMeAPI)
	mux.HandleFunc("/api/v1/system/health", h.handleHealth)

	// Protected API v1 Endpoints (Require valid session)
	mux.HandleFunc("/api/v1/auth/mfa/setup", h.requireAuth(h.handleMFASetupAPI))
	mux.HandleFunc("/api/v1/auth/mfa/verify", h.requireAuth(h.handleMFAVerifyAndEnableAPI))
	mux.HandleFunc("/api/v1/auth/mfa/verify-enable", h.requireAuth(h.handleMFAVerifyAndEnableAPI))
	mux.HandleFunc("/api/v1/auth/mfa/disable", h.requireAuth(h.handleMFADisableAPI))
	mux.HandleFunc("/api/v1/auth/mfa/admin-reset", h.requireAuth(h.handleMFAAdminResetAPI))

	mux.HandleFunc("/api/v1/auth/ad/test", h.requireAuth(h.handleADTestAPI))
	mux.HandleFunc("/api/v1/auth/ad/preview", h.requireAuth(h.handleADPreviewAPI))
	mux.HandleFunc("/api/v1/auth/ad/sync", h.requireAuth(h.handleADSyncAPI))

	mux.HandleFunc("/api/v1/smtp/test", h.requireAuth(h.handleSMTPTestAPI))

	mux.HandleFunc("/api/v1/dashboard", h.requireAuth(h.handleDashboard))
	mux.HandleFunc("/api/v1/logs", h.requireAuth(h.handleSearchLogs))
	mux.HandleFunc("/api/v1/logs/live", h.requireAuth(h.handleLiveWebSocket))
	mux.HandleFunc("/api/v1/devices", h.requireWriteRoles(h.handleDevices, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/devices/auto-detect", h.requireRoles(h.handleDeviceAutoDetect, "Operator", "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/unregistered", h.requireAuth(h.handleUnregisteredSources))
	mux.HandleFunc("/api/v1/unregistered/onboard-all", h.requireRoles(h.handleAutoOnboardAll, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/archives", h.requireAuth(h.requireModule("compliance_5651", h.handleArchives)))
	mux.HandleFunc("/api/v1/archives/create", h.requireRoles(h.requireModule("compliance_5651", h.handleCreateArchiveNow), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/archives/reconcile", h.requireRoles(h.requireModule("compliance_5651", h.handleReconcileArchives), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/archives/download", h.requireAuth(h.requireModule("compliance_5651", h.handleDownloadArchive)))
	mux.HandleFunc("/api/v1/archives/manual", h.requireRoles(h.requireModule("compliance_5651", h.handleManualArchiveAPI), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/archives/jobs", h.requireAuth(h.requireModule("compliance_5651", h.handleListArchiveJobsAPI)))
	mux.HandleFunc("/api/v1/archives/export-custom", h.requireAuth(h.requireModule("compliance_5651", h.handleExportCustomRange)))
	mux.HandleFunc("/api/v1/archives/export-custom/start", h.requireAuth(h.requireModule("compliance_5651", h.handleExportCustomStart)))
	mux.HandleFunc("/api/v1/archives/export-custom/progress", h.requireAuth(h.requireModule("compliance_5651", h.handleExportCustomProgress)))
	mux.HandleFunc("/api/v1/archives/export-custom/status", h.requireAuth(h.requireModule("compliance_5651", h.handleExportCustomStatus)))
	mux.HandleFunc("/api/v1/archives/export-custom/download", h.requireAuth(h.requireModule("compliance_5651", h.handleExportCustomDownload)))
	mux.HandleFunc("/api/v1/system/storage", h.requireAuth(h.handleStorageStats))
	mux.HandleFunc("/api/v1/system/storage/capacity", h.requireAuth(h.handleStorageCapacity))
	mux.HandleFunc("/api/v1/system/storage/files", h.requireAuth(h.handleStorageFilesList))
	mux.HandleFunc("/api/v1/system/storage/files/delete", h.requireRootSuperAdmin(h.handleStorageFileDelete))
	mux.HandleFunc("/api/v1/system/storage/optimize", h.requireRootSuperAdmin(h.handleStorageOptimize))
	mux.HandleFunc("/api/v1/system/storage/compression-settings", h.requireWriteRootSuperAdmin(h.handleStorageCompressionSettings))
	mux.HandleFunc("/api/v1/system/storage/compact-history", h.requireWriteRootSuperAdmin(h.handleStorageCompactHistory))
	mux.HandleFunc("/api/v1/system/storage/recompress-archives", h.requireRootSuperAdmin(h.handleStorageRecompressArchives))
	mux.HandleFunc("/api/v1/system/storage/reclaim-postgres", h.requireRootSuperAdmin(h.handleStorageReclaimPostgres))
	mux.HandleFunc("/api/v1/system/storage/prune", h.requireRootSuperAdmin(h.handleStoragePrune))
	mux.HandleFunc("/api/v1/settings", h.requireWriteRootSuperAdmin(h.handleSettings))
	mux.HandleFunc("/api/v1/settings/https/status", h.requireAuth(h.handleHTTPSStatus))
	mux.HandleFunc("/api/v1/settings/https/toggle", h.requireRootSuperAdmin(h.handleHTTPSToggle))
	mux.HandleFunc("/api/v1/settings/https/certificate/generate", h.requireRootSuperAdmin(h.handleHTTPSGenerateCert))
	mux.HandleFunc("/api/v1/settings/https/certificate/upload", h.requireRootSuperAdmin(h.handleHTTPSUploadCert))
	mux.HandleFunc("/api/v1/settings/https/certificate/download", h.requireAuth(h.handleHTTPSDownloadCert))
	mux.HandleFunc("/api/v1/settings/fqdn", h.requireWriteRootSuperAdmin(h.handleFQDNSettings))
	mux.HandleFunc("/api/v1/settings/cache/stats", h.requireAuth(h.handleCacheStats))
	mux.HandleFunc("/api/v1/settings/cache/clear", h.requireRootSuperAdmin(h.handleCacheClear))
	mux.HandleFunc("/api/v1/settings/cache/toggle", h.requireRootSuperAdmin(h.handleCacheToggle))
	mux.HandleFunc("/api/v1/auth/change-password", h.requireAuth(h.handleSelfChangePasswordAPI))
	mux.HandleFunc("/api/v1/audit/logs", h.requireAuth(h.handleAuditLogsAPI))
	mux.HandleFunc("/api/v1/timestamp/credit", h.requireAuth(h.handleTimestampCredit))
	mux.HandleFunc("/api/v1/users", h.requireAuth(h.handleUsersAPI))
	mux.HandleFunc("/api/v1/users/toggle", h.requireAuth(h.handleToggleUserAPI))
	mux.HandleFunc("/api/v1/users/reset-password", h.requireAuth(h.handleResetUserPasswordAPI))
	mux.HandleFunc("/api/v1/roles", h.requireAuth(h.handleRolesAPI))
	mux.HandleFunc("/api/v1/system/update/status", h.requireAuth(h.handleSystemUpdateStatus))
	mux.HandleFunc("/api/v1/system/update/check", h.requireAuth(h.handleSystemUpdateCheck))
	mux.HandleFunc("/api/v1/system/update/apply", h.requireAuth(h.handleSystemUpdateApply))
	mux.HandleFunc("/api/v1/system/metrics", h.requireAuth(h.handleMetricsCurrent))
	mux.HandleFunc("/api/v1/system/metrics/history", h.requireAuth(h.handleMetricsHistory))
	mux.HandleFunc("/api/v1/analytics/timeseries", h.requireAuth(h.handleAnalyticsTimeseriesAPI))
	mux.HandleFunc("/api/v1/governor/status", h.requireAuth(h.handleGovernorStatusAPI))

	// Support & Debug Diagnostic Package Endpoints
	mux.HandleFunc("/api/v1/debug/bundle", h.requireRoles(h.handleCreateSupportBundle, "Operator", "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/debug/bundles", h.requireAuth(h.handleListSupportBundles))
	mux.HandleFunc("/support/download", h.handleSupportDownload)
	mux.HandleFunc("/api/v1/debug/download", h.handleSupportDownload)

	// Edge Forwarder Proxy Endpoints (Token-based authentication)
	mux.HandleFunc("/api/v1/edge/heartbeat", h.handleEdgeHeartbeat)
	mux.HandleFunc("/api/v1/edge/ingest", h.handleEdgeIngest)
	mux.HandleFunc("/api/v1/edge/install.sh", h.handleEdgeInstallScript)
	mux.HandleFunc("/api/v1/edge/download-binary", h.handleEdgeDownloadBinary)

	// Protected Edge Proxy Management (Requires valid UI session + write role)
	mux.HandleFunc("/api/v1/settings/edge/nodes", h.requireWriteRoles(h.handleEdgeNodes, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/settings/edge/nodes/interval", h.requireRoles(h.handleEdgeNodeInterval, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/settings/edge/nodes/activate", h.requireRoles(h.handleEdgeNodeActivate, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/settings/edge/nodes/delete", h.requireRoles(h.handleEdgeNodeDelete, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/settings/edge/nodes/rotate-key", h.requireRoles(h.handleEdgeRotateKey, "Operator", "TenantAdmin"))
	mux.HandleFunc("/api/v1/settings/edge/nodes/cidr", h.requireRoles(h.handleEdgeNodeCIDRs, "Operator", "TenantAdmin"))

	// Multi-Tenant Governance Endpoints
	mux.HandleFunc("/api/v1/tenants", h.requireWriteRootSuperAdmin(h.handleTenants))
	mux.HandleFunc("/api/v1/tenants/prune", h.requireRootSuperAdmin(h.handleTenantPrune))
	mux.HandleFunc("/api/v1/tenants/logo", h.handleTenantLogo)

	// Documentation & Manuals Endpoints
	mux.HandleFunc("/api/v1/docs/download", h.requireAuth(h.handleDocDownload))
	mux.HandleFunc("/api/v1/docs/view", h.requireAuth(h.handleDocView))

	// Protected SIEM & SOC Endpoints
	mux.HandleFunc("/api/v1/siem/overview", h.requireAuth(h.requireModule("siem_soc", h.handleSIEMOverview)))
	mux.HandleFunc("/api/v1/siem/alerts", h.requireAuth(h.requireModule("siem_soc", h.handleSIEMAlerts)))
	mux.HandleFunc("/api/v1/siem/alerts/", h.requireWriteRoles(h.requireModule("siem_soc", h.handleSIEMAlertSubroutes), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/rules", h.requireWriteRoles(h.requireModule("siem_soc", h.handleSIEMRules), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/rules/", h.requireWriteRoles(h.requireModule("siem_soc", h.handleSIEMRuleSubroutes), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/simulate", h.requireRootSuperAdmin(h.requireModule("siem_soc", h.handleSIEMSimulate)))
	mux.HandleFunc("/api/v1/siem/live", h.requireAuth(h.requireModule("siem_soc", h.handleSIEMLiveStream)))
	mux.HandleFunc("/api/v1/siem/mitre", h.requireAuth(h.requireModule("siem_soc", h.handleSIEMMitreMatrix)))
	mux.HandleFunc("/api/v1/siem/mitre/sync", h.requireRoles(h.requireModule("siem_soc", h.handleSIEMMitreSync), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/mitre/autosync", h.requireWriteRoles(h.requireModule("siem_soc", h.handleSIEMMitreAutoSync), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/mitre/install-all", h.requireRoles(h.requireModule("siem_soc", h.handleSIEMMitreInstallAll), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/mitre/toggle-technique", h.requireRoles(h.requireModule("siem_soc", h.handleSIEMMitreToggleTechnique), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/mitre/toggle-all", h.requireRoles(h.requireModule("siem_soc", h.handleSIEMMitreToggleAll), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/siem/mitre/optimize-devices", h.requireRoles(h.requireModule("siem_soc", h.handleSIEMMitreOptimizeDevices), "Security Analyst", "TenantAdmin"))

	// Protected SIEM & SOC Reporting Endpoints
	mux.HandleFunc("/api/v1/reports/types", h.requireAuth(h.requireModule("siem_soc", h.handleReportTypes)))
	mux.HandleFunc("/api/v1/reports/preview", h.requireAuth(h.requireModule("siem_soc", h.handleReportPreview)))
	mux.HandleFunc("/api/v1/reports/export", h.requireAuth(h.requireModule("siem_soc", h.handleReportExport)))
	mux.HandleFunc("/api/v1/reports/history", h.requireAuth(h.requireModule("siem_soc", h.handleReportHistory)))

	// Endpoint Security & Cross-Platform Agent Gateway Endpoints
	// /enroll uses an enrollment token; all post-enrollment routes require the enrolled agent's Bearer token.
	mux.HandleFunc("/api/agent/v1/enroll", h.handleAgentEnroll)
	mux.HandleFunc("/api/agent/v1/heartbeat", h.requireAgentAuth(h.handleAgentHeartbeat))
	mux.HandleFunc("/api/agent/v1/config", h.requireAgentAuth(h.handleAgentConfig))
	mux.HandleFunc("/api/agent/v1/inventory", h.requireAgentAuth(h.handleAgentInventory))
	mux.HandleFunc("/api/agent/v1/fim", h.requireAgentAuth(h.handleAgentFIM))
	mux.HandleFunc("/api/agent/v1/usb", h.requireAgentAuth(h.handleEndpointAgentUSB))
	mux.HandleFunc("/api/agent/v1/behavior", h.requireAgentAuth(h.handleEndpointAgentBehavior))
	mux.HandleFunc("/api/agent/v1/network", h.requireAgentAuth(h.handleEndpointAgentNetwork))
	mux.HandleFunc("/api/agent/v1/ransomware", h.requireAgentAuth(h.handleEndpointAgentRansomware))
	mux.HandleFunc("/api/agent/v1/tasks/result", h.requireAgentAuth(h.handleAgentTaskResult))
	mux.HandleFunc("/api/agent/v1/tasks/stream", h.requireAgentAuth(h.handleAgentTaskStream))
	mux.HandleFunc("/api/agent/v1/control", h.requireAgentAuth(h.handleAgentControlWS))
	mux.HandleFunc("/api/agent/v1/tunnel/connect", h.requireAgentAuth(h.handleAgentTunnelConnect))

	// Protected Endpoint Security Administrative Endpoints
	mux.HandleFunc("/api/v1/endpoint/dashboard", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointDashboard)))
	mux.HandleFunc("/api/v1/endpoint/agents", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointAgents)))
	mux.HandleFunc("/api/v1/endpoint/agents/", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/reboot", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentReboot), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/isolate", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentIsolate), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/unisolate", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentUnisolate), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/kill-process", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentKillProcess), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/quarantine-file", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentQuarantineFile), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/quarantined-files", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointAgentQuarantinedFiles)))
	mux.HandleFunc("/api/v1/endpoint/agents/osquery", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentOSQuery), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/enrollment/tokens", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointEnrollmentTokens), "Operator", "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/enrollment/tokens/", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointEnrollmentTokenRevoke), "Operator", "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/vulnerabilities", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointVulnerabilities)))
	mux.HandleFunc("/api/v1/endpoint/inventory", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointInventory)))
	mux.HandleFunc("/api/v1/endpoint/cve/status", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointCVEStatus)))
	mux.HandleFunc("/api/v1/endpoint/cve/sync", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointCVESync), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/cve/schedule", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointCVESchedule), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointPatches)))
	mux.HandleFunc("/api/v1/endpoint/patches/hosts", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointPatchHosts)))
	mux.HandleFunc("/api/v1/endpoint/patches/dry-run", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchDryRun), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/approve-dry-run", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchApproveDryRun), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/upgrade-host", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchUpgradeHost), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/schedules", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchSchedules), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/schedules/toggle", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchScheduleToggle), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/schedules/", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchScheduleDelete), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/scan", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchesScan), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/deploy", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPatchDeploy), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/patches/batch-deploy", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointBatchPatchDeploy), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/fim/summary", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointFIMSummary)))
	mux.HandleFunc("/api/v1/endpoint/fim/events", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointFIMEvents)))
	mux.HandleFunc("/api/v1/endpoint/fim/events/", h.requireWriteRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointFIMEventDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/fim/baselines", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointFIMBaselines)))
	mux.HandleFunc("/api/v1/endpoint/fim/simulate", h.requireRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointFIMSimulate), "Security Analyst", "TenantAdmin"))

	// USB & Peripheral DLP Control (Phase M)
	mux.HandleFunc("/api/v1/endpoint/usb/devices", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointUSBDevices)))
	mux.HandleFunc("/api/v1/endpoint/usb/events", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointUSBEvents)))
	mux.HandleFunc("/api/v1/endpoint/usb/whitelist", h.requireWriteRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointUSBWhitelist), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/usb/whitelist/", h.requireRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointUSBWhitelistDelete), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/usb/stats", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointUSBStats)))
	mux.HandleFunc("/api/v1/endpoint/usb/simulate", h.requireRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointUSBSimulate), "Security Analyst", "TenantAdmin"))

	// Behavioral Anomaly & Script-Based Attack Prevention EDR (Phase N)
	mux.HandleFunc("/api/v1/endpoint/edr/anomalies", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointEDRAnomalies)))
	mux.HandleFunc("/api/v1/endpoint/edr/anomalies/", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointEDRAnomalyDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/edr/stats", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointEDRStats)))
	mux.HandleFunc("/api/v1/endpoint/edr/kill", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointEDRKill), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/edr/simulate", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointEDRSimulate), "Security Analyst", "TenantAdmin"))

	// Network & DNS Protection / Micro-Segmentation EDR (Phase O)
	mux.HandleFunc("/api/v1/endpoint/network/connections", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointNetworkConnections)))
	mux.HandleFunc("/api/v1/endpoint/network/dns", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointNetworkDNS)))
	mux.HandleFunc("/api/v1/endpoint/network/stats", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointNetworkStats)))
	mux.HandleFunc("/api/v1/endpoint/network/firewall/rules", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointNetworkFirewallRules), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/network/firewall/rules/", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointNetworkFirewallRuleDelete), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/network/firewall/block", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointNetworkFirewallBlock), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/network/simulate", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointNetworkSimulate), "Security Analyst", "TenantAdmin"))

	// Anti-Ransomware Shield & Decoy Canary Defense (Phase P)
	mux.HandleFunc("/api/v1/endpoint/ransomware/incidents", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointRansomwareIncidents)))
	mux.HandleFunc("/api/v1/endpoint/ransomware/canaries", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointCanaries)))
	mux.HandleFunc("/api/v1/endpoint/ransomware/stats", h.requireAuth(h.requireModule("endpoint_fim_dlp", h.handleEndpointRansomwareStats)))
	mux.HandleFunc("/api/v1/endpoint/ransomware/simulate", h.requireRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointRansomwareSimulate), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/ransomware/config", h.requireWriteRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointHoneypotConfig), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/ransomware/arm", h.requireRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointArmFleetCanaries), "Security Analyst", "TenantAdmin"))

	// Cloud Threat Intelligence & External IOC Feeds (Phase Q)
	mux.HandleFunc("/api/v1/ti/feeds", h.requireWriteRoles(h.requireModule("threat_intel", h.handleTIFeeds), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ti/feeds/", h.requireWriteRoles(h.requireModule("threat_intel", h.handleTIFeedDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ti/feeds/sync-all", h.requireRoles(h.requireModule("threat_intel", h.handleTIFeedsSyncAll), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ti/indicators", h.requireWriteRoles(h.requireModule("threat_intel", h.handleTIIndicators), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ti/indicators/", h.requireWriteRoles(h.requireModule("threat_intel", h.handleTIIndicatorDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ti/matches", h.requireAuth(h.requireModule("threat_intel", h.handleTIMatches)))
	mux.HandleFunc("/api/v1/ti/stats", h.requireAuth(h.requireModule("threat_intel", h.handleTIStats)))
	mux.HandleFunc("/api/v1/ti/simulate", h.requireRoles(h.requireModule("threat_intel", h.handleTISimulate), "Security Analyst", "TenantAdmin"))

	// User & Entity Behavior Analytics - UEBA (Phase R)
	mux.HandleFunc("/api/v1/ueba/stats", h.requireAuth(h.requireModule("ueba", h.handleUEBAStats)))
	mux.HandleFunc("/api/v1/ueba/leaderboard", h.requireAuth(h.requireModule("ueba", h.handleUEBARiskLeaderboard)))
	mux.HandleFunc("/api/v1/ueba/profiles", h.requireAuth(h.requireModule("ueba", h.handleUEBAProfiles)))
	mux.HandleFunc("/api/v1/ueba/anomalies", h.requireAuth(h.requireModule("ueba", h.handleUEBAAnomalies)))
	mux.HandleFunc("/api/v1/ueba/simulate", h.requireRoles(h.requireModule("ueba", h.handleUEBASimulate), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ueba/reset-risk", h.requireRoles(h.requireModule("ueba", h.handleUEBAResetRisk), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/ueba/geoip/status", h.requireAuth(h.requireModule("ueba", h.handleUEBAGeoIPStatus)))
	mux.HandleFunc("/api/v1/ueba/geoip/upload", h.requireRootSuperAdmin(h.requireModule("ueba", h.handleUEBAGeoIPUpload)))

	mux.HandleFunc("/api/v1/endpoint/tasks", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointTasks)))
	mux.HandleFunc("/api/v1/endpoint/tasks/stream", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointTaskStreamWS)))
	mux.HandleFunc("/api/v1/endpoint/tasks/cancel", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointTaskCancel), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/tasks/", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointTaskDetail)))

	// Remote Access Reverse Proxy Tunnel, Interactive Shell & Dual-Mode RDP/SSH (Milestones 3 & 4)
	mux.HandleFunc("/api/v1/endpoint/remote/capabilities", h.requireAuth(h.requireModule("remote_pam", h.handleRemoteCapabilities)))
	mux.HandleFunc("/api/v1/endpoint/remote/shell/start", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteShellStart), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/remote/shell/ws", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteShellWS), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/remote/rdp/native", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteNativeProxyStart), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/remote/rdp/file", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteRDPFileDownload), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/remote/rdp/html5/start", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteHTML5Start), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/remote/rdp/ws", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteHTML5WS), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/remote/sessions", h.requireAuth(h.requireModule("remote_pam", h.handleRemoteSessionsList)))
	mux.HandleFunc("/api/v1/endpoint/remote/sessions/terminate", h.requireRoles(h.requireModule("remote_pam", h.handleRemoteSessionTerminate), "Security Analyst", "TenantAdmin"))

	// Offline Modular Licensing & Deployment Mode (MSSP vs Single Customer) — Root Super Admin only for mutations
	mux.HandleFunc("/api/v1/license/status", h.requireAuth(h.handleLicenseStatus))
	mux.HandleFunc("/api/v1/license/activate", h.requireRootSuperAdmin(h.handleLicenseActivate))
	mux.HandleFunc("/api/v1/license/deactivate", h.requireRootSuperAdmin(h.handleLicenseDeactivate))
	mux.HandleFunc("/api/v1/license/deployment-mode", h.requireRootSuperAdmin(h.handleLicenseDeploymentMode))
	mux.HandleFunc("/api/v1/license/request", h.requireRootSuperAdmin(h.handleLicenseOfflineRequest))
	mux.HandleFunc("/api/v1/license/public-key", h.requireRootSuperAdmin(h.handleLicensePublicKey))

	// Light PAM Encrypted Credential Vault & Remote Connection Governance Settings
	mux.HandleFunc("/api/v1/pam/credentials", h.requireRoles(h.requireModule("remote_pam", h.handlePAMCredentials), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/pam/credentials/reveal", h.requireRoles(h.requireModule("remote_pam", h.handlePAMCredentialReveal), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/pam/credentials/", h.requireRoles(h.requireModule("remote_pam", h.handlePAMCredentialDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/pam/settings", h.requireWriteRoles(h.requireModule("remote_pam", h.handlePAMSettings), "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/upgrade", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentUpgradeOne), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/upgrade-all", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentUpgradeAll), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/agents/binaries", h.requireAuth(h.requireModule("endpoint_edr", h.handleEndpointAgentBinaries)))
	mux.HandleFunc("/api/v1/endpoint/agents/cleanup-duplicates", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointAgentsMergeDuplicates), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/policies", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointPolicies), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/policies/", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointPolicyDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/policies/assign", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointPolicyAssign), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/policies/apply-module", h.requireRoles(h.requireModule("endpoint_fim_dlp", h.handleEndpointApplyModulePolicy), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/groups", h.requireWriteRoles(h.requireModule("endpoint_edr", h.handleEndpointGroups), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/groups/", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointGroupDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/groups/members", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointGroupMembers), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/endpoint/groups/assign-policy", h.requireRoles(h.requireModule("endpoint_edr", h.handleEndpointGroupAssignPolicy), "Security Analyst", "TenantAdmin"))

	// SOAR & Automated Playbook Endpoints
	mux.HandleFunc("/api/v1/soar/stats", h.requireAuth(h.requireModule("siem_soc", h.handleSOARStats)))
	mux.HandleFunc("/api/v1/soar/playbooks", h.requireWriteRoles(h.requireModule("siem_soc", h.handleSOARPlaybooks), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/soar/playbooks/", h.requireWriteRoles(h.requireModule("siem_soc", h.handleSOARPlaybookDetail), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/soar/playbooks/toggle", h.requireRoles(h.requireModule("siem_soc", h.handleSOARPlaybookToggle), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/soar/playbooks/run", h.requireRoles(h.requireModule("siem_soc", h.handleSOARPlaybookRun), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/soar/executions", h.requireAuth(h.requireModule("siem_soc", h.handleSOARExecutions)))
	mux.HandleFunc("/api/v1/soar/executions/", h.requireAuth(h.requireModule("siem_soc", h.handleSOARExecutionDetail)))
	mux.HandleFunc("/api/v1/soar/executions/approve", h.requireRoles(h.requireModule("siem_soc", h.handleSOARExecutionApprove), "Security Analyst", "TenantAdmin"))
	mux.HandleFunc("/api/v1/soar/executions/reject", h.requireRoles(h.requireModule("siem_soc", h.handleSOARExecutionReject), "Security Analyst", "TenantAdmin"))

	// Static Assets (Public so login page can load CSS/JS) with Gzip & Cache-Control optimization
	fs := http.FileServer(http.Dir("./web/static"))
	mux.Handle("/static/", gzipMiddleware(http.StripPrefix("/static/", fs)))

	// Protected Dashboard UI (Redirects to /login if unauthenticated) with Gzip compression
	mux.Handle("/", gzipMiddleware(h.requireAuth(h.handleDashboardUI)))
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (h *Handler) currentUsername(r *http.Request) string {
	if s, ok := h.getSession(r); ok && s != nil && s.Username != "" {
		return s.Username
	}
	return "admin"
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 2*time.Second)
	defer cancel()

	chStatus := "UP"
	if err := h.chClient.Ping(ctx); err != nil {
		chStatus = "DOWN: " + err.Error()
	}

	pgStatus := "UP"
	if err := h.pgDB.Ping(ctx); err != nil {
		pgStatus = "DOWN: " + err.Error()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":         version.Version,
		"platform":        version.Platform,
		"build_date":      version.BuildDate,
		"status":          "HEALTHY",
		"node":            h.nodeName,
		"clickhouse":      chStatus,
		"postgres":        pgStatus,
		"queue_depth":     h.pipeline.QueueDepth(),
		"packets_rx":      h.pipeline.PacketsReceived.Load(),
		"events_parsed":   h.pipeline.EventsParsed.Load(),
		"events_inserted":        h.chClient.TotalInserted.Load(),
		"insert_errors":          h.chClient.TotalFailed.Load(),
		"strict_device_filtering": h.pipeline.IsStrictFiltering(),
		"dropped_unauthorized":   h.pipeline.DroppedUnauthorized.Load(),
		"timestamp":              time.Now().UTC(),
	})
}

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	tenantScope := h.tenantScope(r)
	devices, _ := h.pgDB.ListDevicesByTenant(ctx, tenantScope)
	activeCount := 0
	warningCount := 0
	offlineCount := 0
	for _, d := range devices {
		switch d.SyslogStatus {
		case "HEALTHY":
			activeCount++
		case "WARNING":
			warningCount++
		case "OFFLINE", "NEVER_SEEN":
			offlineCount++
		}
	}

	unreg, _ := h.pgDB.ListUnregisteredSources(ctx)
	archives, _ := h.pgDB.ListArchives(ctx, tenantScope, 5)

	// Query today's logs and storage metrics from ClickHouse (cached for 10s to prevent disk query thrashing)
	var countToday uint64
	var storageStats *clickhouse.StorageStats

	h.statsCacheMu.RLock()
	cacheValid := time.Since(h.lastStatsTime) < 10*time.Second && h.cachedStorage != nil
	if cacheValid {
		countToday = h.cachedLogsToday
		storageStats = h.cachedStorage
	}
	h.statsCacheMu.RUnlock()

	if !cacheValid {
		todayStart := time.Now().UTC().Truncate(24 * time.Hour)
		// Use ultra-fast pre-aggregated events_1m SummingMergeTree with fallback to raw query
		var qErr error
		countToday, _, qErr = h.chClient.GetAggregatedCounts1m(ctx, "", todayStart)
		if qErr != nil || countToday == 0 {
			// Partition-pruned count query on event_timestamp fallback
			countQuery := fmt.Sprintf("SELECT count() FROM %s.syslog_events WHERE event_timestamp >= ?", h.chClient.Database())
			row, err := h.chClient.QueryEvents(ctx, countQuery, todayStart)
			if err == nil && row != nil {
				if row.Next() {
					_ = row.Scan(&countToday)
				}
				row.Close()
			}
		}

		storageStats, _ = h.chClient.GetStorageStats(ctx)

		h.statsCacheMu.Lock()
		h.lastStatsTime = time.Now()
		h.cachedLogsToday = countToday
		h.cachedStorage = storageStats
		h.statsCacheMu.Unlock()
	}

	var totalIngested uint64
	if storageStats != nil && storageStats.TotalRows > 0 {
		totalIngested = storageStats.TotalRows
	} else {
		totalIngested = h.chClient.TotalInserted.Load()
	}

	// Tenant-specific counters (root "all" view keeps the global fast-path above)
	var tenantEPS float64
	if tenantScope != "" {
		countToday, totalIngested = h.tenantLogCounts(ctx, tenantScope)
		unreg, _ = h.pgDB.ListUnregisteredSourcesByTenant(ctx, tenantScope)
		tenantEPS = h.currentEPSByTenant(ctx)[tenantScope]
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"logs_today":              countToday,
		"queue_depth":             h.pipeline.QueueDepth(),
		"packets_rx":              h.pipeline.PacketsReceived.Load(),
		"total_inserted":          totalIngested,
		"total_devices":           len(devices),
		"active_devices":          activeCount,
		"warning_devices":         warningCount,
		"offline_devices":         offlineCount,
		"unknown_sources":         len(unreg),
		"recent_archives":         archives,
		"clickhouse_healthy":      h.chClient.IsHealthy(),
		"strict_device_filtering": h.pipeline.IsStrictFiltering(),
		"dropped_unauthorized":   h.pipeline.DroppedUnauthorized.Load(),
		"storage":                 storageStats,
		"metrics":                 h.metricsCollector.GetCurrent(),
		"tenant_scope":            tenantScope,
		"tenant_eps":              tenantEPS,
	})
}

// tenantLogCounts returns (logs today, logs all-time) for one tenant, cached for 15s.
func (h *Handler) tenantLogCounts(ctx context.Context, tenant string) (uint64, uint64) {
	type counts struct {
		Today uint64 `json:"today"`
		Total uint64 `json:"total"`
	}
	key := cache.MakeKey("tenant_log_counts", tenant)
	if h.resultCache != nil {
		if b, ok := h.resultCache.Get(key); ok {
			var c counts
			if json.Unmarshal(b, &c) == nil {
				return c.Today, c.Total
			}
		}
	}

	var c counts
	todayStart := time.Now().UTC().Truncate(24 * time.Hour)
	tToday, tTotal, err := h.chClient.GetAggregatedCounts1m(ctx, tenant, todayStart)
	if err == nil && tTotal > 0 {
		c.Today = tToday
		c.Total = tTotal
	} else {
		q := fmt.Sprintf("SELECT countIf(event_timestamp >= ?), count() FROM %s.syslog_events WHERE tenant = ?", h.chClient.Database())
		if rows, err := h.chClient.QueryEvents(ctx, q, todayStart, tenant); err == nil && rows != nil {
			if rows.Next() {
				_ = rows.Scan(&c.Today, &c.Total)
			}
			rows.Close()
		}
	}
	if h.resultCache != nil {
		if b, err := json.Marshal(c); err == nil {
			h.resultCache.Set(key, b, 15*time.Second)
		}
	}
	return c.Today, c.Total
}

func (h *Handler) handleMetricsCurrent(w http.ResponseWriter, r *http.Request) {
	if h.metricsCollector == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "disabled"})
		return
	}
	writeJSON(w, http.StatusOK, h.metricsCollector.GetCurrent())
}

func (h *Handler) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	if h.metricsCollector == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "disabled", "points": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, h.metricsCollector.GetHistory())
}

func (h *Handler) handleSearchLogs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 15*time.Second)
	defer cancel()

	gov := governor.GetGovernor()
	if admitted, reason := gov.CanAdmitQuery(ctx); !admitted {
		http.Error(w, `{"error":"`+reason+`"}`, http.StatusServiceUnavailable)
		return
	}
	defer gov.ReleaseQuery()

	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
		limit = l
	}

	// Filter parameters
	queryText := strings.TrimSpace(r.URL.Query().Get("q"))
	severity := strings.TrimSpace(r.URL.Query().Get("severity"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	vendorFilter := strings.TrimSpace(r.URL.Query().Get("vendor"))
	timeRange := strings.TrimSpace(r.URL.Query().Get("range"))

	var conditions []string
	var args []any

	// Tenant isolation: tenant users are locked to their tenant; root may pick one or see all
	tenantScope := h.tenantScope(r)
	if tenantScope != "" {
		conditions = append(conditions, "tenant = ?")
		args = append(args, tenantScope)
	}

	// Align the relative window to a time bucket so identical searches within the bucket
	// produce identical SQL args (otherwise time.Now() makes every cache key unique).
	bucket := 15 * time.Second
	if timeRange == "7d" || timeRange == "30d" || timeRange == "all" {
		bucket = time.Minute
	}
	now := time.Now().UTC().Truncate(bucket)
	switch timeRange {
	case "15m":
		conditions = append(conditions, "(event_timestamp >= ? OR received_at >= ?)")
		args = append(args, now.Add(-15*time.Minute), now.Add(-15*time.Minute))
	case "1h":
		conditions = append(conditions, "(event_timestamp >= ? OR received_at >= ?)")
		args = append(args, now.Add(-1*time.Hour), now.Add(-1*time.Hour))
	case "7d":
		conditions = append(conditions, "(event_timestamp >= ? OR received_at >= ?)")
		args = append(args, now.Add(-7*24*time.Hour), now.Add(-7*24*time.Hour))
	case "30d":
		conditions = append(conditions, "(event_timestamp >= ? OR received_at >= ?)")
		args = append(args, now.Add(-30*24*time.Hour), now.Add(-30*24*time.Hour))
	case "all":
		// No time restriction
	default: // "24h" or empty
		conditions = append(conditions, "(event_timestamp >= ? OR received_at >= ?)")
		args = append(args, now.Add(-24*time.Hour), now.Add(-24*time.Hour))
	}

	if vendorFilter != "" {
		conditions = append(conditions, "vendor = ?")
		args = append(args, vendorFilter)
	}
	if queryText != "" {
		conditions = append(conditions, "(hasToken(message, ?) OR hasToken(raw_message, ?) OR ilike(hostname, ?) OR ilike(vendor, ?) OR ilike(device_name, ?))")
		queryLike := "%" + queryText + "%"
		args = append(args, queryText, queryText, queryLike, queryLike, queryLike)
	}
	if severity != "" {
		conditions = append(conditions, "severity = ?")
		args = append(args, severity)
	}
	if source != "" {
		if parsedIP := net.ParseIP(source); parsedIP != nil {
			conditions = append(conditions, "source_ip = ?")
			args = append(args, parsedIP)
		} else {
			conditions = append(conditions, "hasToken(toString(source_ip), ?)")
			args = append(args, source)
		}
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}
	cacheKey := cache.MakeKey("search_logs", whereClause, fmt.Sprint(args), strconv.Itoa(limit), "tenant="+tenantScope)
	if h.resultCache != nil {
		if cached, hit := h.resultCache.Get(cacheKey); hit {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Cache", "HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}

	sql := fmt.Sprintf(`
		SELECT internal_id, event_timestamp, source_ip, source_port, transport_protocol,
		       device_name, vendor, severity, facility, hostname, application_name, if(empty(message), raw_message, message) AS message, raw_message, tenant
		FROM %s.syslog_events
		%s
		ORDER BY event_timestamp DESC
		LIMIT %d`, h.chClient.Database(), whereClause, limit)

	rows, err := h.chClient.QueryEvents(ctx, sql, args...)
	if err != nil {
		http.Error(w, "query error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var results []map[string]any
	for rows.Next() {
		var (
			id       string
			evTime   time.Time
			srcIP    net.IP
			srcPort  uint16
			proto    string
			devName  string
			vendor   string
			sev      string
			fac      string
			host     string
			app      string
			msg      string
			rawMsg   string
			tenant   string
		)
		if err := rows.Scan(&id, &evTime, &srcIP, &srcPort, &proto, &devName, &vendor, &sev, &fac, &host, &app, &msg, &rawMsg, &tenant); err != nil {
			continue
		}
		results = append(results, map[string]any{
			"id":          id,
			"timestamp":   evTime.Format(time.RFC3339),
			"source_ip":   srcIP.String(),
			"port":        srcPort,
			"protocol":    proto,
			"device_name": devName,
			"vendor":      vendor,
			"severity":    sev,
			"facility":    fac,
			"hostname":    host,
			"application": app,
			"message":     msg,
			"raw_message": rawMsg,
			"tenant":      tenant,
		})
	}

	respData := map[string]any{
		"count": len(results),
		"logs":  results,
	}
	encoded, err := json.Marshal(respData)
	if err == nil && h.resultCache != nil {
		ttl := 30 * time.Second
		if timeRange == "7d" || timeRange == "30d" || timeRange == "all" {
			ttl = 2 * time.Minute
		}
		h.resultCache.Set(cacheKey, encoded, ttl)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Cache", "MISS")
	w.WriteHeader(http.StatusOK)
	if err == nil {
		_, _ = w.Write(encoded)
	} else {
		_ = json.NewEncoder(w).Encode(respData)
	}
}

// WrapRootHandler provides HTTPS redirection, FQDN canonical host routing, and security headers
func (h *Handler) WrapRootHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never redirect internal container health check endpoints
		if r.URL.Path == "/api/v1/system/health" {
			next.ServeHTTP(w, r)
			return
		}

		if h.httpsMgr != nil {
			status := h.httpsMgr.GetRedirectConfig()

			// 1. HTTPS Redirect: If HTTPS is enabled with redirect, and connection is plain HTTP
			isHTTP := r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https"
			if status.Enabled && status.RedirectHTTP && isHTTP {
				host := r.Host
				if idx := strings.Index(host, ":"); idx != -1 {
					host = host[:idx]
				}
				if status.FQDNEnabled && status.FQDNHost != "" {
					host = status.FQDNHost
				}
				portStr := ""
				if status.Port != 443 {
					portStr = fmt.Sprintf(":%d", status.Port)
				}
				target := fmt.Sprintf("https://%s%s%s", host, portStr, r.RequestURI)
				http.Redirect(w, r, target, http.StatusMovedPermanently)
				return
			}

			// 2. FQDN Canonical Redirect: If accessed via raw IP address and FQDN redirect is requested
			if status.FQDNEnabled && status.FQDNRedirect && status.FQDNHost != "" {
				reqHost := r.Host
				if idx := strings.Index(reqHost, ":"); idx != -1 {
					reqHost = reqHost[:idx]
				}
				if net.ParseIP(reqHost) != nil && reqHost != "127.0.0.1" && reqHost != "::1" && reqHost != status.FQDNHost {
					scheme := "http"
					portStr := ""
					if r.TLS != nil || status.Enabled {
						scheme = "https"
						if status.Port != 443 {
							portStr = fmt.Sprintf(":%d", status.Port)
						}
					}
					target := fmt.Sprintf("%s://%s%s%s", scheme, status.FQDNHost, portStr, r.RequestURI)
					http.Redirect(w, r, target, http.StatusMovedPermanently)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (h *Handler) handleLiveWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	ch := h.pipeline.Subscribe()
	defer h.pipeline.Unsubscribe(ch)

	scope := h.tenantScope(r) // WebSocket: tenant passed via ?tenant= query
	for event := range ch {
		if scope != "" && event != nil {
			evTenant := event.Tenant
			if evTenant == "" {
				evTenant = "default"
			}
			if evTenant != scope {
				continue
			}
		}
		data, err := json.Marshal(event)
		if err != nil {
			continue
		}
		if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
			break
		}
	}
}

func (h *Handler) handleDevices(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	if r.Method == http.MethodPost {
		var d models.Device
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if d.ExpectedProtocol == "" {
			d.ExpectedProtocol = "ANY"
		}
		if d.ExpectedPort == 0 {
			d.ExpectedPort = 514
		}
		if d.RetentionDays == 0 {
			d.RetentionDays = 365
		}
		if d.TimestampPolicy == "" {
			d.TimestampPolicy = "HOURLY"
		}
		d.IsEnabled = true

		// Tenant ownership: tenant users always create inside their tenant; root may set
		// tenant_slug explicitly or inherit the tenant currently selected in the sidebar.
		if scope := h.tenantScope(r); scope != "" {
			if sess, ok := h.getSession(r); (ok && !sess.IsRootOperator()) || d.TenantSlug == "" {
				d.TenantSlug = scope
			}
		}
		if d.TenantSlug == "" {
			d.TenantSlug = "default"
		}

		if err := h.pgDB.CreateDevice(ctx, &d); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = h.deviceCache.Refresh(ctx)
		writeJSON(w, http.StatusCreated, d)
		return
	}

	if r.Method == http.MethodPut {
		var d models.Device
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if d.ID == uuid.Nil {
			http.Error(w, "invalid or missing device id", http.StatusBadRequest)
			return
		}
		// If non-root tenant user tries to update, enforce tenant ownership
		if sess, ok := h.getSession(r); ok && !sess.IsRootOperator() {
			if sess.TenantSlug != "" {
				d.TenantSlug = sess.TenantSlug
			}
		}
		if d.TenantSlug == "" {
			d.TenantSlug = "default"
		}
		if err := h.pgDB.UpdateDevice(ctx, &d); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = h.deviceCache.Refresh(ctx)
		writeJSON(w, http.StatusOK, d)
		return
	}

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		devID, err := uuid.Parse(idStr)
		if err != nil {
			http.Error(w, "invalid device id", http.StatusBadRequest)
			return
		}
		if scope := h.tenantScope(r); scope != "" {
			owned := false
			if list, err := h.pgDB.ListDevicesByTenant(ctx, scope); err == nil {
				for _, dv := range list {
					if dv.ID == devID {
						owned = true
						break
					}
				}
			}
			if !owned {
				http.Error(w, "device not found in selected tenant", http.StatusForbidden)
				return
			}
		}
		if err := h.pgDB.DeleteDevice(ctx, devID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = h.deviceCache.Refresh(ctx)
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	devices, err := h.pgDB.ListDevicesByTenant(ctx, h.tenantScope(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, devices)
}

func (h *Handler) handleSettings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	if r.Method == http.MethodPost {
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		for k, v := range req {
			if (k == "kamusm_customer_password" || k == "ad_bind_password" || k == "smtp_password") && (v == "********" || v == "") {
				continue // Do not overwrite existing password with mask
			}
			_ = h.pgDB.SaveSetting(ctx, k, v)
		}

		// Update runtime Adaptive provider if configured
		if ap, ok := h.tsProvider.(*timestamp.AdaptiveTimestampProvider); ok {
			if mode, ok := req["stamping_mode"]; ok && mode != "" {
				ap.SetMode(timestamp.StampingMode(mode))
			}
			if af, ok := req["auto_fallback"]; ok {
				ap.SetAutoFallback(af == "true" || af == "1")
			}
			currentCfg := ap.GetKamuSMConfig()
			if url, ok := req["kamusm_server_url"]; ok && url != "" {
				currentCfg.ServerURL = url
			}
			if port, ok := req["kamusm_server_port"]; ok && port != "" {
				if p, err := strconv.Atoi(port); err == nil {
					currentCfg.ServerPort = p
				}
			}
			if custNo, ok := req["kamusm_customer_no"]; ok {
				currentCfg.CustomerNo = custNo
			}
			if custPass, ok := req["kamusm_customer_password"]; ok && custPass != "********" && custPass != "" {
				currentCfg.CustomerPass = custPass
			}
			if dt, ok := req["kamusm_digest_type"]; ok && dt != "" {
				currentCfg.DigestType = dt
			}
			ap.UpdateKamuSMConfig(currentCfg)
		} else if kp, ok := h.tsProvider.(*timestamp.KamuSMTimestampProvider); ok {
			kp.UpdateConfig(timestamp.KamuSMConfig{
				ServerURL:    req["kamusm_server_url"],
				CustomerNo:   req["kamusm_customer_no"],
				CustomerPass: req["kamusm_customer_password"],
				DigestType:   req["kamusm_digest_type"],
			})
		}

		if sdf, ok := req["strict_device_filtering"]; ok {
			h.pipeline.SetStrictFiltering(sdf == "true" || sdf == "1")
		}

		// Reload network syslog listeners if addresses/ports were modified
		if h.syslogServer != nil {
			udpAddr, hasUDP := req["syslog_udp_listen_addr"]
			tcpAddr, hasTCP := req["syslog_tcp_listen_addr"]
			tlsAddr, hasTLS := req["syslog_tls_listen_addr"]
			if hasUDP || hasTCP || hasTLS {
				currentUDP, currentTCP, currentTLS := h.syslogServer.GetListenAddresses()
				if !hasUDP {
					udpAddr = currentUDP
				}
				if !hasTCP {
					tcpAddr = currentTCP
				}
				if !hasTLS {
					tlsAddr = currentTLS
				}
				if err := h.syslogServer.Reload(udpAddr, tcpAddr, tlsAddr); err != nil {
					log.Printf("[Handler] Syslog listener reload warning: %v", err)
				}
			}
		}

		// Trigger immediate background auto-sealing sweep based on newly saved seal settings
		if h.archEngine != nil {
			go func() {
				sweepCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				reconciled := h.archEngine.ReconcilePendingArchives(sweepCtx)
				if reconciled > 0 {
					log.Printf("[Handler] Auto-sealed %d pending archives after seal settings update", reconciled)
				}
			}()
		}

		writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
		return
	}

	// GET settings
	settings, err := h.pgDB.GetSettings(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Include defaults if not yet set in DB
	if _, ok := settings["strict_device_filtering"]; !ok {
		settings["strict_device_filtering"] = strconv.FormatBool(h.pipeline.IsStrictFiltering())
	}
	if _, ok := settings["stamping_mode"]; !ok {
		settings["stamping_mode"] = "internal"
	}
	if _, ok := settings["auto_fallback"]; !ok {
		settings["auto_fallback"] = "true"
	}
	if _, ok := settings["auto_seal_pending"]; !ok {
		settings["auto_seal_pending"] = "true"
	}
	if _, ok := settings["kamusm_server_url"]; !ok {
		settings["kamusm_server_url"] = "http://zd.kamusm.gov.tr"
	}
	if _, ok := settings["kamusm_server_port"]; !ok {
		settings["kamusm_server_port"] = "80"
	}
	if _, ok := settings["kamusm_digest_type"]; !ok {
		settings["kamusm_digest_type"] = "sha-256"
	}
	if _, ok := settings["kamusm_provider"]; !ok {
		settings["kamusm_provider"] = "adaptive"
	}
	if _, ok := settings["archive_interval"]; !ok {
		settings["archive_interval"] = "daily"
	}
	if _, ok := settings["archive_compression"]; !ok {
		settings["archive_compression"] = "zstd"
	}
	if _, ok := settings["archive_compact_jsonl"]; !ok {
		settings["archive_compact_jsonl"] = "true"
	}
	if _, ok := settings["archive_retention_days"]; !ok {
		settings["archive_retention_days"] = "30"
	}
	if _, ok := settings["storage_fifo_threshold_pct"]; !ok {
		settings["storage_fifo_threshold_pct"] = "85"
	}

	// Syslog listener address defaults from active server if not saved
	if h.syslogServer != nil {
		activeUDP, activeTCP, activeTLS := h.syslogServer.GetListenAddresses()
		if _, ok := settings["syslog_udp_listen_addr"]; !ok && activeUDP != "" {
			settings["syslog_udp_listen_addr"] = activeUDP
		}
		if _, ok := settings["syslog_tcp_listen_addr"]; !ok && activeTCP != "" {
			settings["syslog_tcp_listen_addr"] = activeTCP
		}
		if _, ok := settings["syslog_tls_listen_addr"]; !ok && activeTLS != "" {
			settings["syslog_tls_listen_addr"] = activeTLS
		}
	}
	if _, ok := settings["syslog_udp_listen_addr"]; !ok {
		settings["syslog_udp_listen_addr"] = ":514"
	}
	if _, ok := settings["syslog_tcp_listen_addr"]; !ok {
		settings["syslog_tcp_listen_addr"] = ":514"
	}
	if _, ok := settings["syslog_tls_listen_addr"]; !ok {
		settings["syslog_tls_listen_addr"] = ":6514"
	}

	// Active Directory Defaults
	if _, ok := settings["ad_enabled"]; !ok {
		settings["ad_enabled"] = "false"
	}
	if _, ok := settings["ad_port"]; !ok {
		settings["ad_port"] = "389"
	}
	if _, ok := settings["ad_username_attr"]; !ok {
		settings["ad_username_attr"] = "sAMAccountName"
	}
	if _, ok := settings["ad_name_attr"]; !ok {
		settings["ad_name_attr"] = "displayName"
	}
	if _, ok := settings["ad_email_attr"]; !ok {
		settings["ad_email_attr"] = "mail"
	}
	if _, ok := settings["ad_default_role"]; !ok {
		settings["ad_default_role"] = "Security Analyst"
	}

	// MFA Policy Defaults
	if _, ok := settings["mfa_enforced_policy"]; !ok {
		settings["mfa_enforced_policy"] = "optional"
	}

	// SMTP Notification Defaults
	if _, ok := settings["smtp_enabled"]; !ok {
		settings["smtp_enabled"] = "false"
	}
	if _, ok := settings["smtp_port"]; !ok {
		settings["smtp_port"] = "587"
	}
	if _, ok := settings["smtp_encryption"]; !ok {
		settings["smtp_encryption"] = "STARTTLS"
	}
	if _, ok := settings["smtp_from_name"]; !ok {
		settings["smtp_from_name"] = "Valtrivo LogSeal SIEM"
	}
	if _, ok := settings["smtp_notify_on_assignment"]; !ok {
		settings["smtp_notify_on_assignment"] = "true"
	}
	if _, ok := settings["smtp_notify_on_critical"]; !ok {
		settings["smtp_notify_on_critical"] = "true"
	}

	// Mask sensitive passwords before returning
	if pass, ok := settings["kamusm_customer_password"]; ok && len(pass) > 0 {
		settings["kamusm_customer_password"] = "********"
	}
	if pass, ok := settings["ad_bind_password"]; ok && len(pass) > 0 {
		settings["ad_bind_password"] = "********"
	}
	if pass, ok := settings["smtp_password"]; ok && len(pass) > 0 {
		settings["smtp_password"] = "********"
	}

	writeJSON(w, http.StatusOK, settings)
}

func (h *Handler) handleUnregisteredSources(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	scope := h.tenantScope(r)
	sources, err := h.pgDB.ListUnregisteredSourcesByTenant(ctx, scope)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, sources)
}

func (h *Handler) handleDeviceAutoDetect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()

	var req struct {
		DeviceID string `json:"device_id"`
		IP       string `json:"ip"`
		Sample   string `json:"sample"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	devID, _ := uuid.Parse(req.DeviceID)
	var targetDev *models.Device
	if devID != uuid.Nil {
		devices, err := h.pgDB.ListDevices(ctx)
		if err == nil {
			for i := range devices {
				if devices[i].ID == devID {
					targetDev = &devices[i]
					break
				}
			}
		}
	}

	sample := req.Sample
	hostname := ""
	ipStr := req.IP
	if targetDev != nil {
		ipStr = targetDev.IPAddress
		hostname = targetDev.Hostname
	}

	// If sample is empty, query ClickHouse for the latest raw syslog message from this IP
	if sample == "" && ipStr != "" {
		if parsedIP := net.ParseIP(strings.TrimSpace(ipStr)); parsedIP != nil {
			query := fmt.Sprintf(`
				SELECT raw_message, hostname, application_name 
				FROM %s.syslog_events 
				WHERE source_ip = ? 
				ORDER BY event_timestamp DESC LIMIT 1
			`, h.chClient.Database())

			rows, err := h.chClient.QueryEvents(ctx, query, parsedIP)
			if err == nil {
				defer rows.Close()
				if rows.Next() {
					var rawMsg, hName, appName string
					if err := rows.Scan(&rawMsg, &hName, &appName); err == nil {
						sample = rawMsg
						if hostname == "" {
							hostname = hName
						}
					}
				}
			}
		}
	}

	detection := detector.Detect(sample, hostname, "")
	detection.SuggestedName = detector.GenerateSuggestedName(ipStr, detection)

	// If this corresponds to an existing registered device, update it in PostgreSQL
	if targetDev != nil && detection.Vendor != "Generic" && detection.DeviceType != "Generic Syslog" {
		_ = h.pgDB.UpdateDeviceTypeAndVendor(ctx, targetDev.ID, detection.Vendor, detection.DeviceType)
		_ = h.deviceCache.Refresh(ctx)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "detected",
		"vendor":          detection.Vendor,
		"device_type":     detection.DeviceType,
		"confidence":      detection.Confidence,
		"category":        detection.Category,
		"suggested_group": detection.SuggestedGroup,
		"suggested_name":  detection.SuggestedName,
		"hostname":        detection.Hostname,
		"sample_used":     sample,
	})
}

func (h *Handler) handleAutoOnboardAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := contextWithTimeout(r, 15*time.Second)
	defer cancel()

	targetTenant := h.tenantScope(r)
	var bodyReq struct {
		Tenant string `json:"tenant"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&bodyReq)
		if bodyReq.Tenant != "" {
			if sess, ok := h.getSession(r); ok && sess.IsRootOperator() {
				targetTenant = bodyReq.Tenant
			}
		}
	}
	if targetTenant == "" || targetTenant == "all" || targetTenant == "*" {
		targetTenant = "default"
	}

	sources, err := h.pgDB.ListUnregisteredSourcesByTenant(ctx, targetTenant)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	onboardedCount := 0
	var registeredList []models.Device

	for _, s := range sources {
		detection := detector.Detect(s.LastRawSample, s.Hostname, "")
		vendor := s.DetectedVendor
		if vendor == "" || vendor == "Generic" {
			vendor = detection.Vendor
		}
		devType := s.DetectedType
		if devType == "" || devType == "Generic Syslog" {
			devType = detection.DeviceType
		}

		devName := detector.GenerateSuggestedName(s.IPAddress, detection)
		group := detection.SuggestedGroup

		dTenant := s.TenantSlug
		if dTenant == "" || dTenant == "default" {
			dTenant = targetTenant
		}

		d := models.Device{
			Name:             devName,
			IPAddress:        s.IPAddress,
			Hostname:         s.Hostname,
			Description:      fmt.Sprintf("Auto-discovered %s %s (%s)", vendor, devType, detection.Category),
			Vendor:           vendor,
			DeviceType:       devType,
			GroupName:        group,
			ExpectedProtocol: "ANY",
			ExpectedPort:     514,
			IsEnabled:        true,
			RetentionDays:    365,
			TimestampPolicy:  "HOURLY",
			TenantSlug:       dTenant,
		}

		if err := h.pgDB.CreateDevice(ctx, &d); err == nil {
			_ = h.pgDB.DeleteUnregisteredSource(ctx, s.IPAddress)
			onboardedCount++
			registeredList = append(registeredList, d)
		}
	}

	_ = h.deviceCache.Refresh(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "success",
		"onboarded": onboardedCount,
		"devices":   registeredList,
	})
}

func (h *Handler) handleArchives(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	tenantScope := h.tenantScope(r)
	archives, err := h.pgDB.ListArchives(ctx, tenantScope, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, archives)
}

func (h *Handler) handleCreateArchiveNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Prevent overlapping manual archiving runs
	if !h.manualArchiving.CompareAndSwap(false, true) {
		http.Error(w, "Archive generation is already in progress. Please wait for it to complete.", http.StatusConflict)
		return
	}
	defer h.manualArchiving.Store(false)

	// Rate-limit manual triggers to once every 30 seconds
	h.archiveMu.Lock()
	if !h.lastManualArchive.IsZero() && time.Since(h.lastManualArchive) < 30*time.Second {
		remaining := int(30 - time.Since(h.lastManualArchive).Seconds())
		h.archiveMu.Unlock()
		http.Error(w, fmt.Sprintf("Please wait %d seconds before creating another manual archive.", remaining), http.StatusTooManyRequests)
		return
	}
	h.lastManualArchive = time.Now()
	h.archiveMu.Unlock()

	ctx, cancel := contextWithTimeout(r, 120*time.Second)
	defer cancel()

	end := time.Now().UTC()
	start := end.Add(-1 * time.Hour)

	tenantScope := h.tenantScope(r)
	var arch *models.LogArchive
	var err error
	if tenantScope != "" {
		arch, err = h.archEngine.CreateArchiveSliceForTenant(ctx, tenantScope, start, end)
	} else {
		arch, err = h.archEngine.CreateArchiveSlice(ctx, start, end)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, arch)
}

func (h *Handler) handleReconcileArchives(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"status": "error", "message": "Method not allowed"})
		return
	}
	ctx, cancel := contextWithTimeout(r, 60*time.Second)
	defer cancel()

	idStr := r.URL.Query().Get("id")
	if idStr != "" {
		id, err := uuid.Parse(idStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "message": "Geçersiz arşiv ID / Invalid archive ID"})
			return
		}
		if h.archEngine != nil {
			arch, err := h.archEngine.ReconcileArchiveByID(ctx, id)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"status": "error", "message": "Mühürleme hatası: " + err.Error()})
				return
			}
			archName := id.String()
			archStatus := "STAMPED"
			if arch != nil {
				archName = arch.ArchiveName
				archStatus = arch.TimestampStatus
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"status":     "success",
				"reconciled": 1,
				"message":    fmt.Sprintf("Arşiv başarıyla mühürlendi / Archive %s successfully stamped (%s)", archName, archStatus),
			})
			return
		} else {
			writeJSON(w, http.StatusOK, map[string]any{"status": "error", "message": "Arşiv motoru başlatılmamış / Archive engine not initialized"})
			return
		}
	}

	reconciled := 0
	if h.archEngine != nil {
		reconciled = h.archEngine.ReconcilePendingArchives(ctx)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "success",
		"reconciled": reconciled,
		"message":    fmt.Sprintf("%d bekleyen arşiv yeniden damgalandı / %d pending archives reconciled", reconciled, reconciled),
	})
}

func (h *Handler) handleTimestampCredit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()

	credit, err := h.tsProvider.QueryCredit(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "message": credit})
}

func (h *Handler) handleDownloadArchive(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("id")
	fileType := r.URL.Query().Get("type") // "archive" (default), "evidence", "hash", "bundle"

	id, err := uuid.Parse(idStr)
	if err != nil {
		http.Error(w, "invalid archive id", http.StatusBadRequest)
		return
	}

	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()

	arch, err := h.pgDB.GetArchive(ctx, id)
	if err != nil {
		http.Error(w, "archive not found: "+err.Error(), http.StatusNotFound)
		return
	}

	scope := h.tenantScope(r)
	if scope != "" && arch.Tenant != "" && arch.Tenant != scope {
		http.Error(w, "forbidden: archive belongs to a different tenant", http.StatusForbidden)
		return
	}

	switch fileType {
	case "evidence":
		targetPath := arch.TimestampEvidencePath
		if targetPath == "" || !fileExists(targetPath) {
			if fileExists(arch.ArchivePath + ".zd") {
				targetPath = arch.ArchivePath + ".zd"
			} else if fileExists(arch.ArchivePath + ".tst") {
				targetPath = arch.ArchivePath + ".tst"
			} else {
				baseEv := strings.TrimSuffix(strings.TrimSuffix(arch.ArchivePath, "_evidence.log.zst"), "_evidence.log.gz")
				manifestTst := baseEv + "_manifest.json.tst"
				if fileExists(manifestTst) {
					targetPath = manifestTst
				}
			}
		}
		if targetPath == "" || !fileExists(targetPath) {
			http.Error(w, "evidence file does not exist (archive may be unstamped)", http.StatusNotFound)
			return
		}
		ext := filepath.Ext(targetPath)
		if ext == "" {
			ext = ".zd"
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s%s\"", arch.ArchiveName, ext))
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, targetPath)
		return

	case "hash":
		targetPath := arch.ArchivePath + ".sha256"
		if !fileExists(targetPath) {
			alt := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(arch.ArchivePath, ".jsonl.zst"), ".jsonl.gz"), ".zst") + ".sha256"
			if fileExists(alt) {
				targetPath = alt
			}
		}
		if !fileExists(targetPath) {
			http.Error(w, "hash file does not exist", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.sha256\"", arch.ArchiveName))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeFile(w, r, targetPath)
		return

	case "bundle":
		h.serveArchiveBundleZip(w, r, arch)
		return

	default: // "archive" or empty
		targetPath := arch.ArchivePath
		if !fileExists(targetPath) {
			http.Error(w, "archive file not found on disk", http.StatusNotFound)
			return
		}
		isZst := strings.HasSuffix(strings.ToLower(targetPath), ".zst")
		dlName := arch.ArchiveName
		if isZst {
			if !strings.HasSuffix(strings.ToLower(dlName), ".zst") {
				dlName = strings.TrimSuffix(dlName, ".jsonl.gz") + ".jsonl.zst"
			}
			w.Header().Set("Content-Type", "application/zstd")
		} else {
			if !strings.HasSuffix(strings.ToLower(dlName), ".gz") {
				dlName += ".jsonl.gz"
			}
			w.Header().Set("Content-Type", "application/gzip")
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", dlName))
		http.ServeFile(w, r, targetPath)
		return
	}
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func (h *Handler) serveArchiveBundleZip(w http.ResponseWriter, r *http.Request, arch *models.LogArchive) {
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s-compliance-bundle.zip\"", arch.ArchiveName))
	w.Header().Set("Content-Type", "application/zip")

	zw := zip.NewWriter(w)
	defer zw.Close()

	isZst := strings.HasSuffix(strings.ToLower(arch.ArchivePath), ".zst")
	archiveDlName := arch.ArchiveName
	if isZst {
		if !strings.HasSuffix(strings.ToLower(archiveDlName), ".zst") {
			archiveDlName = strings.TrimSuffix(archiveDlName, ".jsonl.gz") + ".jsonl.zst"
		}
	} else if !strings.HasSuffix(strings.ToLower(archiveDlName), ".gz") {
		archiveDlName += ".jsonl.gz"
	}

	hashDiskPath := arch.ArchivePath + ".sha256"
	if !fileExists(hashDiskPath) {
		alt := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(arch.ArchivePath, ".jsonl.zst"), ".jsonl.gz"), ".zst") + ".sha256"
		if fileExists(alt) {
			hashDiskPath = alt
		}
	}

	filesToBundle := []struct {
		diskPath string
		zipName  string
	}{
		{arch.ArchivePath, archiveDlName},
		{hashDiskPath, arch.ArchiveName + ".sha256"},
	}

	// Add evidence token (.zd, .tst)
	evidencePath := arch.TimestampEvidencePath
	if evidencePath == "" || !fileExists(evidencePath) {
		if fileExists(arch.ArchivePath + ".zd") {
			evidencePath = arch.ArchivePath + ".zd"
		} else if fileExists(arch.ArchivePath + ".tst") {
			evidencePath = arch.ArchivePath + ".tst"
		} else {
			baseEv := strings.TrimSuffix(strings.TrimSuffix(arch.ArchivePath, "_evidence.log.zst"), "_evidence.log.gz")
			manifestTst := baseEv + "_manifest.json.tst"
			if fileExists(manifestTst) {
				evidencePath = manifestTst
			}
		}
	}
	if evidencePath != "" && fileExists(evidencePath) {
		filesToBundle = append(filesToBundle, struct {
			diskPath string
			zipName  string
		}{evidencePath, filepath.Base(evidencePath)})
	}

	// Add manifest if present
	baseEv := strings.TrimSuffix(strings.TrimSuffix(arch.ArchivePath, "_evidence.log.zst"), "_evidence.log.gz")
	manifestFile := baseEv + "_manifest.json"
	if fileExists(manifestFile) {
		filesToBundle = append(filesToBundle, struct {
			diskPath string
			zipName  string
		}{manifestFile, filepath.Base(manifestFile)})
	}

	for _, f := range filesToBundle {
		srcFile, err := os.Open(f.diskPath)
		if err != nil {
			continue // Skip if file is not on disk (e.g. .zd when disabled)
		}
		zf, err := zw.Create(f.zipName)
		if err != nil {
			_ = srcFile.Close()
			continue
		}
		_, _ = io.Copy(zf, srcFile)
		_ = srcFile.Close()
	}
}

func (h *Handler) handleDashboardUI(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": fmt.Sprintf("API endpoint not found: %s (rebuild and restart syslog-app container to activate new routes)", r.URL.Path),
		})
		return
	}
	http.ServeFile(w, r, "./web/templates/index.html")
}

func (h *Handler) handleStorageStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	stats, err := h.chClient.GetStorageStats(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	settings, _ := h.pgDB.GetSettings(ctx)
	fifoThreshold := 85.0
	if tStr, ok := settings["storage_fifo_threshold_pct"]; ok {
		if tVal, err := strconv.ParseFloat(tStr, 64); err == nil && tVal > 10 && tVal <= 99 {
			fifoThreshold = tVal
		}
	}

	tenant := h.tenantScope(r)
	runway, _ := h.chClient.CalculateStorageRunway(ctx, tenant, stats, fifoThreshold)

	resp := map[string]any{
		"total_bytes_on_disk":     stats.TotalBytesOnDisk,
		"uncompressed_data_bytes": stats.UncompressedDataBytes,
		"total_rows":              stats.TotalRows,
		"compression_ratio":       stats.CompressionRatio,
		"free_disk_bytes":         stats.FreeDiskBytes,
		"total_disk_bytes":        stats.TotalDiskBytes,
		"disk_usage_percent":      stats.DiskUsagePercent,
		"active_partitions":       stats.ActivePartitions,
		"fifo_threshold_percent":  fifoThreshold,
		"auto_fifo_active":        true,
		"runway":                  runway,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleStoragePrune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := contextWithTimeout(r, 30*time.Second)
	defer cancel()

	var req struct {
		Action string `json:"action"` // "oldest_partition" or "retention"
		Days   int    `json:"days"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.Action == "retention" && req.Days > 0 {
		if err := h.chClient.PruneOlderThanDays(ctx, req.Days); err != nil {
			http.Error(w, "Prune failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		stats, _ := h.chClient.GetStorageStats(ctx)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "pruned",
			"message": fmt.Sprintf("Events older than %d days successfully pruned", req.Days),
			"storage": stats,
		})
		return
	}

	droppedPart, err := h.chClient.PruneOldestPartition(ctx)
	if err != nil {
		http.Error(w, "Pruning oldest partition: "+err.Error(), http.StatusInternalServerError)
		return
	}

	stats, _ := h.chClient.GetStorageStats(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "pruned",
		"dropped_partition": droppedPart,
		"message":           fmt.Sprintf("Oldest partition %s successfully removed to reclaim storage", droppedPart),
		"storage":           stats,
	})
}

func parseFlexibleTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	formats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"2006-01-02",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unable to parse datetime: %s", s)
}

func (h *Handler) handleExportCustomStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	gov := governor.GetGovernor()
	if ok, reason := gov.CanAdmitReport(); !ok {
		http.Error(w, `{"error":"`+reason+`"}`, http.StatusServiceUnavailable)
		return
	}

	var req struct {
		Start     string `json:"start"`
		End       string `json:"end"`
		TimeField string `json:"time_field"`
		Format    string `json:"format"`
		Seal      *bool  `json:"seal"`
		Register  *bool  `json:"register"`
		Tenant    string `json:"tenant"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request payload: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.Start == "" || req.End == "" {
		http.Error(w, "start and end dates are required", http.StatusBadRequest)
		return
	}

	startTime, err := parseFlexibleTime(req.Start)
	if err != nil {
		http.Error(w, "invalid start datetime: "+err.Error(), http.StatusBadRequest)
		return
	}

	endTime, err := parseFlexibleTime(req.End)
	if err != nil {
		http.Error(w, "invalid end datetime: "+err.Error(), http.StatusBadRequest)
		return
	}

	timeField := req.TimeField
	if timeField != "received_at" {
		timeField = "event_timestamp"
	}
	format := req.Format
	if format == "" {
		format = "bundle"
	}

	seal := true
	if req.Seal != nil {
		seal = *req.Seal
	}
	register := true
	if req.Register != nil {
		register = *req.Register
	}

	tenantScope := h.tenantScope(r)
	if tenantScope == "" && req.Tenant != "" {
		tenantScope = req.Tenant
	}

	opts := archive.CustomRangeOptions{
		Start:     startTime,
		End:       endTime,
		TimeField: timeField,
		Format:    format,
		Seal:      seal,
		Register:  register,
		Tenant:    tenantScope,
	}

	job, err := h.exportJobMgr.StartJob(opts)
	if err != nil {
		http.Error(w, "starting export job: "+err.Error(), http.StatusInternalServerError)
		return
	}

	snap := job.Snapshot()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id":       snap.ID,
		"status":       snap.Status,
		"progress_url": fmt.Sprintf("/api/v1/archives/export-custom/progress?job_id=%s", snap.ID),
		"status_url":   fmt.Sprintf("/api/v1/archives/export-custom/status?job_id=%s", snap.ID),
		"download_url": fmt.Sprintf("/api/v1/archives/export-custom/download?job_id=%s", snap.ID),
	})
}

func (h *Handler) handleExportCustomProgress(w http.ResponseWriter, r *http.Request) {
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id parameter", http.StatusBadRequest)
		return
	}

	flusher, isFlusher := w.(http.Flusher)
	if !isFlusher {
		http.Error(w, "streaming not supported", http.StatusBadRequest)
		return
	}

	// Disable write deadline for persistent SSE streaming
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	job, ok := h.exportJobMgr.GetJob(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	snapCheck := job.Snapshot()
	scope := h.tenantScope(r)
	if scope != "" && snapCheck.Options.Tenant != scope {
		http.Error(w, "forbidden: export job belongs to another tenant", http.StatusForbidden)
		return
	}

	subCh, unsubscribe, ok := h.exportJobMgr.Subscribe(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	defer unsubscribe()

	flusher.Flush()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case snap, open := <-subCh:
			if !open {
				return
			}
			data, err := json.Marshal(snap)
			if err == nil {
				fmt.Fprintf(w, "data: %s\n\n", string(data))
				flusher.Flush()
			}
			if snap.Status == archive.JobStatusCompleted || snap.Status == archive.JobStatusFailed {
				return
			}
		case <-ticker.C:
			// Ping keep-alive comment
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (h *Handler) handleExportCustomStatus(w http.ResponseWriter, r *http.Request) {
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id parameter", http.StatusBadRequest)
		return
	}

	job, ok := h.exportJobMgr.GetJob(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	snap := job.Snapshot()
	scope := h.tenantScope(r)
	if scope != "" && snap.Options.Tenant != scope {
		http.Error(w, "forbidden: export job belongs to another tenant", http.StatusForbidden)
		return
	}

	writeJSON(w, http.StatusOK, snap)
}

func (h *Handler) handleExportCustomDownload(w http.ResponseWriter, r *http.Request) {
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id parameter", http.StatusBadRequest)
		return
	}

	job, ok := h.exportJobMgr.GetJob(jobID)
	if !ok {
		http.Error(w, "export job not found", http.StatusNotFound)
		return
	}

	snap := job.Snapshot()
	scope := h.tenantScope(r)
	if scope != "" && snap.Options.Tenant != scope {
		http.Error(w, "forbidden: export job belongs to another tenant", http.StatusForbidden)
		return
	}

	if snap.Status != archive.JobStatusCompleted {
		http.Error(w, "export job not completed yet (current: "+string(snap.Status)+")", http.StatusBadRequest)
		return
	}

	if snap.Result == nil || snap.Result.FilePath == "" {
		http.Error(w, "export result file is missing", http.StatusInternalServerError)
		return
	}

	targetFile := snap.Result.FilePath
	if _, err := os.Stat(targetFile); os.IsNotExist(err) {
		http.Error(w, "export file not found on disk: "+filepath.Base(targetFile), http.StatusNotFound)
		return
	}

	// Disable write deadline for large file downloads
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	filename := filepath.Base(targetFile)
	switch snap.Result.Format {
	case "bundle":
		w.Header().Set("Content-Type", "application/zip")
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/gzip")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	http.ServeFile(w, r, targetFile)
}

func (h *Handler) handleExportCustomRange(w http.ResponseWriter, r *http.Request) {
	// If a job_id is provided for downloading pre-generated export
	if jobID := r.URL.Query().Get("job_id"); jobID != "" {
		h.handleExportCustomDownload(w, r)
		return
	}

	// Disable write timeout on response
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	var startStr, endStr, timeField, format string
	seal := true
	register := true

	if r.Method == http.MethodPost {
		var req struct {
			Start     string `json:"start"`
			End       string `json:"end"`
			TimeField string `json:"time_field"`
			Format    string `json:"format"`
			Seal      *bool  `json:"seal"`
			Register  *bool  `json:"register"`
			Async     *bool  `json:"async"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
			startStr = req.Start
			endStr = req.End
			timeField = req.TimeField
			format = req.Format
			if req.Seal != nil {
				seal = *req.Seal
			}
			if req.Register != nil {
				register = *req.Register
			}
			// If async is not explicitly false, delegate to start endpoint
			if req.Async == nil || *req.Async {
				startTime, sErr := parseFlexibleTime(startStr)
				endTime, eErr := parseFlexibleTime(endStr)
				if sErr == nil && eErr == nil {
					if timeField != "received_at" {
						timeField = "event_timestamp"
					}
					if format == "" {
						format = "bundle"
					}
					job, err := h.exportJobMgr.StartJob(archive.CustomRangeOptions{
						Start:     startTime,
						End:       endTime,
						TimeField: timeField,
						Format:    format,
						Seal:      seal,
						Register:  register,
						Tenant:    h.tenantScope(r),
					})
					if err == nil {
						snap := job.Snapshot()
						writeJSON(w, http.StatusAccepted, map[string]any{
							"job_id":       snap.ID,
							"status":       snap.Status,
							"progress_url": fmt.Sprintf("/api/v1/archives/export-custom/progress?job_id=%s", snap.ID),
							"status_url":   fmt.Sprintf("/api/v1/archives/export-custom/status?job_id=%s", snap.ID),
							"download_url": fmt.Sprintf("/api/v1/archives/export-custom/download?job_id=%s", snap.ID),
						})
						return
					}
				}
			}
		}
	} else {
		// GET query params
		startStr = r.URL.Query().Get("start")
		endStr = r.URL.Query().Get("end")
		timeField = r.URL.Query().Get("time_field")
		format = r.URL.Query().Get("format")
		if s := r.URL.Query().Get("seal"); s == "false" || s == "0" {
			seal = false
		}
		if reg := r.URL.Query().Get("register"); reg == "false" || reg == "0" {
			register = false
		}
	}

	if startStr == "" || endStr == "" {
		http.Error(w, "start and end dates are required", http.StatusBadRequest)
		return
	}

	startTime, err := parseFlexibleTime(startStr)
	if err != nil {
		http.Error(w, "invalid start datetime: "+err.Error(), http.StatusBadRequest)
		return
	}

	endTime, err := parseFlexibleTime(endStr)
	if err != nil {
		http.Error(w, "invalid end datetime: "+err.Error(), http.StatusBadRequest)
		return
	}

	if timeField != "received_at" {
		timeField = "event_timestamp"
	}
	if format == "" {
		format = "bundle"
	}

	tenantScope := h.tenantScope(r)
	if tenantScope == "" && r.URL.Query().Get("tenant") != "" {
		tenantScope = r.URL.Query().Get("tenant")
	}

	opts := archive.CustomRangeOptions{
		Start:     startTime,
		End:       endTime,
		TimeField: timeField,
		Format:    format,
		Seal:      seal,
		Register:  register,
		Tenant:    tenantScope,
	}

	// Use generous 15-minute timeout for synchronous fallback requests
	ctx, cancel := contextWithTimeout(r, 15*time.Minute)
	defer cancel()

	res, err := h.archEngine.CreateCustomRangeArchive(ctx, opts)
	if err != nil {
		http.Error(w, "generating custom archive: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// If direct download was requested via GET or download=true parameter
	if r.Method == http.MethodGet || r.URL.Query().Get("download") == "true" {
		targetFile := res.FilePath
		if _, err := os.Stat(targetFile); os.IsNotExist(err) {
			http.Error(w, "generated file not found on disk", http.StatusInternalServerError)
			return
		}

		filename := filepath.Base(targetFile)
		switch format {
		case "bundle":
			w.Header().Set("Content-Type", "application/zip")
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		default:
			w.Header().Set("Content-Type", "application/gzip")
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
		http.ServeFile(w, r, targetFile)
		return
	}

	// Otherwise return JSON with download link & metrics
	downloadURL := fmt.Sprintf("/api/v1/archives/export-custom?start=%s&end=%s&time_field=%s&format=%s&seal=%t&register=%t&download=true",
		startTime.Format(time.RFC3339),
		endTime.Format(time.RFC3339),
		timeField,
		format,
		seal,
		register,
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"result":       res,
		"download_url": downloadURL,
	})
}

func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}

// handleAnalyticsTimeseriesAPI returns 1-minute aggregated log counts and byte volumes
// GET /api/v1/analytics/timeseries?hours=24
func (h *Handler) handleAnalyticsTimeseriesAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	hoursStr := r.URL.Query().Get("hours")
	hours := 24
	if hoursStr != "" {
		if val, err := strconv.Atoi(hoursStr); err == nil && val > 0 && val <= 720 {
			hours = val
		}
	}

	tenant := h.tenantScope(r)
	now := time.Now().UTC()
	from := now.Add(-time.Duration(hours) * time.Hour)

	metrics, err := h.chClient.GetTimeseries1m(r.Context(), tenant, from, now)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if metrics == nil {
		metrics = []clickhouse.MinuteMetric{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"tenant":  tenant,
		"hours":   hours,
		"from":    from,
		"to":      now,
		"buckets": len(metrics),
		"series":  metrics,
	})
}

// StartEdgeHealthMonitor runs background edge proxy node health checks and Dead Man's Switch alerts
func (h *Handler) StartEdgeHealthMonitor(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				darkNodes, err := h.pgDB.CheckEdgeNodeHealth(checkCtx)
				if err == nil && len(darkNodes) > 0 {
					for _, node := range darkNodes {
						log.Printf("[DeadManSwitch] Edge proxy node '%s' (tenant: %s) went OFFLINE (last seen: %v)", node.Name, node.TenantName, node.LastSeenAt)
						// Insert Audit Trail log
						_ = h.pgDB.InsertAuditLog(checkCtx, &models.AuditLog{
							UserID:     nil,
							Username:   "system-monitor",
							SourceIP:   node.LastIP,
							Action:     "EDGE_NODE_OFFLINE",
							Resource:   "edge_node/" + node.Name,
							Result:     "WARNING",
							Details: map[string]interface{}{
								"node_id":       node.ID.String(),
								"node_name":     node.Name,
								"sync_interval": node.SyncInterval,
								"status":        "offline",
							},
							TenantSlug: node.TenantName,
						})
						// Trigger SIEM Security Alert
						now := time.Now()
						_, _ = h.pgDB.CreateOrUpdateSIEMAlert(checkCtx, &models.SIEMAlert{
							ID:             uuid.New(),
							RuleID:         "EDG-DEAD-MAN-001",
							RuleName:       "Edge Proxy Node Offline (Dead Man's Switch)",
							Severity:       "HIGH",
							RiskScore:      75,
							Category:       "Infrastructure Security",
							Status:         "NEW",
							SourceIP:       node.LastIP,
							DeviceName:     node.Name,
							EventCount:     1,
							FirstSeen:      now,
							LastSeen:       now,
							MitreTactic:    "Impact",
							MitreTechnique: "Service Stop",
							Summary:        fmt.Sprintf("Edge proxy forwarder node '%s' for tenant '%s' missed check-in interval and went dark", node.Name, node.TenantName),
							Tenant:         node.TenantName,
							CreatedAt:      now,
							UpdatedAt:      now,
						})
					}
				}
				cancel()
			}
		}
	}()
}
