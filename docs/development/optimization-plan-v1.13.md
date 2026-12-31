# Valtrivo LogSeal — Grouped Optimization & Hardening Plan

**Baseline Release:** `v1.13.1` (`70b687d`)  
**Status:** **ALL 4 MILESTONES COMPLETED** (`v1.13.2`–`v1.13.5`, verified with `go test -race ./...`)  
**Source:** Full-repository `ponytail-audit` quality, security, scale, and lean analysis.  
**Execution Strategy:** 4 grouped milestones, each verified with automated tests (`go test -race`), version-bumped, pushed to `origin/main`, and rebuilt in Docker.

---

## Milestone 1 (`v1.13.2` — Completed `b2024b5`) — Security, Multi-Tenant Isolation, SQLi & RBAC Hardening
**Audit Findings Covered:** `#1, #2, #3, #4, #10`

1. **Agent Bearer Token Authentication (`#1`)**
   - Add `AuthenticateAgentByTokenHash` in `internal/database/postgres/` to verify `endpoint_agents.auth_token_hash` (with an index on `auth_token_hash`).
   - Add `requireAgentAuth` middleware in `internal/api/endpoint_routes.go` and wrap all 9 post-enrollment `/api/agent/v1/*` routes (`heartbeat`, `config`, `inventory`, `fim`, `usb`, `behavior`, `network`, `ransomware`, `tasks/result`).
   - Reject missing/invalid bearer tokens with `401 Unauthorized` and reject mismatched `agent_uuid` payloads with `403 Forbidden` to block cross-agent impersonation.
2. **Cross-Tenant Custom Archive Export Fix (`#2`)**
   - Pass `Tenant: h.tenantScope(r)` in `handleExportCustomRange` async branch (`internal/api/handler.go`).
   - Enforce `if scope != "" && snap.Options.Tenant != scope` in `handleExportCustomProgress`, `handleExportCustomStatus`, and `handleExportCustomDownload` so tenant users can never access unscoped global exports.
3. **ClickHouse SQL Injection Remediation (`#3`)**
   - Parameterize `tenant` with `?` in `CalculateStorageRunway`, `PruneTenantOlderThanDays`, and `PruneTenantOldestBatch` (`internal/database/clickhouse/client.go`).
   - Validate `ipStr` with `net.ParseIP` and parameterize `source_ip = ?` in `handleDeviceAutoDetect` (`internal/api/handler.go`).
4. **Role-Based Access Control (RBAC) & Audit Trail (`#4`)**
   - Add `requireRoles` / `requireWriteRoles` / `requireRootAdmin` helpers in `internal/api/auth.go`.
   - Enforce role checks across all mutating/destructive routes (Settings, HTTPS/TLS, Cache clear/toggle, Storage prune, Tenants/Tenant prune, Devices, Edge nodes, Endpoint Active Response/Patches/Policies/Tokens, SOAR playbooks/approvals, TI feeds/indicators, UEBA GeoIP/reset-risk/simulate, Archives create/reconcile/manual).
   - Fix fail-open `session == nil || session.IsRootOperator()` in `handleTenants` and `handleTenantPrune`.
   - Emit `audit_logs` entries for UEBA write actions (`UEBA_GEOIP_UPLOAD`, `UEBA_RESET_RISK`, `UEBA_SIMULATE_ANOMALY`).
5. **Edge Proxy Client IP Spoofing Protection (`#10`)**
   - Update `getClientIP` (`internal/api/edge_routes.go`) to trust `r.RemoteAddr` by default and honor `X-Forwarded-For` only when the peer is loopback or in `TRUSTED_PROXIES`.
6. **Automated Security Tests**
   - Add unit tests in `internal/api/security_hardening_test.go` covering RBAC, agent token verification & anti-spoofing, cross-tenant export checks, and `getClientIP` spoofing resistance.

---

## Milestone 2 (`v1.13.3` — Completed `550b07a`) — Hot-Path Scale, Concurrency & Memory Stability
**Audit Findings Covered:** `#5, #6, #7, #9`

1. **Zero-DB HTTPS/FQDN Redirect Hot Path (`#5`)**
   - Cache HTTPS & FQDN redirect flags in an `atomic.Pointer` snapshot inside `internal/https/manager.go`, refreshed only when settings change instead of querying PostgreSQL on every HTTP request.
2. **Syslog TCP/TLS Listener Hardening (`#6`)**
   - Bound line length (64 KB max), enforce idle read deadlines (5 min), and cap concurrent TCP/TLS connections in `internal/syslog/listener/server.go`.
3. **SIEM Correlation Engine Race, Lock & Pruning Fixes (`#7`)**
   - Fix sliding-window pruning when all events are stale (and prevent backing-array retention).
   - Clone `SIEMAlert` (including `EvidenceLogs`) before async persist/broadcast to eliminate data races, throttle repeated DB updates for active alerts, and move initial DB lookup outside `e.mu.Lock()`.
4. **ResultCache Race & `GOMEMLIMIT` Separation (`#9`)**
   - Convert `CacheEntry.LastUsed` to `atomic.Int64` to remove the `Get()` data race.
   - Cap `ResultCache` at ~25–30% of available RAM while keeping `debug.SetMemoryLimit` at ~75–80% so ingestion buffers and HTTP workers retain headroom.
5. **Concurrency Tests (`-race`)**
   - Add targeted `-race` tests for `ResultCache`, `https.Manager`, TCP listener oversized-line/cap behavior, and SIEM correlation window pruning/concurrency.

---

## Milestone 3 (`v1.13.4` + Agent `v0.1.13` — Completed `9234439`) — Endpoint Agent Safety & Auth/WebSocket Hardening
**Audit Findings Covered:** `#8, #11`

1. **Agent Patch Injection & Signed/Verified Auto-Updater (`#8`)**
   - Strictly validate `patchID` (`^[A-Za-z0-9._:+-]+$`) and invoke `apt-get` directly without `bash -c` in `agent/internal/agent/tasks.go`.
   - Verify SHA-256 checksums before replacing the `logger-agent` binary and reuse the agent's configured TLS transport in `agent/internal/updater/updater.go`.
2. **WebSocket Origin Lock, Cookie Flags, Login Rate-Limiting & Credential Hygiene (`#11`)**
   - Enforce same-origin `CheckOrigin` on `websocket.Upgrader`.
   - Set `Secure` cookie flag automatically on HTTPS requests.
   - Add per-IP failed-login & support-download passcode rate limiting.
   - Remove hardcoded `admin5651!` password display from `web/templates/login.html` and startup logs (`cmd/server/main.go`).

---

## Milestone 4 (`v1.13.5` — Completed `530470a`) — Streaming Downloads, ClickHouse Efficiency, Docker Build & Lean Cleanup
**Audit Findings Covered:** `#12, #13, #14, #15, #16, #17, #18`

1. **Streaming Archive ZIP Downloads (`#12`)**
   - Replace `os.ReadFile` with `os.Open` + `io.Copy` in `serveArchiveBundleZip` (`internal/api/handler.go`).
2. **Eliminate Double ClickHouse Full-Table Scan on Tenants Page (`#13`)**
   - Delete redundant `GetTenantStorageBreakdown` (`-24 lines`) and query pre-aggregated `events_1m` (cached) in `GetTenantStorageMetrics`.
3. **Fix Dashboard `total_inserted` Double-Counting (`#14`)**
   - Stop adding `chClient.TotalInserted` on top of `storageStats.TotalRows`.
4. **Docker Build Context Optimization (`#16`)**
   - Add `.dockerignore` excluding `.git`, `.aider*`, `.DS_Store`, etc. (~425+ MB saved) and optimize `Dockerfile` layer caching.
5. **Lean Code Deduplication & Offline CI Tests (`#15, #17, #18`)**
   - Remove duplicate `scripts/install_standalone.sh` (`-486 lines`).
   - Remove dead `activeExecs`, prune expired `cooldowns`, and deduplicate the action-execution loop in `internal/soar/engine.go` (`-36 lines`).
   - Refactor `internal/siem/mitre/sync_test.go` to inject an in-memory `http.RoundTripper` so `go test ./...` passes 100% offline/sandboxed.
