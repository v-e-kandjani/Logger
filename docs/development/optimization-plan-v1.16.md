# Valtrivo LogSeal — Hardening, Exact Storage Capacity & Compression Optimization Plan (`v1.16.x`)

**Baseline Release:** `v1.15.6` (`0c8c2e6`)  
**Status:** **ALL 5 MILESTONES COMPLETED** (`v1.16.0`–`v1.16.4`, verified with `go test -race ./...`)  
**Sources:**
1. Fresh full-repository `ponytail-audit` across `v1.14.0–v1.15.6` (Remote Access/RDP/SSH, Light PAM Vault, PatchMon, FIM/DLP Policies, Endpoint Groups, Offline Modular Licensing, License Studio).
2. Deep storage engine inspection across ClickHouse (`syslog_events`, `endpoint_events`, `events_1m`, `events_per_minute`), PostgreSQL operational tables, and 5651 legal archive compression.

**Execution Strategy:** 5 grouped milestones. Each milestone is verified with `go test -race ./...` + JS syntax checks, version-bumped across all manifests, committed & pushed to `origin/main`, and rebuilt in Docker.

---

## Milestone 1 (`v1.16.0` — Completed `86c848d`) — MSSP Multi-Tenant Isolation & Offline License Enforcement
**Audit Findings Covered:** `#1, #2, #3, #4, #5, #6, #10`

1. **Tenant-Safe Endpoint Group Deletion (`#1`)** — `internal/database/postgres/endpoint_groups.go`
   - Delete `endpoint_agent_groups` with tenant scope (`WHERE id = $1 AND ($2 = '' OR $2 = 'all' OR tenant_slug = $2) RETURNING id`) inside a transaction *before* detaching `endpoint_agents.group_id`, preventing cross-tenant ungrouping.
2. **Tenant-Scoped Endpoint Policy Lookup & Assignment (`#2`)** — `internal/database/postgres/endpoint.go`, `endpoint_groups.go`
   - Enforce `tenant_slug` verification in `GetEndpointPolicy`, `AssignGroupPolicy`, and `ApplyModulePolicyToTargets` so one tenant can never assign or read another tenant's FIM/USB policy.
3. **Root-Only Platform License Management (`#3`)** — `internal/api/handler.go`
   - Upgrade `/api/v1/license/activate`, `deactivate`, `deployment-mode`, `request`, and `public-key` from `requireRoles(...)` to `requireRootSuperAdmin(...)`.
4. **Complete Server-Side `requireModule` License Gating (`#4`)** — `internal/api/handler.go`
   - Wrap remaining modular routes with `h.requireModule(...)`:
     - `compliance_5651`: `/api/v1/archives/*`
     - `siem_soc`: `/api/v1/siem/*`, `/api/v1/reports/*`
     - `endpoint_edr`: `/api/v1/endpoint/agents/*`, `/patches/*`, `/vulnerabilities`, `/inventory`, `/cve/*`, `/edr/*`, `/network/*`, `/tasks/*`, `/policies/*`, `/groups/*`
     - `endpoint_fim_dlp`: `/api/v1/endpoint/fim/*`, `/api/v1/endpoint/usb/*` (joining existing `/ransomware/*`)
5. **Tenant-Scoped Remote Session Termination (`#5`)** — `internal/api/remote_access_routes.go`, `internal/database/postgres/remote_access.go`
   - Enforce `tenant_slug` check in `FinishRemoteAccessSession` for operator-triggered termination so completed sessions belonging to another tenant cannot be overwritten.
6. **Tenant-Scoped PAM Vault Foreign-Key Validation (`#6`)** — `internal/database/postgres/pam.go`, `internal/api/pam_routes.go`
   - Verify `agent_id` and `group_id` belong to the caller's `tenant_slug` on PAM credential create/update so cross-tenant hostnames and group names can never leak via `LEFT JOIN`.
7. **Enforce Offline License `MaxAgents` & `MaxEPS` Quotas (`#10`)** — `internal/api/endpoint_routes.go`, `internal/quota/enforcer.go`, `internal/license/license.go`
   - Reject new `/api/agent/v1/enroll` requests when active agent count reaches `licenseMgr.Status().MaxAgents` (when `> 0`).
   - Cap effective ingestion EPS in `internal/quota/enforcer.go` when platform `MaxEPS > 0`.

---

## Milestone 2 (`v1.16.1` — Completed `fcf6da4`) — Light PAM, HTML5 Guacamole & PatchMon Completeness
**Audit Findings Covered:** `#7, #8, #9, #11, #13, #15`

1. **Lock Down Internal HTML5 Guacamole Bridge Listener (`#7`)** — `internal/tunnel/guacamole.go`
   - Bind `127.0.0.1:0` whenever `bridgeHost` is `127.0.0.1` / `localhost`, and validate accepted TCP peer IP matches the resolved `guacd` host before bridging into the endpoint tunnel.
2. **Inject Light PAM SSH Private Keys into HTML5 SSH (`#8`)** — `internal/api/remote_rdp_routes.go`, `internal/tunnel/guacamole.go`
   - Decrypt `privKeyEnc` in RAM, pass it via ephemeral `GuacConnectParams.PrivateKey`, and set `argValues["private-key"]` for `ssh` sessions in `BridgeGuacamoleWS`.
3. **Enforce Saved PAM `AllowedPorts` & `MaxConcurrentSessions` Policies (`#9`)** — `internal/tunnel/hub.go`, `internal/api/remote_access_routes.go`, `internal/api/remote_rdp_routes.go`
   - Enforce each tenant's configured `pam_settings.allowed_ports` (intersected with the safe port allowlist) and `pam_settings.max_concurrent_sessions` on shell, native proxy, and HTML5 RDP/SSH session creation.
4. **Atomic Patch Schedule Claiming & Fast PatchMon Host Query (`#11, #13`)** — `internal/database/postgres/patch_schedules.go`
   - Atomically advance `next_run_at` before dispatching agent tasks so a 30s timeout on a large fleet can never double-dispatch upgrades/reboots.
   - Replace the 6 correlated subqueries in `ListFleetPatchHosts` with a single `LEFT JOIN (SELECT agent_id, COUNT(*) FILTER (...) FROM endpoint_patches_current GROUP BY agent_id)` aggregation.
5. **Native `.rdp` Download URL Escaping & Accurate `allowed_ip` (`#15`)** — `internal/api/remote_rdp_routes.go`
   - Escape `username` with `url.QueryEscape` in `rdp_download_url` and return actual `allowedIP` (empty string when IP lock is disabled) in the JSON response.

---

## Milestone 3 (`v1.16.2` — Completed `93f14ff`) — Exact Storage Capacity Intelligence & Interactive Disk Planner
**Goal:** Give operators exact, real-time visibility into how much data is stored, what consumes every megabyte, and exactly how many **events, gigabytes, and days** fit on the server disk — starting on Day 1 (not waiting 7 days!).

1. **Real-Time Rolling Capacity Engine (`internal/database/clickhouse/capacity.go`)**
   - Replace the frozen week-1 / hardcoded-365-day runway calculation with live rolling telemetry (`1h`, `24h`, and `7d` windows, plus all-time actual averages):
     - **Exact Avg Bytes / Event**: both uncompressed raw size and actual compressed bytes on disk (`bytes_on_disk / total_rows`).
     - **Exact Total Event Capacity**: `(usable_disk_bytes - non_log_overhead) / compressed_bytes_per_event` (e.g. `14.2 Billion events total`, `11.8 Billion events remaining`).
     - **Exact Runway Days & Projected Full Date**: computed immediately once >= 1 hour of logs exist (showing confidence badge: `Live 1h`, `Rolling 24h`, `Rolling 7d`), with exact projected date when disk reaches the FIFO threshold (e.g. `85%`).
     - **Daily / Monthly / Yearly Growth Projections**: exact compressed GB/day, GB/month, and GB/year at current EPS.
2. **Full-Stack Disk Breakdown API (`GET /api/v1/system/storage/capacity`)**
   - **ClickHouse Breakdown** (via `system.parts`, `system.columns`, `system.data_skipping_indices`):
     - Per-table compressed & uncompressed size (`syslog_events`, `endpoint_events`, `endpoint_agent_metrics`, `events_1m`, legacy `events_per_minute`).
     - Top columns by disk size (e.g. `raw_message`, `message`, `structured_data`) and secondary index size (`idx_message`, `idx_raw`, `idx_hostname`, `idx_source_ip`).
     - Per-partition list with row counts, date range, compressed bytes, and compression ratio.
   - **PostgreSQL Size Breakdown**: total DB size (`pg_database_size`) + top tables (`endpoint_tasks`, `audit_logs`, `siem_alerts`, `endpoint_fim_events`, `remote_access_sessions`).
   - **5651 Legal Archives Breakdown**: total `.jsonl.gz` + `.zd` disk usage, file count, and average archive compression ratio in `/opt/syslog-platform/archive`.
   - **Host Disk Breakdown**: ClickHouse vs. PostgreSQL vs. 5651 Archives vs. OS/Other vs. Usable Free Headroom (up to FIFO threshold) vs. Reserved Safety Buffer (above FIFO threshold).
3. **Interactive Storage Capacity Planner UI (Dashboard + Storage Panel, TR & EN)**
   - Visual segmented disk usage bar (ClickHouse / Archives / PostgreSQL / OS / Usable Free / FIFO Reserve).
   - Clear capacity KPIs: **Max Events Capacity**, **Avg Bytes/Event (Raw -> Disk)**, **Daily Growth (GB/day)**, **Exact Runway & Full Date**, and **Top Space Consumers** table (tables + columns + bloom indexes).
   - **Interactive What-If Calculator**: adjust Target EPS, Avg Event Size (bytes), Desired Retention (30 / 90 / 365 / 730 days for 5651 compliance), and Compression Profile (`Standard` vs. `Optimized ZSTD-9`) to instantly compute:
     - *How many days & events fit on this server's current disk*, AND
     - *Exact disk size (GB/TB) required to hit your target retention*.

---

## Milestone 4 (`v1.16.3` — Completed `28f08bb`) — Storage Compression & Bloat Optimization (40%–65% Disk Savings)
**Goal:** Cut ClickHouse, Archive, and PostgreSQL storage footprints dramatically without losing 5651 legal verbatim log fidelity or query speed.

1. **Eliminate Duplicate `message` / `raw_message` Storage (~20%–35% ClickHouse Savings)**
   - In `internal/database/clickhouse/client.go` (batch insert) and read queries:
     - Always preserve `raw_message` 100% verbatim (required for 5651 Law & TÜBİTAK KamuSM hash sealing).
     - When `message == raw_message` (common for raw/generic/firewall syslogs), store `""` in `message` and resolve `if(empty(message), raw_message, message)` seamlessly on search/live reads.
2. **Optimize Bloom Filter Indexes & Retire Dead Materialized View (~15%–25% ClickHouse Savings)**
   - Drop redundant `idx_raw` bloom index on `syslog_events` (or unify search onto `raw_message` / `message`) and raise `tokenbf_v1` `GRANULARITY` from `1` to `4` (cuts bloom-filter index size by **~75%** while keeping token searches fast).
   - Retire and drop the unused legacy `syslog.mv_events_per_minute` and `syslog.events_per_minute` table (zero callers in Go; previously grew forever with no TTL).
   - Convert `hostname` to `LowCardinality(String)` on new schemas and tune codecs (`structured_data CODEC(ZSTD(6))`, `process_id CODEC(ZSTD(3))`).
3. **Automatic Cold-Tier Recompression (`ZSTD(9)`) (~15%–25% Extra Savings on Data > 7 Days)**
   - Add ClickHouse table TTL recompression rule on `syslog_events` and `endpoint_events`:
     ```sql
     TTL toDateTime(event_timestamp) + INTERVAL 7 DAY RECOMPRESS CODEC(ZSTD(9)),
         toDateTime(event_timestamp) + INTERVAL 365 DAY DELETE
     ```
   - Hot last-7-day partitions keep fast `ZSTD(1)`–`ZSTD(6)` ingestion speed; partitions older than 7 days automatically recompress in the background to `ZSTD(9)` with zero hot-path CPU impact.
   - Add a Root Super Admin **"Optimize & Recompress Now"** button (`POST /api/v1/system/storage/optimize`) that applies safe `ALTER TABLE ... MODIFY TTL`, drops dead `events_per_minute`, runs background `OPTIMIZE TABLE`, and reports exact MB reclaimed.
4. **Smarter FIFO Pruning & Higher-Density 5651 Archives**
   - Upgrade 5651 archive writer (`internal/archive/engine.go`, `sealer.go`) from `gzip.DefaultCompression` (level 6) to `gzip.BestCompression` (level 9) — 100% `.jsonl.gz` compatible with 10%–18% smaller cold archive files.
   - Fix single-partition FIFO edge case: if disk exceeds FIFO threshold and only 1 monthly partition exists, prune oldest 24h slice safely instead of refusing or wiping the active month.
5. **PostgreSQL Operational Table Retention Hygiene**
   - Add automated daily cleanup (configurable retention) for unbounded PostgreSQL operational tables:
     - `endpoint_tasks` (`stdout`/`stderr` truncated or pruned after 30 days)
     - `remote_access_sessions` (pruned after 90–180 days)
     - `endpoint_fim_events` & `endpoint_usb_events` (pruned after 180 days)
   - Surface PostgreSQL table sizes and reclaimable rows directly in the Storage Management view.

---

## Milestone 5 (`v1.16.4` — Completed) — Security Regression Tests, Lean Cleanup & Documentation Closeout
**Audit Findings Covered:** `#12, #14` + `optimization-plan-v1.13.md` closeout

1. **Automated Security, Tenant-Isolation & Storage Tests (`#12`)**
   - Extend `internal/api/security_hardening_test.go` with `-race` tests covering:
     - Cross-tenant denial on Endpoint Groups (delete/members/assign), Policies (`apply-module`), PAM Credentials (bind/reveal/list), and Remote Sessions (terminate).
     - Root-only enforcement on `/api/v1/license/*` write endpoints and HTTP `402` module gating across SIEM, 5651, Endpoint, FIM/DLP, PAM, TI, and UEBA.
     - PAM `AllowedPorts` & `MaxConcurrentSessions` enforcement and SSH private key Guacamole injection.
     - Storage capacity calculation unit tests (`1h` / `24h` / `7d` windows, bytes/event, total event capacity, zero-data edge cases).
2. **Lean Cleanup of Dead `MachineID` Scaffolding (`#14`, `-65 lines`)**
   - Remove unused `resolveMachineID`, `.install_id` creation, `MachineID()`, unused `localMachineID` arg in `Verify()`, and dead `machine_id` fields across `internal/license/license.go`, `internal/api/license_routes.go`, and `cmd/logseal-license-studio/main.go`.
   - Rebuild `./bin/logseal-license-studio` and verify `go test -race ./...`.
3. **Close Out `optimization-plan-v1.13.md`**
   - Mark all 4 milestones in `docs/development/optimization-plan-v1.13.md` as **Completed** with commit SHAs (`b2024b5`, `550b07a`, `9234439`, `530470a`) and fix the typo on line 21 (`SQL Inje1ction`).

---

## Expected Combined Impact

| Area | Before (`v1.15.6`) | After (`v1.16.4`) |
|---|---|---|
| **MSSP Isolation** | 6 cross-tenant / sub-tenant bypasses in `v1.14–v1.15` | 100% tenant-isolated with automated `-race` tests |
| **License Enforcement** | Partial (`requireModule` missing on 4 modules; `MaxAgents`/`MaxEPS` unchecked) | Full module + agent + EPS quota enforcement, root-admin locked |
| **Light PAM & Guacamole** | SSH keys ignored; `AllowedPorts`/`MaxSessions` unenforced; `:0` bridge | Full SSH key injection, live policy enforcement, IP-locked bridge |
| **Storage Capacity Visibility** | Hardcoded "365 Days" for 7 days; stale Week-1 average; no breakdown | Exact bytes/event, total event capacity, full-stack breakdown & What-If planner |
| **Disk Footprint** | Dual `message`+`raw_message`, dual `GRANULARITY 1` bloom indexes, dead `events_per_minute`, no cold recompression | **~40%–65% smaller ClickHouse footprint**, cold `ZSTD(9)` recompression, tighter `.gz` archives & bounded Postgres tables |
