# Valtrivo LogSeal — Next-Phase Development Plan (`v1.14.0+`)

**Baseline Release:** `v1.13.0` (`44f0726`, 2026-12-28)  
**Scope:** Security & Audit Hardening, UEBA Phase R2 Visual Profiling, Phase S Network Enrichment (FortiLens / NetVault Synergy), and CI / i18n Polish.

---

## Operational Prerequisite
Before starting `v1.14.0` development, confirm the deployment server (`10.34.33.40`) is running `v1.13.0`:
```bash
git pull origin main && docker compose build syslog-app && docker compose up -d
```

---

## Milestone 1 — UEBA Security, RBAC & Audit Trail Hardening (`P0`)
**Goal:** Enforce strict role-based access control and full administrative audit trail logging on all UEBA mutation endpoints, and simplify offline GeoIP onboarding.

### Scope & Target Files
- `internal/api/ueba_routes.go` & `internal/api/auth.go`
  - Enforce RBAC on write endpoints (prevent `Read Only` and unauthorized roles from mutating state):
    - `POST /api/v1/ueba/geoip/upload` → Super Administrator (`requireAdmin`)
    - `POST /api/v1/ueba/reset-risk` → Super Administrator or Security Analyst
    - `POST /api/v1/ueba/simulate` → Super Administrator or Security Analyst
  - Emit structured `audit_logs` records (`h.pgDB.InsertAuditLog`) on:
    - Risk score resets (`UEBA_RESET_RISK`)
    - Offline GeoIP database uploads (`UEBA_GEOIP_UPLOAD`, recording entry count and path)
    - Synthetic anomaly simulations (`UEBA_SIMULATE_ANOMALY`)
  - Add `GET /api/v1/ueba/geoip/template` returning a ready-to-edit starter CSV (`cidr,country,city,latitude,longitude`) with `Content-Disposition: attachment; filename="geoip-template.csv"`.
- `web/templates/index.html`, `web/static/js/app.js`, `web/static/js/translations.js`
  - Add a **Download Sample CSV** button (`TR` / `EN`) next to the GeoIP CSV uploader in `#pane-ueba`.
  - Hide or disable UEBA mutation controls for `Read Only` / `Auditor` sessions.

### Acceptance Criteria
- `Read Only` session receives `403 Forbidden` on `POST /api/v1/ueba/geoip/upload`, `reset-risk`, and `simulate`.
- Every successful UEBA mutation creates a verifiable row in `audit_logs` visible under **Settings → Audit Trail**.
- Unit tests in `internal/api/` verify RBAC enforcement and template download response headers.

---

## Milestone 2 — UEBA Identity Behavioral Profile Drawer & New-Workstation Detection (`P1`)
**Goal:** Turn already-persisted UEBA baseline data (`HourlyHistogram`, `UsualCIDRs`, `PrimaryWorkstation`, `BaselineDailyEPS`) into an executive drill-down modal and expand insider-threat coverage.

### Scope & Target Files
- `internal/api/ueba_routes.go` & `internal/api/handler.go`
  - Add `GET /api/v1/ueba/profile?username=<user>` (tenant-scoped via `h.tenantScope(r)`) returning:
    - Full `UEBAUserProfile` (`HourlyHistogram [24]int`, `UsualCIDRs`, `PrimaryWorkstation`, `BaselineDailyEPS`, last GeoIP coordinates)
    - Current `UEBARiskScore` (score, level, risk factors, trend)
    - Recent 25 `UEBAAnomaly` records for that identity
- `internal/ueba/engine.go` & `internal/siem/catalog/catalog.go`
  - Add **New Workstation (`NEW_WORKSTATION`)** detection: after 25-event warmup, flag privileged/admin events originating from a host different from `prof.PrimaryWorkstation` (`MEDIUM`, `+15` risk, catalog rule `UEBA-NEW-WORKSTATION`).
- `web/templates/index.html`, `web/static/js/app.js`, `web/static/js/translations.js`
  - Add click-to-inspect **Identity Behavioral Profile Modal** accessible from both the UEBA Risk Leaderboard and Baselines tables:
    - Pure CSS/SVG 24-hour activity histogram bar chart (highlighting off-hours `22:00–06:00` and current drift hours)
    - Learned `UsualCIDRs` chips, `PrimaryWorkstation`, `BaselineDailyEPS`, and last GeoIP location
    - Chronological anomaly evidence timeline + 1-click **Reset Risk** and **Search Logs** actions
    - Full TR / EN localization

### Acceptance Criteria
- Clicking any username in UEBA opens the profile modal with live 24h chart, learned subnets, and anomaly timeline.
- Cross-tenant profile lookup returns `404` / `403` (strict `tenantScope(r)` isolation).
- `go test -race ./internal/ueba/...` covers `NEW_WORKSTATION` detection and warmup gating.

---

## Milestone 3 — Phase S: Multi-Vendor Network Enrichment (FortiLens & NetVault Synergy) (`P1`)
**Goal:** Deepen structured parsing and operational visibility for firewall, switch, and router logs to align LogSeal with FortiLens and NetVault.

### Scope & Target Files
- `internal/siem/normalizer/` & `internal/syslog/parser/`
  - Extract structured fields into `NormalizedEvent.Extra` (and ClickHouse structured metadata where applicable) for **Fortinet FortiGate**, **WatchGuard Firebox**, **Cisco ASA/IOS**, **HPE Aruba**, and **MikroTik**:
    - Firewall `policy_id`, `src_zone` / `dst_zone`, `vpn_tunnel`, `utm_profile`
    - Device configuration change events (`config_changed`, `actor`, `command` / `diff_summary`)
- `internal/siem/catalog/catalog.go`
  - Enhance `NETADM-*` and `PERIM-*` correlation coverage for unauthorized config changes, policy weakening (`any-any`), and VPN tunnel flapping.
- `internal/api/` & `web/`
  - Add a tenant-scoped **Network Policy & Config-Change Audit** report/widget showing top modified network devices, actors, and risky firewall policy changes (TR / EN localized).

### Acceptance Criteria
- Multi-vendor normalizer unit tests validate structured extraction across FortiGate, WatchGuard, Cisco, Aruba, and MikroTik sample fixtures.
- Config-change events surface with actor, device, and timestamp in both SIEM Alerts and Log Search.

---

## Milestone 4 — CI Test Isolation & Remaining Deep-Page i18n (`P2`)
**Goal:** Achieve 100% offline/sandboxed `go test ./...` pass rate and finish translating remaining static Turkish copy inside deep help/install panes.

### Scope & Target Files
- `internal/siem/mitre/sync_test.go`
  - Refactor `TestCatalog_PersistAndRestore` to inject an in-memory `http.RoundTripper` instead of binding a local TCP port (`httptest.NewServer`), allowing `go test ./...` to pass 100% inside restricted sandboxes and offline CI runners.
- `web/templates/index.html` & `web/static/js/translations.js`
  - Add `data-i18n` coverage to static Turkish step headings, descriptions, and copy buttons inside `#endpoint-sec-guide` (Linux / Windows / macOS / Docker / Network verification steps).
  - Verify `0` missing keys and `node --check` clean syntax across all JS assets.

### Acceptance Criteria
- `go test ./...` exits `0` in standard sandboxed mode with zero network/loopback dependencies.
- Switching TR ↔ EN translates all Endpoint Install Guide sections cleanly.

---

## Release & Synchronization Checklist (Per `AGENTS.md`)
For each completed milestone or bundled release (`v1.14.0`):
1. Bump version across `internal/version/version.go`, `web/templates/index.html`, `web/static/js/translations.js`, `README.md`, and `README.tr.md`.
2. Run `go test -race ./...`, `go build ./cmd/server ./cmd/proxy ./agent/cmd/logger-agent`, `node --check`, and i18n parity validation.
3. Commit and push to `origin/main`.
4. Rebuild and restart local Docker Desktop (`docker compose build syslog-app && docker compose up -d`).
5. Deploy to `10.34.33.40` (`git pull origin main && docker compose build syslog-app && docker compose up -d`).
