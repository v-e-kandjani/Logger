# Logger Platform - Development & Synchronization Guidelines

Whenever code, configuration, templates, or scripts in this project are modified:

## 1. Version Management (MANDATORY)
- **LogSeal Platform Versioning**:
  - Whenever server, web dashboard, API, or database core features change, bump the platform version (e.g. `v1.8.0` -> `v1.8.1`).
  - Update:
    - `internal/version/version.go`: Increment `Version`, update `BuildDate` to current date (`YYYY-MM-DD`), and set `CommitSHA`.
    - `web/templates/index.html`: Update `#brand-version`, `#upd-current-version`, `#upd-build-date`, and cache buster query parameters (`?v=...`).
    - `web/static/js/translations.js`: Update `app_version` in both Turkish (`tr`) and English (`en`).
    - `README.md` & `README.tr.md`: Document changes under Release History.
- **LOGGER Agent Standalone Versioning (`logger-agent`)**:
  - The native cross-platform agent daemon (`agent/`) maintains its own independent semantic versioning starting at `v0.1.0`.
  - Update:
    - `agent/internal/version/version.go`: Increment `Version`, update `BuildDate`, and set `CommitSHA`.
    - Agent versions are reported via CLI (`logger-agent -v`), HTTP User-Agent (`LOGGER-Agent/vX.Y.Z`), heartbeat telemetry, and endpoint UI tables.
    - Agent updates do not force platform version bumps unless the API schema or transport protocol changes.

## 2. Synchronize to GitHub
- Ensure tests and builds pass (`go test ./...`).
- Commit and push all changes directly to `origin/main`:
  ```bash
  git push origin main
  ```

## 3. Synchronize to Local Docker Desktop
- Rebuild and restart the local Docker container:
  ```bash
  docker compose build syslog-app && docker compose up -d
  ```

## 4. Deployment Server (10.34.33.40)
- **Target Host**: `10.34.33.40`
- **Username**: `Logger`
- **Update & Deploy Command**:
  ```bash
  git pull origin main
  docker compose build syslog-app && docker compose up -d
  ```

---

## 5. Architectural Standards & Cross-Project Synergy
LogSeal operates alongside NetVault (Network Config Management) and FortiLens (FortiGate Firewall Management):
- **Ingestion & Dual Engine**:
  - ClickHouse handles raw/parsed high-speed logs (`syslog_events`). Always use time-partitioned filters (`timestamp >= ...`) and vectorized limits.
  - PostgreSQL handles relational entities (Tenants, Devices, EdgeNodes, Users, Archives, SIEM rules/alerts).
- **Multi-Tenant Data Isolation**:
  - Every operational query must respect `tenantScope(r)` (`active_tenant_slug` / `X-Tenant` header).
  - Scope applies across: Log search & live streams, Devices, Edge Nodes, Dashboard telemetry, SIEM alerts, Archives, and Tenant Quotas.
  - Root `default` tenant has unlimited quotas (`0` = `∞`). Customer tenants enforce explicit node/EPS constraints.
- **Enterprise Security (Synergy with NetVault & FortiLens)**:
  - Strong password policies (min 8 chars, uppercase, lowercase, number, symbol) & password history tracking.
  - Self-service password management for authenticated users.
  - Comprehensive Audit Trail logging for all administrative modifications.
  - Granular FortiGate & Network Device log enrichment (matching FortiLens policy/security posture and NetVault multi-vendor categories).

## 6. Code & Asset Hygiene Guidelines
- **Zero Framework Web Stack**: Keep UI lightweight in native HTML5, CSS3, and ES6 JS (`app.js`, `translations.js`).
- **No Graphical Symbols in App Titles**: Keep titles clean text-only and use minimal monochrome stroke SVGs for sidebar navigation icons.
- **Large `web/templates/index.html` Editing Safety**: `index.html` exceeds 10,000 lines; prefer exact-match Node scripts for edits and always verify balanced `<div>` counts (`divOpens === divCloses`), clean `</html>` ending, and zero missing JS-referenced modal IDs before committing.
- **Encoding Care**: `app.js` and `translations.js` must maintain clean UTF-8 encoding. Do not use scripts that double-encode Turkish characters.
- **Syntax Validation**: Validate JS changes before commit (`for f in web/static/js/*.js; do node --check "$f" || exit 1; done`).
- **Concurrency & Cache Safety**: Ingestion pipeline device maps must use atomic pointer swapping (`atomic.Pointer[deviceMaps]`) without holding mutex locks in hot packet paths.

## 7. Project Memory & Learned Operational Guardrails
Full engineering history, architecture snapshot, and VPS (`10.34.33.40`) details are maintained in [`docs/development/project-memory.md`](docs/development/project-memory.md):
- **Portable Offline Licensing**: Licenses (`internal/license/`, `./bin/logseal-license-studio`) are Ed25519-signed and intentionally **NOT bound to Machine ID** (do not re-introduce Machine ID / `.install_id` checks).
- **ClickHouse Tuning (`config/clickhouse/logseal-tuning.xml`)**: Keep `background_pool_size * background_merges_mutations_concurrency_ratio >=` all `<merge_tree>` free-entry settings and `max_thread_pool_size >= max_thread_pool_free_size` (otherwise ClickHouse exits with code 36). Prefer balanced `ZSTD(2)` hot / `ZSTD(3)` cold codecs over CPU-heavy `ZSTD(9)`.
- **PostgreSQL Query Performance**: Never wrap `tenant_slug` (`NOT NULL DEFAULT 'default'`) in `COALESCE(tenant_slug, 'default')` inside `WHERE` clauses; always throttle WebSocket-driven UI refreshes and cache aggregate SIEM/SOAR reads.
- **5651 Legal Archives**: Default interval is **Daily**, compression is **Zstandard (`.jsonl.zst`)** with compact JSONL (`raw_message` preserved 100% verbatim), 5651 retention defaults to **30 days** (`archive_retention_days`), custom exports/reports auto-delete after **4 days**, and real TÜBİTAK KamuSM DER `.zd`/`.tst` sealed archives must never be recompressed in place without explicit opt-in re-sealing.
- **VPS `10.34.33.40` Corporate SSL**: Sits behind a FortiGate 200E with Deep SSL Inspection; custom CA certificates go in `config/certs/*.{crt,cer,pem}` (gitignored) and are auto-imported by `Dockerfile`.

