# Valtrivo LogSeal — Project Memory & Engineering Snapshot (`v1.17.2`)

Last updated: `2027-01-01` · Platform: **`v1.17.2`** (`8a81b36`) · Agent: **`v0.1.16`** · Repo: `https://github.com/v-e-kandjani/Logger` (`main`)

---

## 1. Environment & Deployment Topology

- **Local Workspace:** `/Users/valp/Projects/Logger` (macOS, Docker Desktop running `syslog-app`, `syslog-clickhouse`, `syslog-postgres`, `syslog-guacd`).
- **Production / Staging VPS:** `10.34.33.40`
  - **SSH User:** `logger` (requires `sudo` for `git`/`docker`; add Mac key via `ssh-copy-id -i ~/.ssh/id_ed25519.pub logger@10.34.33.40` for passwordless access).
  - **Hardware:** 16 vCPUs (`Intel Xeon E5-2650 v4 @ 2.20GHz`, VMware), ~30 GiB RAM.
  - **Network Firewall:** Behind FortiGate 200E (`FG200ETK20907839`) performing Deep SSL Inspection. `Dockerfile` automatically imports corporate/FortiGate CA certs placed in `config/certs/*.{crt,cer,pem}` (gitignored; see `config/certs/README.md`) before `apk add`.
  - **Deploy Command:**
    ```bash
    cd ~/Logger && sudo git pull origin main && sudo docker compose build syslog-app && sudo docker compose up -d
    ```

---

## 2. Major Subsystems Built & Current State (`v1.13` – `v1.17.2`)

### A. Endpoint Security, Remote Ops, PatchMon & Light PAM (`v1.14` – `v1.16.1`)
- **Outbound Agent Tunnel & Remote Ops:** Cross-platform `logger-agent` (`v0.1.16`) establishes outbound WebSocket reverse tunnels (`internal/tunnel/hub.go`) for audited remote shell, native RDP/SSH TCP proxy (`20000-20050`), and in-browser **HTML5 RDP & SSH** via internal `syslog-guacd` (`guacamole/guacd:1.5.5`, `127.0.0.1:0` local bridge + peer IP check).
- **Light PAM Credential Vault:** Dedicated **Remote Access & PAM** menu separated from Endpoint Security (`internal/pam/`, `internal/database/postgres/pam.go`, `internal/api/pam_routes.go`). AES-256-GCM encrypted RDP/SSH passwords & SSH private keys (`private-key` server-side injection into HTML5 SSH), per-tenant `allowed_ports` and `max_concurrent_sessions` enforcement, HTML5 RDP fullscreen dynamic resolution switching.
- **PatchMon & Policies:** Fleet patch status (`LEFT JOIN` single-query aggregate), atomic scheduled patch claims (`internal/database/postgres/patch_schedules.go`), FIM Integrity Monitoring & DLP/USB policy assignment per endpoint or group.
- **UI & Localization:** Clean sorted sidebar with minimal monochrome stroke SVGs, zero graphical emojis in app titles, scrollable modals/panes, and complete **TR / EN** localization (`web/static/js/translations.js`).

### B. Portable Offline Licensing & License Studio (`v1.15` – `v1.16.4`)
- **Ed25519 Signed Offline Licenses (`internal/license/`):** Module-level activation across all 13 licensed module groups enforced server-side via `requireModule` (`HTTP 402`), plus `MaxAgents` & `MaxEPS` quota enforcement and MSSP vs. single-customer deployment mode selection.
- **No Machine ID Binding:** User explicitly requested **portable licenses without Machine ID binding**. All dead `MachineID` / `.install_id` scaffolding was removed in `v1.16.4`.
- **Offline License Studio:** Standalone GUI tool built at `./bin/logseal-license-studio` (`cmd/logseal-license-studio/`) for selecting modules/quotas and signing offline `.lic` files.
- **RBAC:** All `/api/v1/license/*` endpoints are strictly `requireRootSuperAdmin`.

### C. Multi-Tenant MSSP Isolation & Security Hardening (`v1.16.0` – `v1.16.4`)
- Fixed all multi-tenant boundary gaps (transactional tenant check in `DeleteEndpointGroup`, tenant-scoped endpoint policy read/assign, PAM `agent_id`/`group_id` ownership checks, `FinishRemoteAccessSessionScoped`, root-only license & storage optimization routes).
- Comprehensive `-race` regression tests in `internal/api/security_hardening_test.go`, `internal/database/clickhouse/capacity_test.go`, `internal/tunnel/hub_test.go`, `internal/quota/enforcer_test.go`.

### D. CPU, ClickHouse & PostgreSQL Performance Optimization (`v1.16.6` – `v1.16.7`)
- **Dashboard Per-Core CPU Modal:** Restored `#cpu-details-modal`, `#net-details-modal`, `#mitre-matrix-container`, and `#ad-sync-modal` (clipped in `v1.14.2`). Upgraded CPU modal to a 4-column grid for 16+ cores with live **User / System / I/O Wait / VM Steal / LogSeal App CPU / Load Avg** breakdown (`internal/metrics/collector.go`, `collector_test.go`; excluded Linux `guest`/`guest_nice` double-counting).
- **ClickHouse CPU & Thread Tuning:** Added `config/clickhouse/logseal-tuning.xml` mounted into `syslog-clickhouse` (`background_pool_size=6`, `background_merges_mutations_concurrency_ratio=2`, aligned `<merge_tree>` free-entry thresholds `4/6/6`, disabled `trace_log`/`metric_log`/`asynchronous_metric_log`/`processors_profile_log`). Raised default ClickHouse `FlushTimeout` from `500ms` to `2s` (`BatchSize: 10000`) and switched hot/cold codecs to balanced `ZSTD(2)` / `ZSTD(3)`.
- **PostgreSQL 376%+ CPU Root Cause & Fix (`v1.16.7`):**
  - Diagnosed live on `10.34.33.40`: `handleLiveIncomingAlert()` fired unthrottled `/api/v1/siem/overview` on every WebSocket alert → `1,070,740` full seq scans of 317K-row (539 MB) `siem_alerts`, plus `3.8M` seq scans on `soar_playbooks` and `553K` on `endpoint_agents`.
  - Fixed by throttling live SIEM UI refreshes (10s overview / 5s table, active visible SIEM tab only), caching `GET /api/v1/siem/overview` 15s per tenant with single-flight mutex, removing `COALESCE(tenant_slug, 'default')` index-killers from `WHERE` clauses, adding `idx_siem_alerts_active_lookup` / `idx_siem_alerts_tenant_created` / `idx_siem_alerts_tenant_status_sev`, adding 15s playbook + 30s agent caches in `internal/soar/engine.go`, and converting `CorrelateAgentVulnerabilities` from N×M SQL `LIKE` scans to single-pass in-memory matching.

### E. Deep Storage Capacity, Compression & Retention (`v1.16.2` – `v1.17.2`)
- **Rolling Storage Capacity Engine (`internal/database/clickhouse/capacity.go`, `storage-capacity.js`):** Live `7d -> 24h -> 1h -> all-time` exact bytes/event, remaining event/day runway, segmented host disk bar, What-If Capacity Planner, and **Available 5651 Log Days** KPI card.
- **Zstandard 5651 Archives (`internal/archive/compression.go`):** Default **Daily** sealing + **Zstandard (`.jsonl.zst`)** (vendored `klauspost/compress/zstd`, 4 MiB window) + **Compact 5651 JSONL** (`raw_message` 100% verbatim, omitting duplicate `message` & empty fields). Full backward compatibility for legacy `.jsonl.gz` downloads, ZIP bundles, and verification.
- **Automated Retention & File Cleanup (`internal/api/storage_capacity_routes.go`):**
  - **Custom Exports & Built Reports:** Auto-deleted after **4 days (96h)** (hourly loop + startup).
  - **5651 Archives:** Configurable retention (`archive_retention_days`, default **30 days**; `0` = keep forever) deleting archive payloads, `.sha256`/`.zd`/`.tst`/manifest sidecars, empty date folders, and expired `log_archives` rows on startup, daily loop, and via the **Delete >30d 5651 Archives** button (`purgeStorageArtifacts('purge_old_5651_archives')`).
  - **Manual Cleanup Manager:** Single-file and bulk delete for `.tar.gz` support bundles, custom exports, reports, and 5651 archives with strict path-traversal protection (`resolveSafeArtifactPath`).
- **Retroactive Existing-Data Compaction (`internal/api/storage_compaction_routes.go`):**
  - **ClickHouse:** Throttled background job (`CompactHistoricalData`) deduplicating historical `message == raw_message`, materializing 7d+ `ZSTD(3)` TTL, compacting monthly partitions one by one, and truncating `system.*_log`. Runs automatically **once** ~45s after first boot (`ch_retroactive_compact_v1 = done`) and on demand in **Storage & Capacity → Compression & Existing Data**.
  - **5651 Archives (`.gz` → `.zst`):** Verified transcoding that strictly skips real non-mock TÜBİTAK KamuSM DER RFC 3161 `.zd`/`.tst` sealed archives by default unless opt-in re-seal is confirmed.
  - **PostgreSQL:** `ReclaimPostgresStorage` prunes >14d network/DNS telemetry & >30d resolved SIEM alerts, trims oversized `evidence_logs`, and runs `VACUUM (ANALYZE)` or opt-in `VACUUM (FULL, ANALYZE)`.

---

## 3. Critical Engineering Guardrails (Lessons Learned)

1. **Large `web/templates/index.html` (~10,185 lines / ~500 KB):** Never use fragile multi-line fuzzy edits; prefer exact-match Node scripts and ALWAYS verify `divOpens === divCloses`, `endsWith("</html>")`, and 0 missing JS-referenced modal IDs after every edit.
2. **PostgreSQL Indexing Discipline:** Never wrap `NOT NULL DEFAULT 'default'` columns like `tenant_slug` in `COALESCE(tenant_slug, 'default') = $1` inside `WHERE` clauses — it defeats B-tree & composite indexes.
3. **ClickHouse `logseal-tuning.xml` Invariant:** Whenever adjusting `<background_pool_size>` or `<background_merges_mutations_concurrency_ratio>`, ensure `background_pool_size * ratio >=` all `<merge_tree>` free-entry settings (`number_of_free_entries_in_pool_to_execute_mutation`, `..._lower_max_size_of_merge`, `..._execute_optimize_entire_partition`) and `max_thread_pool_size >= max_thread_pool_free_size`, or ClickHouse exits with code `36` (`BAD_ARGUMENTS`).
4. **Law No. 5651 Integrity:** Never alter `raw_message` bytes in ClickHouse or compact JSONL, and never recompress real KamuSM DER `.zd`/`.tst` sealed archives in place without explicit opt-in re-sealing.
5. **Version Override Guard:** `ReloadRuntimeVersion()` in `internal/version/version.go` ignores stale mounted `config/.version_info` files whose version is older than the compiled binary.
