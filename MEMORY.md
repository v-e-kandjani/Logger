# Valtrivo LogSeal — Project Memory & Architecture Reference

> **Security Note**: Never store plaintext SSH passwords, API keys, or deployment credentials in this repository. Use SSH keys and environment variables instead. See [AGENTS.md](AGENTS.md) for deployment hosts and mandatory release sync workflows.

---

## 1. Project Overview
- **Name**: Valtrivo LogSeal (Merkezi Log Yönetimi ve Zaman Damgalama)
- **Tagline**: *"Her kayıt, zamanıyla kanıt."*
- **GitHub**: `https://github.com/v-e-kandjani/Logger` (`main`)
- **Platform Version**: `v1.12.0` (`internal/version/version.go`)
- **Standalone Endpoint Agent (`logger-agent`)**: `v0.1.12` (`agent/internal/version/version.go`)
- **Database Architecture**:
  - **PostgreSQL** (`127.0.0.1:5432`): Relational models, tenants, devices, edge nodes, users/RBAC/AD/MFA, SIEM rules & alerts, SOAR playbooks, Endpoint Security (FIM, USB DLP, EDR, Netmon, Anti-Ransomware), Threat Intelligence feeds/IOCs, UEBA profiles/risk scores/anomalies, and Law No. 5651 archives.
  - **ClickHouse** (`127.0.0.1:9000` native / `127.0.0.1:8123` HTTP): High-throughput analytical log store (`syslog_events`) with monthly partitioning, ZSTD compression, `tokenbf_v1` full-text search, materialized views, and automated FIFO disk reclaim.

---

## 2. Core Subsystems & Phases
1. **High-Throughput Syslog Ingestion (`internal/syslog/`)**: Non-blocking ring buffer, UDP/TCP/TLS listeners with hot-reload, atomic lock-free `DeviceCache`, vendor/device auto-detection, and rate-limited PostgreSQL metadata updates with periodic cache cleanup.
2. **Multi-Tenant MSSP Isolation**: Row-level isolation via `tenant_slug` (PostgreSQL) and `tenant` (ClickHouse), enforced through `Handler.tenantScope(r)` (`X-Tenant` / `?tenant=`) and tenant-prefixed SIEM buckets (`tenant::rule_id::group_val`). Root `default` tenant has unlimited quotas (`0 = ∞`).
3. **SIEM & MITRE ATT&CK (`internal/siem/`)**: Multi-vendor Common Event Model normalizer, category-indexed sliding-window correlation engine (72+ rules across 12 domains), persistent MITRE ATT&CK STIX 2.1 auto-sync (697 techniques), and live WebSocket alert streaming.
4. **SOAR Automated Playbooks (`internal/soar/`, Phase K)**: Event-driven incident response engine subscribed to live SIEM alerts with per-host cooldowns.
5. **Endpoint Security & `logger-agent` (`agent/`, Phases L–P)**: Cross-platform agent with File & Registry Integrity Monitoring (FIM), USB/Storage DLP, Behavioral & Script EDR, Network/DNS Exfiltration Protection, Anti-Ransomware Shield (Canary decoys + Shannon entropy), Live OSQuery, Remote Patching, and atomic in-place auto-updater.
6. **Cloud Threat Intelligence & IOC Feeds (`internal/ti/`, Phase Q)**: Lock-free atomic snapshot IOC matcher (IP/domain/URL/hash) and periodic harvester (CISA KEV, URLhaus, Tor, Emerging Threats, AbuseIPDB).
7. **User & Entity Behavior Analytics — UEBA (`internal/ueba/`, Phase R)**: Fed by normalized SIEM identities and client IPs; tracks Impossible Travel (with optional offline CIDR CSV GeoIP via `UEBA_GEOIP_DB` / `ueba.geoip_db_path`), Dormant Account Reactivation, Off-Hours Admin temporal drift, Privileged New-Subnet (`UsualCIDRs`) anomalies, bounded in-memory profile caching with hourly grooming, 15s upsert coalescing, 6h risk score decay, and edge-triggered `UEBA-USER-HIGH-RISK-THRESHOLD` (≥ 80) SIEM alerts.
8. **Law No. 5651 & TÜBİTAK Timestamping (`internal/archive/`, `internal/timestamp/`)**: Per-tenant hourly deterministic `.jsonl.gz` archival with SHA-256 digests, TÜBİTAK KamuSM / Zamane KS RFC 3161 stamping with internal HMAC-SHA256 auto-fallback, and continuous background auto-sealing.
9. **Edge Proxy Forwarder (`cmd/proxy/`)**: Lightweight `logseal-proxy` daemon with disk spooling, cloud-managed flush schedules, and tunneled branch LDAP/AD.

---

## 3. Mandatory Development & Release Checklist
See [AGENTS.md](AGENTS.md) for full details:
1. Bump version across `internal/version/version.go`, `web/templates/index.html`, `web/static/js/translations.js`, `README.md`, and `README.tr.md`.
2. Validate JS syntax (`node --check`) and Go tests (`go test ./...`).
3. Commit and push to `origin/main`.
4. Rebuild local Docker (`docker compose build syslog-app && docker compose up -d`).
5. Deploy to `10.34.33.40` (`Logger@10.34.33.40`): `git pull origin main && docker compose build syslog-app && docker compose up -d`.
