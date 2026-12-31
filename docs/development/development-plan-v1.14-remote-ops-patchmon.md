# Valtrivo LogSeal — Remote Agent Upgrades, PatchMon-Style Patching & Agent Proxy Shell/RDP Plan (`v1.14.0+`)

**Baseline Release:** `v1.13.5` (`530470a`) / Agent `v0.1.13`  
**Inspiration & Parity:** [PatchMon/PatchMon](https://github.com/PatchMon/PatchMon) (outbound-only Go agent, multi-package-manager pending update discovery, dry-run validation & 1-click approval, live WebSocket streaming + abort, maintenance schedules, and `guacd`-backed in-browser RDP/SSH without inbound ports).

---

## Root-Cause Diagnosis: Why Remote Agent Upgrades Failed
1. **Stale prebuilt binaries on disk (`web/static/bin/`):** All 6 binaries (`logger-agent-linux-amd64`, `linux-arm64`, `windows-amd64.exe`, `darwin-*`) were still compiled from **Oct 25 (`v0.1.12`)**. Outdated agents downloading `/static/bin/logger-agent-*` reinstalled `v0.1.12` and never advanced to `v0.1.13`.
2. **No-op `Upgrade All Agents` API (`internal/api/endpoint_routes.go`):** `POST /api/v1/endpoint/agents/upgrade-all` only logged an audit event and returned a static message without dispatching an explicit upgrade task, and `agent/internal/agent/tasks.go` had no `agent_upgrade` task handler.
3. **Self-signed HTTPS failure on `v0.1.12` agents:** `v0.1.12`'s `updater.ApplyUpgrade` used a bare `http.Client{}` instead of the agent's configured TLS transport (`insecure_tls`), failing downloads against self-signed `:8443` servers. *(Already fixed in `v0.1.13` source; requires rebuilt binaries + `v0.1.14` task support.)*

---

## Milestone 1 (`v1.14.0` / Agent `v0.1.14`) — Reliable Remote Agent Auto-Upgrade & Binary Pipeline
**Goal:** Make fleet-wide and per-agent remote upgrades work reliably over HTTP and self-signed HTTPS, with real task tracking and freshly built multi-platform binaries.

### Scope
- **Explicit `agent_upgrade` Task (`internal/database/postgres/endpoint.go`, `internal/api/endpoint_routes.go`, `agent/internal/agent/tasks.go`):**
  - Add `case "agent_upgrade"` in `agent/internal/agent/tasks.go` accepting `target_version`, `download_url`, `checksum_sha256`, and `force`.
  - Wire `POST /api/v1/endpoint/agents/upgrade-all` (and single-agent `POST /api/v1/endpoint/agents/upgrade`) to queue real `agent_upgrade` tasks for every outdated online agent (with cached SHA-256 checksums) and return actual queued count + task IDs.
  - Clear the agent's 15-minute `lastUpgradeFailedVersion` cooldown when an explicit `agent_upgrade` task arrives.
  - Ensure `web/static/bin/` downloads also work through an authenticated `/api/agent/v1/binary` endpoint (plus `/static/bin/*` backwards compatibility for `v0.1.12` agents upgrading up to `v0.1.14`).
- **Rebuild & Publish Fresh `v0.1.14` Multi-Platform Binaries & Installers (`scripts/build-agent-installers.sh`):**
  - Rebuild `logger-agent-linux-amd64`, `linux-arm64`, `windows-amd64.exe`, `darwin-amd64`, `darwin-arm64`, `darwin-universal`, plus `logger-agent-setup.exe`, `.pkg`, and `.dmg` stamped with `v0.1.14`.
  - Expose hosted binary versions & SHA-256 checksums in `GET /api/v1/endpoint/dashboard` so the UI confirms which binary version is actually staged on disk.
- **Verification:** Unit tests for `agent_upgrade` task dispatch, SHA-256 verification, and version comparison; verify live upgrade in Docker / endpoint test.

---

## Milestone 2 (`v1.14.1` / Agent `v0.1.15`) — PatchMon-Style Fleet Patch Management
**Goal:** Bring full PatchMon-grade remote patch visibility, dry-run validation, live streaming execution, abort, and scheduled maintenance policies into LogSeal's Endpoint Security console.

### Scope
- **Real Pending-Update Discovery on Agent (`agent/internal/collector/`):**
  - **Linux:** `apt` (`apt-get -s -o Debug::NoLocking=true upgrade` / `apt list --upgradable` + security origin detection), `dnf` / `yum` (`check-update` + `--security`), `zypper` (`list-updates` + security patches), `apk` (`version -l '<'`), `pacman` (`checkupdates`).
  - **Windows:** Windows Update COM (`IsInstalled=0`) + `winget upgrade` pending packages.
  - **macOS:** `softwareupdate -l` pending OS updates.
  - Persist `package_name`, `current_version`, `available_version`, `package_manager`, `is_security`, `severity`, `requires_reboot` into `endpoint_patches_current`.
- **Dry-Run Validation & 1-Click Approval (`patch_dry_run` + `patch_upgrade_all` / `patch_upgrade_security`):**
  - Non-destructive simulation (`apt-get -s`, `dnf --assumeno`, `zypper --dry-run`, Windows Update COM preview) showing packages to upgrade/install/remove and reboot requirement before applying.
  - 1-click **Approve & Apply** converts a validated dry-run into a live patch deployment with full `audit_logs`.
- **Live Patch Streaming & Mid-Flight Abort:**
  - Agent streams real-time stdout/stderr chunks during patch execution; server broadcasts to the analyst's WebSocket terminal drawer (`/api/v1/endpoint/tasks/stream?task_id=...`) with a working **Abort Task** signal (`task_cancel`).
- **Patch Schedules & Automation Policies:**
  - New `endpoint_patch_schedules` PostgreSQL table + background scheduler (e.g., Security-only daily 03:00, Full weekly Sunday 02:00, Patch Tuesday + N days, auto-reboot policy, per-tenant / per-group scope).
- **PatchMon-Style Fleet Patch UI (TR / EN):**
  - Per-host update summary table (`Security`, `Regular`, `Total`, `Pkg Manager`, `Reboot Required`, `Last Scan`), package selector modal, Dry-Run Preview modal, Live Streaming Log drawer with Abort button, and Maintenance Schedule editor.

---

## Milestone 3 (`v1.14.2` / Agent `v0.1.16`) — Outbound Agent Reverse Proxy Tunnel & Interactive Remote Shell
**Goal:** Establish a zero-inbound-port outbound WebSocket tunnel from every agent to LogSeal and deliver an audited in-browser Interactive Remote Shell (Linux, macOS, Windows).

### Scope
- **Unified Agent Reverse Tunnel Hub (`internal/tunnel/hub.go`, `agent/internal/tunnel/`):**
  - Outbound-only authenticated WebSocket tunnel (`/api/agent/v1/tunnel/connect?session_id=...`, `Authorization: Bearer <agent_token>`).
  - Supports both **Interactive Shell streams** and **Raw TCP port forwarding** (`127.0.0.1:3389`, `127.0.0.1:22`, etc.) over the same session broker with idle timeouts, session limits, and automatic cleanup.
  - Fast wake-up: agent polls or keeps a lightweight outbound control WebSocket (`/api/agent/v1/control`) so shell/RDP sessions connect in **< 1 second** (instead of waiting 30s for the next heartbeat!).
- **Interactive Remote Shell (`remote_shell`):**
  - Agent spawns PTY shell (`/bin/bash` or `/bin/sh` on Linux/macOS; PowerShell/cmd on Windows) with terminal resize (`cols`/`rows`) and clean signal teardown on disconnect.
  - Server exposes same-origin WebSocket `/api/v1/endpoint/remote/shell/ws?session_id=...` guarded by RBAC (`Super Administrator` / `Security Analyst`), tenant isolation, and `remote_access_sessions` PostgreSQL audit trail (who connected, target host, start/end time, byte count).
- **In-Browser Terminal UI (TR / EN):**
  - Offline-vendored `xterm.js` (zero CDN dependency) modal right from the Endpoint Agents table (**"Remote Shell"** button) with copy/paste, clear, reconnect, and disconnect controls.

---

## Milestone 4 (`v1.14.3` / Agent `v0.1.16`) — Remote RDP & SSH via Agent Proxy (Both Native `.rdp` TCP Proxy AND In-Browser HTML5 RDP via `guacd`)
**Goal:** Let analysts connect to Windows RDP (`3389`) and Linux/macOS SSH (`22`) through the outbound agent tunnel using **either** a 1-click native `.rdp` download OR directly inside the browser via Apache Guacamole `guacd`.

### Scope
- **Mode A — Native TCP Proxy + 1-Click `.rdp` Download (Pure Go):**
  - Analyst clicks **Connect RDP (Native)** -> server starts a short-lived, single-use TCP proxy listener bound to an ephemeral port (e.g., `20000–20500` or configurable range), locked to the analyst's source IP (`getClientIP`), and bridged straight into the agent's outbound WebSocket tunnel to `127.0.0.1:3389` (or `127.0.0.1:22` for SSH).
  - Returns a ready-to-launch `.rdp` file (`full address:s:<logseal-host>:<port>`, `prompt for credentials:i:1`) with auto-expiry (default 5 min idle / 60 min max) and full `audit_logs`.
- **Mode B — In-Browser HTML5 RDP & SSH via `guacd` Sidecar (`docker-compose.yml` + `internal/tunnel/guacamole.go`):**
  - Add `guacamole/guacd:latest` to `docker-compose.yml` on the internal Docker network only (never exposed externally).
  - Pure-Go Guacamole protocol WebSocket bridge (`/api/v1/endpoint/remote/rdp/ws?session_id=...`):
    `Browser Canvas (Guacamole client JS, offline vendored)` ↔ `LogSeal WS` ↔ `guacd:4822` ↔ `LogSeal local loopback tunnel endpoint` ↔ `Agent Outbound WS Tunnel` ↔ `Endpoint 127.0.0.1:3389`.
  - Still **zero inbound ports** on the managed endpoint and **zero extra ports** to expose on the LogSeal firewall!
  - In-browser toolbar: credentials prompt (never stored in plaintext), resolution/resize, clipboard sync, `Ctrl+Alt+Del`, fullscreen, and session disconnect + audit recording.
- **Security & RBAC:**
  - Strict `Super Administrator` / `Security Analyst` + `tenantScope` enforcement on all tunnel sessions.
  - Rate-limited session creation, automatic cleanup on disconnect, and full `remote_access_sessions` + `audit_logs` history view in the UI.
