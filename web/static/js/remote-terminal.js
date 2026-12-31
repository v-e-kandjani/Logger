// Valtrivo LogSeal — Zero-CDN Interactive Remote Shell & Session Audit Manager (Milestone 3)
(function () {
    'use strict';

    let shellWS = null;
    let shellState = {
        sessionId: '',
        agentId: '',
        hostname: '',
        osType: '',
        connected: false,
        rawText: ''
    };

    const ANSI_COLORS = {
        30: '#475569', 31: '#f87171', 32: '#4ade80', 33: '#facc15',
        34: '#60a5fa', 35: '#c084fc', 36: '#22d3ee', 37: '#e2e8f0',
        90: '#64748b', 91: '#fca5a5', 92: '#86efac', 93: '#fde047',
        94: '#93c5fd', 95: '#d8b4fe', 96: '#67e8f9', 97: '#ffffff'
    };

    function t(key, fallback) {
        if (window.i18n && typeof window.i18n.t === 'function') {
            const v = window.i18n.t(key);
            if (v && v !== key) return v;
        }
        return fallback || key;
    }

    function escHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    async function parseJSONResponse(res) {
        const text = await res.text();
        const trimmed = (text || '').trim();
        if (trimmed.startsWith('<')) {
            throw new Error(t(
                'rdp_err_backend_html',
                'Backend API returned HTML instead of JSON. Please rebuild and restart Docker on the server (sudo git pull origin main && sudo docker compose build syslog-app && sudo docker compose up -d).'
            ));
        }
        try {
            return trimmed ? JSON.parse(trimmed) : {};
        } catch (_) {
            throw new Error(trimmed || `HTTP ${res.status}`);
        }
    }

    function renderAnsiToHtml(raw) {
        // Strip OSC sequences (e.g., terminal title updates) and bracketed paste toggles
        let cleaned = raw
            .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
            .replace(/\x1b\[\?[0-9;]*[hl]/g, '')
            .replace(/\r\n/g, '\n');

        // Process clear-screen (\x1b[2J) by keeping content after the last clear
        const clearIdx = cleaned.lastIndexOf('\x1b[2J');
        if (clearIdx >= 0) {
            cleaned = cleaned.slice(clearIdx + 4);
        }

        // Convert simple SGR color sequences (\x1b[...m) to safe colored spans; strip other CSI cursor moves
        const parts = cleaned.split(/(\x1b\[[0-9;]*[A-Za-z])/g);
        let html = '';
        let openSpan = false;
        let curColor = '';
        let bold = false;

        for (let i = 0; i < parts.length; i++) {
            const seg = parts[i];
            if (!seg) continue;
            if (seg.startsWith('\x1b[')) {
                const codeEnd = seg[seg.length - 1];
                if (codeEnd === 'm') {
                    const nums = seg.slice(2, -1).split(';').map(n => parseInt(n || '0', 10));
                    for (const n of nums) {
                        if (n === 0) {
                            curColor = '';
                            bold = false;
                        } else if (n === 1) {
                            bold = true;
                        } else if (ANSI_COLORS[n]) {
                            curColor = ANSI_COLORS[n];
                        }
                    }
                    if (openSpan) {
                        html += '</span>';
                        openSpan = false;
                    }
                    if (curColor || bold) {
                        const style = (curColor ? `color:${curColor};` : '') + (bold ? 'font-weight:700;' : '');
                        html += `<span style="${style}">`;
                        openSpan = true;
                    }
                }
                continue;
            }
            html += escHtml(seg);
        }
        if (openSpan) html += '</span>';
        return html;
    }

    function appendShellText(chunk) {
        if (!chunk) return;
        shellState.rawText += chunk;
        // Keep bounded 256 KB scrollback in browser DOM
        if (shellState.rawText.length > 262144) {
            shellState.rawText = shellState.rawText.slice(shellState.rawText.length - 200000);
        }
        const screen = document.getElementById('remote-shell-screen');
        if (screen) {
            screen.innerHTML = renderAnsiToHtml(shellState.rawText);
            screen.scrollTop = screen.scrollHeight;
        }
    }

    function sendShellFrame(frame) {
        if (shellWS && shellWS.readyState === WebSocket.OPEN) {
            shellWS.send(JSON.stringify(frame));
        }
    }

    function computeGridSize() {
        const screen = document.getElementById('remote-shell-screen');
        if (!screen) return { cols: 120, rows: 32 };
        const cols = Math.max(60, Math.min(240, Math.floor((screen.clientWidth - 28) / 7.8)));
        const rows = Math.max(18, Math.min(80, Math.floor((screen.clientHeight - 24) / 18)));
        return { cols, rows };
    }

    function setStatus(badgeClass, text) {
        const el = document.getElementById('remote-shell-status');
        if (el) {
            el.className = 'badge ' + badgeClass;
            el.textContent = text;
        }
    }

    async function openRemoteShellModal(agentId, hostname, osType) {
        closeRemoteShellModal(false);
        const modal = document.getElementById('modal-remote-shell');
        const screen = document.getElementById('remote-shell-screen');
        if (!modal || !screen) return;

        shellState = {
            sessionId: '',
            agentId: agentId || '',
            hostname: hostname || '-',
            osType: osType || '',
            connected: false,
            rawText: ''
        };

        const hostEl = document.getElementById('remote-shell-host');
        const sessEl = document.getElementById('remote-shell-session-id');
        if (hostEl) hostEl.textContent = `${shellState.hostname}${osType ? ' (' + osType + ')' : ''}`;
        if (sessEl) sessEl.textContent = '';
        screen.innerHTML = '';
        modal.style.display = 'flex';

        setStatus('badge-info', t('remote_shell_connecting', 'Connecting...'));
        appendShellText(`[LogSeal] ${t('remote_shell_opening', 'Requesting outbound reverse proxy tunnel from agent')} ${shellState.hostname}...\n`);

        const { cols, rows } = computeGridSize();

        try {
            const res = await fetch('/api/v1/endpoint/remote/shell/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ agent_id: agentId, cols, rows })
            });
            const data = await parseJSONResponse(res);
            if (!res.ok) {
                throw new Error(data.error || `HTTP ${res.status}`);
            }

            shellState.sessionId = data.session_id;
            if (sessEl) sessEl.textContent = `Session: ${data.session_id}`;
            if (data.dispatched_via === 'task_fallback') {
                appendShellText(`[LogSeal] ${t('remote_shell_fallback_wait', 'Control WS offline — queued via heartbeat fallback (waiting up to 30s)...')}\n`);
            }

            const proto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
            const wsUrl = `${proto}${window.location.host}${data.ws_path}`;
            const ws = new WebSocket(wsUrl);
            shellWS = ws;

            ws.onopen = () => {
                shellState.connected = true;
                setStatus('badge-success', t('remote_shell_connected', 'Connected'));
                appendShellText(`[LogSeal] ${t('remote_shell_ready', 'Interactive PTY tunnel established (Zero Inbound Ports).')}\n`);
                sendShellFrame({ type: 'resize', cols, rows });
                screen.focus();
            };

            ws.onmessage = (evt) => {
                try {
                    const frame = JSON.parse(evt.data);
                    if (frame.type === 'output' && frame.data) {
                        appendShellText(frame.data);
                    } else if (frame.type === 'error' && frame.error) {
                        appendShellText(`\x1b[31m\n[Error] ${frame.error}\x1b[0m\n`);
                        setStatus('badge-danger', t('remote_shell_error', 'Error'));
                    } else if (frame.type === 'exit') {
                        appendShellText(`\x1b[33m${frame.data || '\n[Session closed]'}\x1b[0m\n`);
                        setStatus('badge-secondary', t('remote_shell_closed', 'Closed'));
                        shellState.connected = false;
                    }
                } catch (_) {
                    appendShellText(String(evt.data || ''));
                }
            };

            ws.onerror = () => {
                setStatus('badge-danger', t('remote_shell_error', 'Error'));
            };

            ws.onclose = () => {
                if (shellWS === ws) {
                    shellWS = null;
                    shellState.connected = false;
                    setStatus('badge-secondary', t('remote_shell_closed', 'Closed'));
                }
            };
        } catch (err) {
            setStatus('badge-danger', t('remote_shell_error', 'Error'));
            appendShellText(`\x1b[31m[LogSeal] Failed: ${err.message}\x1b[0m\n`);
            if (typeof window.showToast === 'function') {
                window.showToast(err.message, 'error');
            }
        }
    }

    function handleShellKeyDown(e) {
        if (!shellWS || shellWS.readyState !== WebSocket.OPEN) return;
        // Let Ctrl+V / Cmd+V trigger native paste handler
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') return;
        // Let Ctrl+C copy when user has text selected; otherwise send SIGINT (\x03)
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c') {
            const sel = window.getSelection ? window.getSelection().toString() : '';
            if (sel) return;
        }

        let seq = '';
        if (e.ctrlKey && !e.altKey && !e.metaKey && e.key.length === 1) {
            const code = e.key.toUpperCase().charCodeAt(0);
            if (code >= 64 && code <= 95) {
                seq = String.fromCharCode(code - 64);
            }
        } else if (e.key === 'Enter') {
            seq = '\r';
        } else if (e.key === 'Backspace') {
            seq = '\x7f';
        } else if (e.key === 'Tab') {
            seq = '\t';
        } else if (e.key === 'Escape') {
            seq = '\x1b';
        } else if (e.key === 'ArrowUp') {
            seq = '\x1b[A';
        } else if (e.key === 'ArrowDown') {
            seq = '\x1b[B';
        } else if (e.key === 'ArrowRight') {
            seq = '\x1b[C';
        } else if (e.key === 'ArrowLeft') {
            seq = '\x1b[D';
        } else if (e.key === 'Home') {
            seq = '\x1b[H';
        } else if (e.key === 'End') {
            seq = '\x1b[F';
        } else if (e.key === 'Delete') {
            seq = '\x1b[3~';
        } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
            seq = e.key;
        }

        if (seq) {
            e.preventDefault();
            sendShellFrame({ type: 'input', data: seq });
        }
    }

    function handleShellPaste(e) {
        if (!shellWS || shellWS.readyState !== WebSocket.OPEN) return;
        const text = (e.clipboardData || window.clipboardData)?.getData('text');
        if (text) {
            e.preventDefault();
            sendShellFrame({ type: 'input', data: text });
        }
    }

    function sendRemoteShellCommandLine() {
        const input = document.getElementById('remote-shell-cmd-input');
        if (!input) return;
        const val = input.value;
        sendShellFrame({ type: 'input', data: val + '\r' });
        input.value = '';
    }

    function sendRemoteShellCtrlC() {
        sendShellFrame({ type: 'input', data: '\x03' });
    }

    function clearRemoteShellScreen() {
        shellState.rawText = '';
        const screen = document.getElementById('remote-shell-screen');
        if (screen) screen.innerHTML = '';
    }

    function copyRemoteShellOutput() {
        const screen = document.getElementById('remote-shell-screen');
        if (!screen) return;
        const txt = screen.innerText || '';
        if (navigator.clipboard && txt) {
            navigator.clipboard.writeText(txt).then(() => {
                if (typeof window.showToast === 'function') {
                    window.showToast('✓ ' + t('remote_shell_copied', 'Terminal output copied.'), 'success');
                }
            }).catch(() => {});
        }
    }

    function toggleRemoteShellFullscreen() {
        const box = document.getElementById('remote-shell-dialog');
        if (!box) return;
        box.classList.toggle('shell-fullscreen');
        if (box.classList.contains('shell-fullscreen')) {
            box.style.maxWidth = '99vw';
            box.style.width = '99vw';
            box.style.height = '95vh';
            box.style.maxHeight = '95vh';
        } else {
            box.style.maxWidth = '1020px';
            box.style.width = '95%';
            box.style.height = '';
            box.style.maxHeight = '88vh';
        }
        const { cols, rows } = computeGridSize();
        sendShellFrame({ type: 'resize', cols, rows });
    }

    function reconnectRemoteShell() {
        if (shellState.agentId) {
            openRemoteShellModal(shellState.agentId, shellState.hostname, shellState.osType);
        }
    }

    function closeRemoteShellModal(hide = true) {
        if (shellWS) {
            try {
                if (shellWS.readyState === WebSocket.OPEN) {
                    shellWS.send(JSON.stringify({ type: 'exit' }));
                }
                shellWS.close();
            } catch (_) {}
            shellWS = null;
        }
        shellState.connected = false;
        if (hide) {
            const modal = document.getElementById('modal-remote-shell');
            if (modal) modal.style.display = 'none';
        }
    }

    // --- Audited Remote Access Sessions Modal ---
    function openRemoteSessionsModal() {
        const modal = document.getElementById('modal-remote-sessions');
        if (!modal) return;
        modal.style.display = 'flex';
        loadRemoteSessions();
    }

    function closeRemoteSessionsModal() {
        const modal = document.getElementById('modal-remote-sessions');
        if (modal) modal.style.display = 'none';
    }

    async function loadRemoteSessions() {
        const tbody = document.getElementById('ep-remote-sessions-tbody');
        if (!tbody) return;
        try {
            const tenant = (typeof currentTenantContext !== 'undefined' && currentTenantContext) || localStorage.getItem('active_tenant_slug') || 'default';
            const res = await fetch(`/api/v1/endpoint/remote/sessions?tenant=${encodeURIComponent(tenant)}`);
            const data = await parseJSONResponse(res);
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            const sessions = data.sessions || [];
            if (sessions.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" class="text-center" style="color: var(--text-muted); padding: 20px;">${escHtml(t('remote_sessions_empty', 'No remote access sessions recorded yet.'))}</td></tr>`;
                return;
            }
            tbody.innerHTML = sessions.map(s => {
                let stBadge = `<span class="badge" style="background: rgba(148,163,184,0.2);">${escHtml(s.status)}</span>`;
                if (s.status === 'active') stBadge = `<span class="badge badge-success">● ${escHtml(t('lbl_active', 'Active'))}</span>`;
                else if (s.status === 'pending') stBadge = `<span class="badge badge-warning">⏳ Pending</span>`;
                else if (s.status === 'failed') stBadge = `<span class="badge badge-danger">✕ Failed</span>`;
                else if (s.status === 'terminated') stBadge = `<span class="badge badge-danger">🛑 Terminated</span>`;

                const fmtBytes = (b) => {
                    if (!b) return '0 B';
                    if (b < 1024) return `${b} B`;
                    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
                    return `${(b / 1048576).toFixed(2)} MB`;
                };
                const started = (typeof window.formatDateTime === 'function' && s.started_at) ? window.formatDateTime(s.started_at) : (s.started_at || '-');
                const action = (s.status === 'active' || s.status === 'pending')
                    ? `<button class="btn btn-sm btn-danger" style="font-size: 11px; padding: 2px 8px;" onclick="terminateRemoteSession('${escHtml(s.id)}')">${escHtml(t('remote_btn_terminate', 'Terminate'))}</button>`
                    : `<span style="font-size: 11px; color: var(--text-muted);">-</span>`;

                return `
                    <tr>
                        <td style="font-weight: 600;">${escHtml(s.hostname || '-')}</td>
                        <td><span class="badge badge-info" style="font-family: var(--font-mono);">${escHtml((s.protocol || 'shell').toUpperCase())}</span></td>
                        <td>${escHtml(s.started_by || '-')}</td>
                        <td style="font-family: var(--font-mono); font-size: 11.5px;">${escHtml(s.source_ip || '-')}</td>
                        <td>${stBadge}</td>
                        <td style="font-family: var(--font-mono); font-size: 11px;">↑ ${fmtBytes(s.bytes_tx)} / ↓ ${fmtBytes(s.bytes_rx)}</td>
                        <td style="font-size: 11.5px; color: var(--text-muted);">${escHtml(started)}</td>
                        <td style="text-align: right;">${action}</td>
                    </tr>
                `;
            }).join('');
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="8" class="text-center" style="color: var(--danger); padding: 18px;">${escHtml(err.message)}</td></tr>`;
        }
    }

    async function terminateRemoteSession(sessionId) {
        try {
            const res = await fetch('/api/v1/endpoint/remote/sessions/terminate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ session_id: sessionId })
            });
            if (!res.ok) throw new Error('Terminate failed');
            if (shellState.sessionId === sessionId) {
                closeRemoteShellModal(false);
            }
            if (typeof window.showToast === 'function') {
                window.showToast('🛑 ' + t('remote_toast_terminated', 'Remote session terminated.'), 'warning');
            }
            loadRemoteSessions();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    window.addEventListener('DOMContentLoaded', () => {
        const screen = document.getElementById('remote-shell-screen');
        if (screen) {
            screen.addEventListener('keydown', handleShellKeyDown);
            screen.addEventListener('paste', handleShellPaste);
        }
        window.addEventListener('resize', () => {
            if (shellWS && shellWS.readyState === WebSocket.OPEN) {
                const { cols, rows } = computeGridSize();
                sendShellFrame({ type: 'resize', cols, rows });
            }
        });
    });

    window.openRemoteShellModal = openRemoteShellModal;
    window.closeRemoteShellModal = closeRemoteShellModal;
    window.sendRemoteShellCommandLine = sendRemoteShellCommandLine;
    window.sendRemoteShellCtrlC = sendRemoteShellCtrlC;
    window.clearRemoteShellScreen = clearRemoteShellScreen;
    window.copyRemoteShellOutput = copyRemoteShellOutput;
    window.toggleRemoteShellFullscreen = toggleRemoteShellFullscreen;
    window.reconnectRemoteShell = reconnectRemoteShell;
    window.openRemoteSessionsModal = openRemoteSessionsModal;
    window.closeRemoteSessionsModal = closeRemoteSessionsModal;
    window.loadRemoteSessions = loadRemoteSessions;
    window.terminateRemoteSession = terminateRemoteSession;
})();
