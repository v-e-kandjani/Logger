// Valtrivo LogSeal — Dual-Mode Remote RDP & SSH (Native .rdp TCP Proxy + Zero-CDN HTML5 Guacamole Canvas)
(function () {
    'use strict';

    let launcherAgent = { id: '', hostname: '', osType: '' };
    let guacWS = null;
    let guacSessionId = '';
    let guacLayers = new Map();
    let guacStreams = new Map();
    let guacBuffer = '';
    let guacMouseMask = 0;
    let guacResMode = 'auto';      // 'auto' or 'WxH'
    let guacScaleMode = 'fit';     // 'fit' or 'native'
    let guacLastSentSize = { w: 0, h: 0 };
    let guacResizeTimer = null;
    let guacConnected = false;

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

    function encodeGuac(...elems) {
        return elems.map(el => {
            const s = String(el ?? '');
            return `${Array.from(s).length}.${s}`;
        }).join(',') + ';';
    }

    function sendGuac(...elems) {
        if (guacWS && guacWS.readyState === WebSocket.OPEN) {
            guacWS.send(encodeGuac(...elems));
        }
    }

    // --- Dual-Mode Launcher Modal ---
    async function openRemoteDesktopModal(agentId, hostname, osType) {
        launcherAgent = { id: agentId || '', hostname: hostname || '-', osType: (osType || '').toLowerCase() };
        const modal = document.getElementById('modal-remote-rdp-launcher');
        if (!modal) return;

        const hostEl = document.getElementById('rdp-launcher-host');
        if (hostEl) hostEl.textContent = `${launcherAgent.hostname}${osType ? ' (' + osType + ')' : ''}`;

        const protoSel = document.getElementById('rdp-html5-proto');
        if (protoSel) {
            protoSel.value = launcherAgent.osType.includes('win') ? 'rdp' : 'ssh';
        }
        const passEl = document.getElementById('rdp-html5-pass');
        if (passEl) passEl.value = '';

        const nativeResult = document.getElementById('rdp-native-result');
        if (nativeResult) nativeResult.style.display = 'none';
        const sshResult = document.getElementById('ssh-native-result');
        if (sshResult) sshResult.style.display = 'none';
        const reasonInput = document.getElementById('rdp-access-reason');
        if (reasonInput) reasonInput.value = '';

        switchRemoteDesktopTab('html5');
        modal.style.display = 'flex';
        if (typeof window.loadPAMCredentialsForLauncher === 'function') {
            window.loadPAMCredentialsForLauncher(agentId);
        }
        if (typeof window.applyPAMDefaultsToLauncher === 'function') {
            window.applyPAMDefaultsToLauncher();
        }

        // Probe server capabilities (guacd status & proxy port range)
        const badge = document.getElementById('rdp-guacd-status-badge');
        if (badge) {
            badge.className = 'badge badge-info';
            badge.textContent = 'Checking guacd...';
        }
        try {
            const res = await fetch('/api/v1/endpoint/remote/capabilities');
            const cap = await parseJSONResponse(res);
            if (!res.ok) throw new Error(cap.error || `HTTP ${res.status}`);
            if (badge) {
                if (cap.html5_rdp_available) {
                    badge.className = 'badge badge-success';
                    badge.textContent = `● guacd Online (${cap.guacd_addr})`;
                } else {
                    badge.className = 'badge badge-warning';
                    badge.textContent = `⚠ guacd Offline (${cap.guacd_addr})`;
                }
            }
        } catch (err) {
            if (badge) {
                badge.className = 'badge badge-danger';
                badge.textContent = `⚠ ${t('rdp_badge_rebuild_req', 'Backend Rebuild Required (v1.14.4)')}`;
            }
        }
    }

    function closeRemoteDesktopModal() {
        const modal = document.getElementById('modal-remote-rdp-launcher');
        if (modal) modal.style.display = 'none';
    }

    function switchRemoteDesktopTab(tab) {
        const tabs = ['html5', 'native-rdp', 'native-ssh'];
        tabs.forEach(name => {
            const pane = document.getElementById(`rdp-pane-${name}`);
            const btn = document.getElementById(`rdp-tab-${name}`);
            if (pane) pane.style.display = (name === tab) ? 'block' : 'none';
            if (btn) {
                btn.classList.toggle('btn-primary', name === tab);
                btn.classList.toggle('btn-outline', name !== tab);
            }
        });
    }

    // --- Mode A: Native RDP (.rdp file) & Native SSH Proxy ---
    async function startNativeRDPProxy() {
        const btn = document.getElementById('btn-start-native-rdp');
        const box = document.getElementById('rdp-native-result');
        const user = (document.getElementById('rdp-native-user')?.value || '').trim();
        const credentialId = document.getElementById('rdp-native-pam-select')?.value || '';
        if (btn) btn.disabled = true;
        try {
            const res = await fetch('/api/v1/endpoint/remote/rdp/native', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    agent_id: launcherAgent.id,
                    protocol: 'rdp',
                    target_port: 3389,
                    username: user,
                    credential_id: credentialId,
                    reason: (document.getElementById('rdp-access-reason')?.value || '').trim()
                })
            });
            const data = await parseJSONResponse(res);
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

            if (box) {
                box.style.display = 'block';
                box.innerHTML = `
                    <div style="font-weight: 700; color: #34d399; margin-bottom: 6px;">✓ ${escHtml(t('rdp_native_ready', 'IP-Locked Native RDP Proxy Ready'))}</div>
                    <div style="font-size: 12px; margin-bottom: 8px;">
                        <strong>${escHtml(t('rdp_proxy_endpoint', 'Proxy Endpoint'))}:</strong>
                        <code style="color: #38bdf8;">${escHtml(data.proxy_host)}:${escHtml(data.proxy_port)}</code>
                        &nbsp;·&nbsp;
                        <span style="color: var(--text-muted);">${escHtml(t('rdp_locked_to_ip', 'Locked to IP'))}: ${escHtml(data.allowed_ip || '-')}</span>
                    </div>
                    <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                        <a class="btn btn-sm btn-success" href="${escHtml(data.rdp_download_url)}" download style="font-weight: 700;">
                            <i class="fas fa-download"></i> ${escHtml(t('rdp_btn_download_file', 'Download .rdp File'))}
                        </a>
                        <button class="btn btn-sm btn-outline" onclick="navigator.clipboard?.writeText('${escHtml(data.proxy_host)}:${escHtml(data.proxy_port)}'); window.showToast?.('✓ Copied', 'success');">
                            ${escHtml(t('rdp_btn_copy_addr', 'Copy Host:Port'))}
                        </button>
                    </div>
                `;
            }
            // Trigger immediate download of the .rdp file
            const a = document.createElement('a');
            a.href = data.rdp_download_url;
            a.download = '';
            document.body.appendChild(a);
            a.click();
            a.remove();
            if (typeof window.showToast === 'function') {
                window.showToast('🖥️ ' + t('rdp_toast_native_ready', 'Native RDP proxy opened & .rdp file downloaded.'), 'success');
            }
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function startNativeSSHProxy() {
        const btn = document.getElementById('btn-start-native-ssh');
        const box = document.getElementById('ssh-native-result');
        const user = (document.getElementById('ssh-native-user')?.value || 'root').trim();
        const credentialId = document.getElementById('ssh-native-pam-select')?.value || '';
        if (btn) btn.disabled = true;
        try {
            const res = await fetch('/api/v1/endpoint/remote/rdp/native', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    agent_id: launcherAgent.id,
                    protocol: 'ssh',
                    target_port: 22,
                    username: user,
                    credential_id: credentialId,
                    reason: (document.getElementById('rdp-access-reason')?.value || '').trim()
                })
            });
            const data = await parseJSONResponse(res);
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

            if (box) {
                const cmd = data.ssh_command || `ssh -p ${data.proxy_port} ${user}@${data.proxy_host}`;
                box.style.display = 'block';
                box.innerHTML = `
                    <div style="font-weight: 700; color: #34d399; margin-bottom: 6px;">✓ ${escHtml(t('ssh_native_ready', 'IP-Locked Native SSH Proxy Ready'))}</div>
                    <pre style="background: #060913; border: 1px solid #1e293b; border-radius: 6px; padding: 10px; font-family: var(--font-mono); font-size: 12px; color: #38bdf8; margin: 0 0 8px 0;">${escHtml(cmd)}</pre>
                    <button class="btn btn-sm btn-primary" onclick="navigator.clipboard?.writeText('${escHtml(cmd).replace(/'/g, '&#39;')}'); window.showToast?.('✓ Copied', 'success');">
                        <i class="fas fa-copy"></i> ${escHtml(t('ssh_btn_copy_cmd', 'Copy SSH Command'))}
                    </button>
                `;
            }
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    // --- Mode B: In-Browser HTML5 RDP & SSH via Apache Guacamole guacd ---
    async function launchHTML5RemoteDesktop() {
        const btn = document.getElementById('btn-start-html5-rdp');
        const proto = document.getElementById('rdp-html5-proto')?.value || 'rdp';
        const credentialId = document.getElementById('rdp-html5-pam-select')?.value || '';
        const username = (document.getElementById('rdp-html5-user')?.value || '').trim();
        const password = document.getElementById('rdp-html5-pass')?.value || '';
        const domain = (document.getElementById('rdp-html5-domain')?.value || '').trim();
        const saveToPAM = !credentialId && !!document.getElementById('rdp-html5-save-pam')?.checked;
        const security = document.getElementById('rdp-html5-security')?.value || 'any';
        const resVal = document.getElementById('rdp-html5-res')?.value || 'auto';
        let width = 1280;
        let height = 800;
        if (resVal === 'auto') {
            // Estimate initial modal stage dimensions so session opens already fitted
            const estW = Math.floor((window.innerWidth * 0.94 - 16) / 2) * 2;
            const estH = Math.floor((window.innerHeight * 0.88 - 54) / 2) * 2;
            width = Math.max(800, Math.min(4096, estW || 1280));
            height = Math.max(600, Math.min(2160, estH || 800));
        } else {
            const [wStr, hStr] = resVal.split('x');
            width = clampEven(parseInt(wStr || '1280', 10), 640, 4096);
            height = clampEven(parseInt(hStr || '800', 10), 480, 2160);
        }

        if (btn) btn.disabled = true;
        try {
            // Optionally save newly entered credentials into Light PAM Vault bound to this endpoint
            let resolvedCredId = credentialId;
            if (saveToPAM && username && password) {
                const saveRes = await fetch('/api/v1/pam/credentials', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        name: `${launcherAgent.hostname} (${proto.toUpperCase()} - ${username})`,
                        protocol: proto,
                        username,
                        password,
                        domain,
                        agent_id: launcherAgent.id,
                        description: 'Saved automatically from Remote RDP/SSH launcher'
                    })
                });
                if (saveRes.ok) {
                    const savedCred = await saveRes.json();
                    if (savedCred && savedCred.id) resolvedCredId = savedCred.id;
                }
            }

            const res = await fetch('/api/v1/endpoint/remote/rdp/html5/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    agent_id: launcherAgent.id,
                    protocol: proto,
                    credential_id: resolvedCredId,
                    username: resolvedCredId ? '' : username,
                    password: resolvedCredId ? '' : password,
                    domain: resolvedCredId ? '' : domain,
                    security,
                    width,
                    height,
                    reason: (document.getElementById('rdp-access-reason')?.value || '').trim()
                })
            });
            const data = await parseJSONResponse(res);
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

            // Clear password field immediately from DOM
            const passEl = document.getElementById('rdp-html5-pass');
            if (passEl) passEl.value = '';

            closeRemoteDesktopModal();
            openHTML5ViewerModal(data.session_id, data.ws_path, launcherAgent.hostname, proto, width, height, resVal);
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    function getOrCreateLayer(idx) {
        if (guacLayers.has(idx)) return guacLayers.get(idx);
        const c = (idx === 0) ? document.getElementById('remote-html5-canvas') : document.createElement('canvas');
        if (!c) return null;
        if (idx !== 0) {
            c.width = 1280;
            c.height = 800;
        }
        const ctx = c.getContext('2d');
        const layer = { canvas: c, ctx, x: 0, y: 0 };
        guacLayers.set(idx, layer);
        return layer;
    }

    function setViewerStatus(cls, text) {
        const el = document.getElementById('remote-html5-status');
        if (el) {
            el.className = 'badge ' + cls;
            el.textContent = text;
        }
    }

    function clampEven(val, min, max) {
        const clamped = Math.max(min, Math.min(max, Math.floor(Number(val) || min)));
        return clamped - (clamped % 2);
    }

    function updateResolutionBadge(w, h) {
        const badge = document.getElementById('remote-html5-res-badge');
        if (badge && w > 0 && h > 0) {
            badge.textContent = `${w}×${h}`;
        }
    }

    function updateScaleButtonLabel() {
        const btn = document.getElementById('btn-remote-html5-scale');
        if (!btn) return;
        if (guacScaleMode === 'fit') {
            btn.textContent = t('rdp_scale_fit', 'Ölçek: Sığdır');
        } else {
            btn.textContent = t('rdp_scale_native', 'Ölçek: 1:1');
        }
    }

    function computeStageTargetSize() {
        const stage = document.getElementById('remote-html5-stage');
        const dialog = document.getElementById('remote-html5-dialog');
        if (!stage) return { w: 1280, h: 800 };
        const isFS = document.fullscreenElement === dialog || document.webkitFullscreenElement === dialog;
        const pad = isFS ? 0 : 12;
        const availW = Math.max(640, (stage.clientWidth || window.innerWidth) - pad);
        const availH = Math.max(480, (stage.clientHeight || (window.innerHeight - 60)) - pad);
        return {
            w: clampEven(availW, 640, 4096),
            h: clampEven(availH, 480, 2160)
        };
    }

    function applyHTML5CanvasScale() {
        const canvas = document.getElementById('remote-html5-canvas');
        const stage = document.getElementById('remote-html5-stage');
        const dialog = document.getElementById('remote-html5-dialog');
        if (!canvas || !stage) return;

        const cw = Math.max(1, canvas.width || 1280);
        const ch = Math.max(1, canvas.height || 800);

        if (guacScaleMode === 'native') {
            canvas.style.width = `${cw}px`;
            canvas.style.height = `${ch}px`;
            stage.style.alignItems = (ch > stage.clientHeight) ? 'flex-start' : 'center';
            stage.style.justifyContent = (cw > stage.clientWidth) ? 'flex-start' : 'center';
            return;
        }

        // Aspect-preserving Fit to Screen (exact mouse coordinate mapping preserved via getBoundingClientRect)
        const isFS = document.fullscreenElement === dialog || document.webkitFullscreenElement === dialog;
        const pad = isFS ? 0 : 12;
        const availW = Math.max(100, (stage.clientWidth || window.innerWidth) - pad);
        const availH = Math.max(100, (stage.clientHeight || (window.innerHeight - 60)) - pad);
        const scale = Math.min(availW / cw, availH / ch);
        canvas.style.width = `${Math.max(1, Math.floor(cw * scale))}px`;
        canvas.style.height = `${Math.max(1, Math.floor(ch * scale))}px`;
        stage.style.alignItems = 'center';
        stage.style.justifyContent = 'center';
    }

    function requestRemoteResize(targetW, targetH, force = false) {
        const w = clampEven(targetW, 640, 4096);
        const h = clampEven(targetH, 480, 2160);
        if (!guacWS || guacWS.readyState !== WebSocket.OPEN || !guacConnected) return false;
        if (!force && guacLastSentSize.w === w && guacLastSentSize.h === h) return false;
        guacLastSentSize = { w, h };
        // Guacamole client->server display resize instruction (triggers Windows RDPEDISP display-update / SSH PTY resize)
        sendGuac('size', w, h);
        return true;
    }

    function scheduleAutoResize(delayMs = 240, force = false) {
        if (guacResizeTimer) clearTimeout(guacResizeTimer);
        guacResizeTimer = setTimeout(() => {
            guacResizeTimer = null;
            applyHTML5CanvasScale();
            if (!guacConnected) return;
            if (guacResMode === 'auto' || force) {
                const { w, h } = computeStageTargetSize();
                requestRemoteResize(w, h, force);
            }
        }, delayMs);
    }

    function onHTML5ResolutionChange() {
        const sel = document.getElementById('remote-html5-res-select');
        if (!sel) return;
        const val = sel.value || 'auto';
        guacResMode = val;
        if (val === 'auto') {
            const { w, h } = computeStageTargetSize();
            requestRemoteResize(w, h, true);
            applyHTML5CanvasScale();
        } else {
            const [wStr, hStr] = val.split('x');
            const w = clampEven(parseInt(wStr || '1280', 10), 640, 4096);
            const h = clampEven(parseInt(hStr || '800', 10), 480, 2160);
            requestRemoteResize(w, h, true);
            applyHTML5CanvasScale();
        }
        const canvas = document.getElementById('remote-html5-canvas');
        if (canvas) canvas.focus();
    }

    function fitHTML5ResolutionNow() {
        const sel = document.getElementById('remote-html5-res-select');
        if (sel) sel.value = 'auto';
        guacResMode = 'auto';
        guacScaleMode = 'fit';
        updateScaleButtonLabel();
        const { w, h } = computeStageTargetSize();
        const sent = requestRemoteResize(w, h, true);
        applyHTML5CanvasScale();
        if (sent && typeof window.showToast === 'function') {
            window.showToast(`📐 ${t('rdp_toast_resized', 'Display resized to')} ${w}×${h}`, 'info');
        }
        const canvas = document.getElementById('remote-html5-canvas');
        if (canvas) canvas.focus();
    }

    function toggleHTML5ScaleMode() {
        guacScaleMode = (guacScaleMode === 'fit') ? 'native' : 'fit';
        updateScaleButtonLabel();
        applyHTML5CanvasScale();
        const canvas = document.getElementById('remote-html5-canvas');
        if (canvas) canvas.focus();
    }

    function openHTML5ViewerModal(sessionId, wsPath, hostname, proto, width, height, resMode = 'auto') {
        closeHTML5ViewerModal(false);
        const modal = document.getElementById('modal-remote-html5-viewer');
        const canvas = document.getElementById('remote-html5-canvas');
        if (!modal || !canvas) return;

        guacSessionId = sessionId;
        guacLayers = new Map();
        guacStreams = new Map();
        guacBuffer = '';
        guacMouseMask = 0;
        guacConnected = false;
        guacResMode = resMode || 'auto';
        guacScaleMode = 'fit';
        guacLastSentSize = { w: width || 1280, h: height || 800 };

        const resSel = document.getElementById('remote-html5-res-select');
        if (resSel) resSel.value = guacResMode;
        updateScaleButtonLabel();

        canvas.width = width || 1280;
        canvas.height = height || 800;
        updateResolutionBadge(canvas.width, canvas.height);
        const ctx = canvas.getContext('2d');
        ctx.fillStyle = '#070b14';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        guacLayers.set(0, { canvas, ctx, x: 0, y: 0 });

        const hostEl = document.getElementById('remote-html5-host');
        if (hostEl) hostEl.textContent = `${hostname} (${proto.toUpperCase()} HTML5)`;
        setViewerStatus('badge-info', t('remote_shell_connecting', 'Connecting...'));
        modal.style.display = 'flex';
        requestAnimationFrame(() => applyHTML5CanvasScale());

        const wsProto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
        const ws = new WebSocket(`${wsProto}${window.location.host}${wsPath}`);
        guacWS = ws;

        ws.onopen = () => {
            setViewerStatus('badge-info', t('rdp_html5_handshaking', 'Handshaking with guacd...'));
        };

        ws.onmessage = (evt) => {
            guacBuffer += String(evt.data || '');
            parseGuacBuffer();
        };

        ws.onerror = () => {
            setViewerStatus('badge-danger', t('remote_shell_error', 'Error'));
        };

        ws.onclose = () => {
            if (guacWS === ws) {
                guacWS = null;
                guacConnected = false;
                setViewerStatus('badge-secondary', t('remote_shell_closed', 'Closed'));
            }
        };
        canvas.focus();
    }

    function parseGuacBuffer() {
        let idx = 0;
        while (idx < guacBuffer.length) {
            let pos = idx;
            const elems = [];
            let complete = false;

            while (pos < guacBuffer.length) {
                const dot = guacBuffer.indexOf('.', pos);
                if (dot === -1) break;
                const len = parseInt(guacBuffer.slice(pos, dot), 10);
                if (isNaN(len) || len < 0) {
                    guacBuffer = '';
                    return;
                }
                const valStart = dot + 1;
                if (valStart + len >= guacBuffer.length) break;
                const val = guacBuffer.slice(valStart, valStart + len);
                elems.push(val);
                const sep = guacBuffer[valStart + len];
                pos = valStart + len + 1;
                if (sep === ';') {
                    complete = true;
                    break;
                } else if (sep !== ',') {
                    guacBuffer = '';
                    return;
                }
            }

            if (!complete) break;
            idx = pos;
            handleGuacInstruction(elems);
        }
        if (idx > 0) {
            guacBuffer = guacBuffer.slice(idx);
        }
    }

    function handleGuacInstruction(elems) {
        if (!elems || elems.length === 0) return;
        const op = elems[0];

        switch (op) {
            case 'ready':
                guacConnected = true;
                setViewerStatus('badge-success', t('remote_shell_connected', 'Connected'));
                if (guacResMode === 'auto') {
                    scheduleAutoResize(350, false);
                }
                break;

            case 'sync':
                // Acknowledge frame sync immediately so guacd streams smoothly
                if (elems[1]) sendGuac('sync', elems[1]);
                break;

            case 'size': {
                const layerIdx = parseInt(elems[1], 10);
                const w = parseInt(elems[2], 10);
                const h = parseInt(elems[3], 10);
                const layer = getOrCreateLayer(layerIdx);
                if (layer && w > 0 && h > 0) {
                    if (layer.canvas.width !== w || layer.canvas.height !== h) {
                        layer.canvas.width = w;
                        layer.canvas.height = h;
                    }
                    if (layerIdx === 0) {
                        updateResolutionBadge(w, h);
                        applyHTML5CanvasScale();
                    }
                }
                break;
            }

            case 'img': {
                // img, streamIndex, mask, layerIndex, mimetype, x, y
                const streamIdx = parseInt(elems[1], 10);
                const layerIdx = parseInt(elems[3], 10);
                const mime = elems[4] || 'image/png';
                const x = parseInt(elems[5], 10) || 0;
                const y = parseInt(elems[6], 10) || 0;
                guacStreams.set(streamIdx, { type: 'img', layerIdx, mime, x, y, chunks: [] });
                sendGuac('ack', streamIdx, 'OK', '0');
                break;
            }

            case 'clipboard': {
                const streamIdx = parseInt(elems[1], 10);
                guacStreams.set(streamIdx, { type: 'clipboard', chunks: [] });
                sendGuac('ack', streamIdx, 'OK', '0');
                break;
            }

            case 'blob': {
                const streamIdx = parseInt(elems[1], 10);
                const st = guacStreams.get(streamIdx);
                if (st && elems[2]) {
                    st.chunks.push(elems[2]);
                    sendGuac('ack', streamIdx, 'OK', '0');
                }
                break;
            }

            case 'end': {
                const streamIdx = parseInt(elems[1], 10);
                const st = guacStreams.get(streamIdx);
                guacStreams.delete(streamIdx);
                if (!st) break;
                const b64 = st.chunks.join('');
                if (st.type === 'img' && b64) {
                    const layer = getOrCreateLayer(st.layerIdx);
                    if (layer) {
                        const img = new Image();
                        img.onload = () => {
                            layer.ctx.drawImage(img, st.x, st.y);
                        };
                        img.src = `data:${st.mime};base64,${b64}`;
                    }
                } else if (st.type === 'clipboard' && b64 && navigator.clipboard) {
                    try {
                        const decoded = atob(b64);
                        navigator.clipboard.writeText(decoded).catch(() => {});
                    } catch (_) {}
                }
                break;
            }

            case 'png': {
                // Legacy png, mask, layer, x, y, base64
                const layer = getOrCreateLayer(parseInt(elems[2], 10));
                const x = parseInt(elems[3], 10) || 0;
                const y = parseInt(elems[4], 10) || 0;
                if (layer && elems[5]) {
                    const img = new Image();
                    img.onload = () => layer.ctx.drawImage(img, x, y);
                    img.src = `data:image/png;base64,${elems[5]}`;
                }
                break;
            }

            case 'rect': {
                const layer = getOrCreateLayer(parseInt(elems[1], 10));
                if (layer) {
                    layer.ctx.beginPath();
                    layer.ctx.rect(parseInt(elems[2], 10), parseInt(elems[3], 10), parseInt(elems[4], 10), parseInt(elems[5], 10));
                }
                break;
            }

            case 'cfill': {
                const layer = getOrCreateLayer(parseInt(elems[2], 10));
                if (layer) {
                    const r = parseInt(elems[3], 10) || 0;
                    const g = parseInt(elems[4], 10) || 0;
                    const b = parseInt(elems[5], 10) || 0;
                    const a = (parseInt(elems[6], 10) || 255) / 255;
                    layer.ctx.fillStyle = `rgba(${r},${g},${b},${a})`;
                    layer.ctx.fill();
                }
                break;
            }

            case 'copy': {
                const src = getOrCreateLayer(parseInt(elems[1], 10));
                const dst = getOrCreateLayer(parseInt(elems[7], 10));
                if (src && dst) {
                    const sx = parseInt(elems[2], 10), sy = parseInt(elems[3], 10);
                    const sw = parseInt(elems[4], 10), sh = parseInt(elems[5], 10);
                    const dx = parseInt(elems[8], 10), dy = parseInt(elems[9], 10);
                    if (sw > 0 && sh > 0) {
                        dst.ctx.drawImage(src.canvas, sx, sy, sw, sh, dx, dy, sw, sh);
                    }
                }
                break;
            }

            case 'dispose': {
                const layerIdx = parseInt(elems[1], 10);
                if (layerIdx !== 0) guacLayers.delete(layerIdx);
                break;
            }

            case 'error':
                setViewerStatus('badge-danger', elems[1] || t('remote_shell_error', 'Error'));
                if (typeof window.showToast === 'function') {
                    window.showToast(`RDP Error: ${elems[1] || 'Connection failed'}`, 'error');
                }
                break;
        }
    }

    // --- Mouse & Keyboard (X11 Keysym) Forwarding ---
    function canvasCoords(e) {
        const canvas = document.getElementById('remote-html5-canvas');
        if (!canvas) return { x: 0, y: 0 };
        const rect = canvas.getBoundingClientRect();
        const scaleX = canvas.width / Math.max(1, rect.width);
        const scaleY = canvas.height / Math.max(1, rect.height);
        return {
            x: Math.max(0, Math.min(canvas.width, Math.round((e.clientX - rect.left) * scaleX))),
            y: Math.max(0, Math.min(canvas.height, Math.round((e.clientY - rect.top) * scaleY)))
        };
    }

    function mapKeyToKeysym(e) {
        const special = {
            Backspace: 0xFF08, Tab: 0xFF09, Enter: 0xFF0D, Escape: 0xFF1B,
            Delete: 0xFFFF, Home: 0xFF50, ArrowLeft: 0xFF51, ArrowUp: 0xFF52,
            ArrowRight: 0xFF53, ArrowDown: 0xFF54, PageUp: 0xFF55, PageDown: 0xFF56,
            End: 0xFF57, Insert: 0xFF63,
            F1: 0xFFBE, F2: 0xFFBF, F3: 0xFFC0, F4: 0xFFC1, F5: 0xFFC2, F6: 0xFFC3,
            F7: 0xFFC4, F8: 0xFFC5, F9: 0xFFC6, F10: 0xFFC7, F11: 0xFFC8, F12: 0xFFC9,
            Shift: 0xFFE1, Control: 0xFFE3, Alt: 0xFFE9, Meta: 0xFFEB, CapsLock: 0xFFE5
        };
        if (special[e.key]) return special[e.key];
        if (e.key && e.key.length === 1) {
            const cp = e.key.codePointAt(0);
            if (cp >= 0x20 && cp <= 0xFF) return cp;
            return 0x01000000 | cp;
        }
        return 0;
    }

    function sendHTML5CtrlAltDel() {
        sendGuac('key', 0xFFE3, 1); // Ctrl down
        sendGuac('key', 0xFFE9, 1); // Alt down
        sendGuac('key', 0xFFFF, 1); // Del down
        setTimeout(() => {
            sendGuac('key', 0xFFFF, 0);
            sendGuac('key', 0xFFE9, 0);
            sendGuac('key', 0xFFE3, 0);
        }, 80);
    }

    function toggleHTML5Fullscreen() {
        const dialog = document.getElementById('remote-html5-dialog');
        if (!dialog) return;
        const isFS = document.fullscreenElement === dialog || document.webkitFullscreenElement === dialog;
        if (!isFS) {
            const req = dialog.requestFullscreen || dialog.webkitRequestFullscreen;
            if (req) req.call(dialog)?.catch?.(() => {});
        } else {
            const exit = document.exitFullscreen || document.webkitExitFullscreen;
            if (exit) exit.call(document)?.catch?.(() => {});
        }
    }

    function handleFullscreenChange() {
        const dialog = document.getElementById('remote-html5-dialog');
        const fsBtn = document.getElementById('btn-remote-html5-fs');
        const isFS = !!dialog && (document.fullscreenElement === dialog || document.webkitFullscreenElement === dialog);
        if (fsBtn) {
            fsBtn.textContent = isFS ? '⤢' : '⛶';
            fsBtn.title = isFS ? t('rdp_exit_fullscreen', 'Exit Fullscreen') : t('rdp_fullscreen', 'Fullscreen');
        }
        const modal = document.getElementById('modal-remote-html5-viewer');
        if (!modal || modal.style.display === 'none') return;

        // Immediately visually fit to fullscreen/modal stage, then trigger RDP display-update resize
        requestAnimationFrame(() => applyHTML5CanvasScale());
        if (isFS) {
            // Entering fullscreen: automatically adapt remote desktop resolution to monitor size when in auto mode,
            // or if user hasn't locked a custom preset
            scheduleAutoResize(220, guacResMode === 'auto');
        } else if (guacResMode === 'auto') {
            // Exiting fullscreen: restore remote desktop resolution to fit modal stage cleanly
            scheduleAutoResize(220, false);
        }
        const canvas = document.getElementById('remote-html5-canvas');
        if (canvas) canvas.focus();
    }

    function closeHTML5ViewerModal(hide = true) {
        if (guacResizeTimer) {
            clearTimeout(guacResizeTimer);
            guacResizeTimer = null;
        }
        guacConnected = false;
        const dialog = document.getElementById('remote-html5-dialog');
        if (hide && dialog && (document.fullscreenElement === dialog || document.webkitFullscreenElement === dialog)) {
            document.exitFullscreen?.().catch(() => {});
        }
        if (guacWS) {
            try {
                sendGuac('disconnect');
                guacWS.close();
            } catch (_) {}
            guacWS = null;
        }
        guacSessionId = '';
        if (hide) {
            const modal = document.getElementById('modal-remote-html5-viewer');
            if (modal) modal.style.display = 'none';
        }
    }

    window.addEventListener('DOMContentLoaded', () => {
        const canvas = document.getElementById('remote-html5-canvas');
        if (!canvas) return;

        canvas.addEventListener('contextmenu', e => e.preventDefault());
        canvas.addEventListener('mousemove', e => {
            if (!guacWS) return;
            const { x, y } = canvasCoords(e);
            sendGuac('mouse', x, y, guacMouseMask);
        });
        canvas.addEventListener('mousedown', e => {
            if (!guacWS) return;
            e.preventDefault();
            canvas.focus();
            const bit = e.button === 0 ? 1 : (e.button === 1 ? 2 : (e.button === 2 ? 4 : 0));
            guacMouseMask |= bit;
            const { x, y } = canvasCoords(e);
            sendGuac('mouse', x, y, guacMouseMask);
        });
        canvas.addEventListener('mouseup', e => {
            if (!guacWS) return;
            e.preventDefault();
            const bit = e.button === 0 ? 1 : (e.button === 1 ? 2 : (e.button === 2 ? 4 : 0));
            guacMouseMask &= ~bit;
            const { x, y } = canvasCoords(e);
            sendGuac('mouse', x, y, guacMouseMask);
        });
        canvas.addEventListener('wheel', e => {
            if (!guacWS) return;
            e.preventDefault();
            const { x, y } = canvasCoords(e);
            const bit = e.deltaY < 0 ? 8 : 16;
            sendGuac('mouse', x, y, guacMouseMask | bit);
            sendGuac('mouse', x, y, guacMouseMask);
        }, { passive: false });

        canvas.addEventListener('keydown', e => {
            if (!guacWS) return;
            const ks = mapKeyToKeysym(e);
            if (ks) {
                e.preventDefault();
                sendGuac('key', ks, 1);
            }
        });
        canvas.addEventListener('keyup', e => {
            if (!guacWS) return;
            const ks = mapKeyToKeysym(e);
            if (ks) {
                e.preventDefault();
                sendGuac('key', ks, 0);
            }
        });

        document.addEventListener('fullscreenchange', handleFullscreenChange);
        document.addEventListener('webkitfullscreenchange', handleFullscreenChange);
        window.addEventListener('resize', () => {
            const modal = document.getElementById('modal-remote-html5-viewer');
            if (!modal || modal.style.display === 'none') return;
            applyHTML5CanvasScale();
            if (guacResMode === 'auto') {
                scheduleAutoResize(260, false);
            }
        });
    });

    window.openRemoteDesktopModal = openRemoteDesktopModal;
    window.closeRemoteDesktopModal = closeRemoteDesktopModal;
    window.switchRemoteDesktopTab = switchRemoteDesktopTab;
    window.startNativeRDPProxy = startNativeRDPProxy;
    window.startNativeSSHProxy = startNativeSSHProxy;
    window.launchHTML5RemoteDesktop = launchHTML5RemoteDesktop;
    window.onHTML5ResolutionChange = onHTML5ResolutionChange;
    window.fitHTML5ResolutionNow = fitHTML5ResolutionNow;
    window.toggleHTML5ScaleMode = toggleHTML5ScaleMode;
    window.sendHTML5CtrlAltDel = sendHTML5CtrlAltDel;
    window.toggleHTML5Fullscreen = toggleHTML5Fullscreen;
    window.closeHTML5ViewerModal = closeHTML5ViewerModal;
})();
