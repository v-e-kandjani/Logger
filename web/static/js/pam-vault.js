// Valtrivo LogSeal — Light PAM Encrypted Credential Vault (AES-256-GCM, Zero-Exposure RDP/SSH Injection)
(function () {
    'use strict';

    let pamCredentialsCache = [];
    let pamAgentsCache = [];
    let pamGroupsCache = [];
    let pamTargetsCache = [];
    let pamOnlineTunnels = new Set();
    let pamPolicyCache = null;
    let revealTimer = null;
    window.currentRemotePAMSection = 'pam-sec-targets';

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

    function getTenant() {
        return (typeof currentTenantContext !== 'undefined' && currentTenantContext) ||
            localStorage.getItem('active_tenant_slug') || 'default';
    }

    async function loadPAMVault() {
        const tbody = document.getElementById('ep-pam-tbody');
        if (!tbody) return;

        try {
            const tenant = getTenant();
            const search = document.getElementById('ep-pam-search')?.value || '';
            const proto = document.getElementById('ep-pam-proto-filter')?.value || '';
            const url = `/api/v1/pam/credentials?tenant=${encodeURIComponent(tenant)}&protocol=${encodeURIComponent(proto)}&search=${encodeURIComponent(search)}`;
            const res = await fetch(url);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const creds = data.credentials || [];
            pamCredentialsCache = creds;

            // Update KPI cards
            const totalEl = document.getElementById('pam-stat-total');
            const rdpEl = document.getElementById('pam-stat-rdp');
            const sshEl = document.getElementById('pam-stat-ssh');
            const usesEl = document.getElementById('pam-stat-uses');
            if (totalEl) totalEl.textContent = creds.length.toLocaleString();
            if (rdpEl) rdpEl.textContent = creds.filter(c => c.protocol === 'rdp' || c.protocol === 'both').length.toLocaleString();
            if (sshEl) sshEl.textContent = creds.filter(c => c.protocol === 'ssh' || c.protocol === 'both').length.toLocaleString();
            if (usesEl) usesEl.textContent = creds.reduce((sum, c) => sum + (c.use_count || 0), 0).toLocaleString();

            if (creds.length === 0) {
                tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="color: var(--text-muted); padding: 26px;">${escHtml(t('pam_empty', 'No credentials saved in the PAM Vault yet.'))}</td></tr>`;
                return;
            }

            tbody.innerHTML = creds.map(c => {
                const protoBadge = c.protocol === 'rdp'
                    ? `<span class="badge badge-info">🖥️ RDP</span>`
                    : (c.protocol === 'ssh'
                        ? `<span class="badge badge-success">🔐 SSH</span>`
                        : `<span class="badge" style="background: rgba(167,139,250,0.18); color: #c084fc;">🔑 ${escHtml((c.protocol || 'both').toUpperCase())}</span>`);

                const userDisplay = c.domain ? `${c.domain}\\${c.username}` : c.username;
                let scopeBadge = `<span class="badge badge-secondary">${escHtml(t('pam_scope_shared', 'Shared (Tenant)'))}</span>`;
                if (c.agent_id && c.agent_hostname) {
                    scopeBadge = `<span class="badge badge-info">💻 ${escHtml(c.agent_hostname)}</span>`;
                } else if (c.group_id && c.group_name) {
                    scopeBadge = `<span class="badge badge-warning">👥 ${escHtml(c.group_name)}</span>`;
                }

                const secretBadges = [
                    c.has_password ? `<span class="badge badge-success" style="font-size: 10px;">🔒 Pass</span>` : '',
                    c.has_private_key ? `<span class="badge badge-info" style="font-size: 10px; margin-left: 4px;">🗝️ Key</span>` : ''
                ].join('');

                const lastUsed = (c.last_used_at && typeof window.formatDateTime === 'function')
                    ? window.formatDateTime(c.last_used_at)
                    : (c.last_used_at || '-');
                const safeId = escHtml(c.id);
                const safeName = escHtml(c.name).replace(/'/g, '&#39;');

                return `
                    <tr>
                        <td>
                            <div style="font-weight: 600;">${escHtml(c.name)}</div>
                            <div style="font-size: 11px; color: var(--text-muted);">${escHtml(c.description || '')}</div>
                        </td>
                        <td>${protoBadge}</td>
                        <td>
                            <div style="font-family: var(--font-mono); font-size: 12px; color: var(--accent);">${escHtml(userDisplay)}</div>
                            <div style="margin-top: 2px;">${secretBadges}</div>
                        </td>
                        <td>${scopeBadge}</td>
                        <td style="font-family: var(--font-mono); font-size: 12px;">${c.use_count || 0}</td>
                        <td style="font-size: 11.5px; color: var(--text-muted);">${escHtml(lastUsed)}</td>
                        <td style="text-align: right; white-space: nowrap;">
                            <button class="btn btn-sm btn-outline" style="font-size: 11px; padding: 3px 8px; color: #38bdf8; border-color: rgba(56,189,248,0.4);" onclick="revealPAMCredential('${safeId}')" title="${escHtml(t('pam_btn_reveal_tip', 'Audit-logged Reveal & Copy'))}">
                                👁️ ${escHtml(t('pam_btn_reveal', 'Reveal'))}
                            </button>
                            <button class="btn btn-sm btn-outline" style="font-size: 11px; padding: 3px 8px; margin-left: 4px;" onclick="openPAMCredentialModal('${safeId}')">
                                ✏️ ${escHtml(t('btn_edit', 'Edit'))}
                            </button>
                            <button class="btn btn-sm btn-danger" style="font-size: 11px; padding: 3px 8px; margin-left: 4px;" onclick="deletePAMCredential('${safeId}', '${safeName}')">
                                <i class="fas fa-trash"></i>
                            </button>
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="color: var(--danger); padding: 20px;">${escHtml(err.message)}</td></tr>`;
        }
    }

    async function ensureTargetsLoaded() {
        const tenant = getTenant();
        const [aRes, gRes] = await Promise.all([
            fetch(`/api/v1/endpoint/agents?tenant=${encodeURIComponent(tenant)}&limit=200`),
            fetch(`/api/v1/endpoint/groups?tenant=${encodeURIComponent(tenant)}`)
        ]);
        pamAgentsCache = aRes.ok ? ((await aRes.json()).agents || []) : [];
        pamGroupsCache = gRes.ok ? ((await gRes.json()).groups || []) : [];
    }

    async function openPAMCredentialModal(credId = '') {
        const modal = document.getElementById('modal-pam-credential');
        if (!modal) return;
        await ensureTargetsLoaded();

        const agentSel = document.getElementById('pam-form-agent');
        const groupSel = document.getElementById('pam-form-group');
        if (agentSel) {
            agentSel.innerHTML = `<option value="">-- ${escHtml(t('pam_opt_none', 'None'))} --</option>` +
                pamAgentsCache.map(a => `<option value="${escHtml(a.id)}">${escHtml(a.hostname || a.ip_address)} (${escHtml(a.ip_address || '')})</option>`).join('');
        }
        if (groupSel) {
            groupSel.innerHTML = `<option value="">-- ${escHtml(t('pam_opt_none', 'None'))} --</option>` +
                pamGroupsCache.map(g => `<option value="${escHtml(g.id)}">👥 ${escHtml(g.name)} (${g.agent_count || 0})</option>`).join('');
        }

        const existing = credId ? pamCredentialsCache.find(c => c.id === credId) : null;
        document.getElementById('pam-form-id').value = existing ? existing.id : '';
        document.getElementById('pam-form-name').value = existing ? existing.name : '';
        document.getElementById('pam-form-proto').value = existing ? existing.protocol : 'rdp';
        document.getElementById('pam-form-user').value = existing ? existing.username : '';
        document.getElementById('pam-form-domain').value = existing ? (existing.domain || '') : '';
        document.getElementById('pam-form-pass').value = '';
        document.getElementById('pam-form-pass').type = 'password';
        document.getElementById('pam-form-pass').placeholder = existing
            ? t('pam_ph_keep_pass', 'Leave blank to keep existing encrypted password')
            : '••••••••••••';
        document.getElementById('pam-form-privkey').value = '';
        document.getElementById('pam-form-desc').value = existing ? (existing.description || '') : '';

        let scope = 'shared';
        if (existing && existing.agent_id) {
            scope = 'agent';
            if (agentSel) agentSel.value = existing.agent_id;
        } else if (existing && existing.group_id) {
            scope = 'group';
            if (groupSel) groupSel.value = existing.group_id;
        }
        const scopeSel = document.getElementById('pam-form-scope');
        if (scopeSel) scopeSel.value = scope;
        onPAMScopeChange();

        const titleEl = document.getElementById('pam-modal-title');
        if (titleEl) {
            titleEl.textContent = existing
                ? t('pam_modal_edit_title', '🔑 Edit Vault Credential')
                : t('pam_modal_new_title', '🔑 Add Encrypted Credential (Light PAM)');
        }
        modal.style.display = 'flex';
    }

    function closePAMCredentialModal() {
        const modal = document.getElementById('modal-pam-credential');
        if (modal) modal.style.display = 'none';
    }

    function onPAMScopeChange() {
        const scope = document.getElementById('pam-form-scope')?.value || 'shared';
        const agWrap = document.getElementById('pam-form-agent-wrap');
        const grWrap = document.getElementById('pam-form-group-wrap');
        if (agWrap) agWrap.style.display = scope === 'agent' ? 'block' : 'none';
        if (grWrap) grWrap.style.display = scope === 'group' ? 'block' : 'none';
    }

    function generateStrongPAMPassword() {
        const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+=';
        const arr = new Uint32Array(20);
        window.crypto.getRandomValues(arr);
        let pass = '';
        for (let i = 0; i < arr.length; i++) {
            pass += chars[arr[i] % chars.length];
        }
        const el = document.getElementById('pam-form-pass');
        if (el) {
            el.value = pass;
            el.type = 'text';
        }
    }

    function togglePAMPassVisibility() {
        const el = document.getElementById('pam-form-pass');
        if (el) el.type = (el.type === 'password') ? 'text' : 'password';
    }

    async function savePAMCredential() {
        const id = document.getElementById('pam-form-id')?.value || '';
        const name = (document.getElementById('pam-form-name')?.value || '').trim();
        const username = (document.getElementById('pam-form-user')?.value || '').trim();
        if (!name || !username) {
            if (typeof window.showToast === 'function') window.showToast(t('pam_err_required', 'Name and username are required.'), 'warning');
            return;
        }
        const scope = document.getElementById('pam-form-scope')?.value || 'shared';
        const payload = {
            name,
            protocol: document.getElementById('pam-form-proto')?.value || 'rdp',
            username,
            domain: (document.getElementById('pam-form-domain')?.value || '').trim(),
            description: (document.getElementById('pam-form-desc')?.value || '').trim(),
            agent_id: scope === 'agent' ? (document.getElementById('pam-form-agent')?.value || '') : '',
            group_id: scope === 'group' ? (document.getElementById('pam-form-group')?.value || '') : ''
        };
        const passVal = document.getElementById('pam-form-pass')?.value || '';
        const keyVal = document.getElementById('pam-form-privkey')?.value || '';
        if (!id || passVal !== '') payload.password = passVal;
        if (!id || keyVal !== '') payload.private_key = keyVal;

        try {
            const url = id ? `/api/v1/pam/credentials/${encodeURIComponent(id)}` : '/api/v1/pam/credentials';
            const res = await fetch(url, {
                method: id ? 'PUT' : 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            closePAMCredentialModal();
            if (typeof window.showToast === 'function') window.showToast('🔐 ' + t('pam_toast_saved', 'Credential encrypted (AES-256-GCM) and saved.'), 'success');
            loadPAMVault();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function revealPAMCredential(credId) {
        try {
            let reason = '';
            if (pamPolicyCache && pamPolicyCache.require_reason) {
                const isEn = window.i18n && window.i18n.currentLang === 'en';
                reason = prompt(isEn
                    ? 'Break-Glass PAM Policy: Enter ticket ID or reason to reveal this password:'
                    : 'Break-Glass PAM Politikası: Bu parolayı görüntülemek için talep no veya gerekçe girin:') || '';
                if (!reason.trim()) return;
            }
            const res = await fetch('/api/v1/pam/credentials/reveal', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: credId, reason: reason.trim() })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

            if (data.password && navigator.clipboard) {
                navigator.clipboard.writeText(data.password).catch(() => {});
            }

            const modal = document.getElementById('modal-pam-reveal');
            if (!modal) {
                if (typeof window.showToast === 'function') window.showToast('✓ Password copied (audit logged)', 'success');
                return;
            }
            document.getElementById('pam-reveal-title').textContent = `🔓 ${data.name || 'Credential'}`;
            document.getElementById('pam-reveal-user').value = data.domain ? `${data.domain}\\${data.username}` : (data.username || '');
            document.getElementById('pam-reveal-pass').value = data.password || '';
            modal.style.display = 'flex';

            if (revealTimer) clearTimeout(revealTimer);
            revealTimer = setTimeout(() => closePAMRevealModal(), 20000);
            loadPAMVault();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    function closePAMRevealModal() {
        if (revealTimer) {
            clearTimeout(revealTimer);
            revealTimer = null;
        }
        const passEl = document.getElementById('pam-reveal-pass');
        if (passEl) passEl.value = '';
        const modal = document.getElementById('modal-pam-reveal');
        if (modal) modal.style.display = 'none';
    }

    async function deletePAMCredential(credId, name) {
        const isEn = window.i18n && window.i18n.currentLang === 'en';
        if (!confirm(isEn ? `Delete saved credential "${name}" from the PAM Vault?` : `"${name}" kimlik bilgisi PAM Kasasından silinsin mi?`)) return;
        try {
            const res = await fetch(`/api/v1/pam/credentials/${encodeURIComponent(credId)}`, { method: 'DELETE' });
            if (!res.ok) throw new Error('Delete failed');
            loadPAMVault();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    // --- Seamless Integration with Remote RDP & SSH Launcher ---
    let launcherPAMCache = [];

    async function loadPAMCredentialsForLauncher(agentId) {
        const tenant = getTenant();
        const selects = ['rdp-html5-pam-select', 'rdp-native-pam-select', 'ssh-native-pam-select'];
        try {
            const res = await fetch(`/api/v1/pam/credentials?tenant=${encodeURIComponent(tenant)}&agent_id=${encodeURIComponent(agentId || '')}`);
            if (!res.ok) return;
            const data = await res.json();
            launcherPAMCache = data.credentials || [];

            const noneLabel = `-- ${t('pam_launcher_manual', 'Enter credentials manually')} --`;
            selects.forEach(selId => {
                const el = document.getElementById(selId);
                if (!el) return;
                const wantProto = selId.startsWith('ssh') ? 'ssh' : '';
                const filtered = launcherPAMCache.filter(c => !wantProto || c.protocol === 'ssh' || c.protocol === 'both');
                el.innerHTML = `<option value="">${escHtml(noneLabel)}</option>` +
                    filtered.map(c => {
                        const scopeTag = c.agent_id ? '★ Host' : (c.group_id ? '👥 Group' : 'Shared');
                        const userLbl = c.domain ? `${c.domain}\\${c.username}` : c.username;
                        return `<option value="${escHtml(c.id)}">🔑 ${escHtml(c.name)} (${escHtml(userLbl)}) [${scopeTag}]</option>`;
                    }).join('');
            });
            onLauncherPAMSelectChange('html5');
        } catch (_) {}
    }

    function onLauncherPAMSelectChange(mode) {
        if (mode === 'html5') {
            const selId = document.getElementById('rdp-html5-pam-select')?.value || '';
            const cred = launcherPAMCache.find(c => c.id === selId);
            const userEl = document.getElementById('rdp-html5-user');
            const passEl = document.getElementById('rdp-html5-pass');
            const domEl = document.getElementById('rdp-html5-domain');
            const saveWrap = document.getElementById('rdp-html5-save-pam-wrap');
            if (cred) {
                if (userEl) { userEl.value = cred.username || ''; userEl.disabled = true; }
                if (domEl) { domEl.value = cred.domain || ''; domEl.disabled = true; }
                if (passEl) { passEl.value = ''; passEl.disabled = true; passEl.placeholder = t('pam_ph_injected', '🔒 Encrypted in PAM Vault (Server-Side Inject)'); }
                if (saveWrap) saveWrap.style.display = 'none';
            } else {
                if (userEl) userEl.disabled = false;
                if (domEl) domEl.disabled = false;
                if (passEl) { passEl.disabled = false; passEl.placeholder = '••••••••'; }
                if (saveWrap) saveWrap.style.display = 'inline-flex';
            }
        } else if (mode === 'native-rdp') {
            const selId = document.getElementById('rdp-native-pam-select')?.value || '';
            const cred = launcherPAMCache.find(c => c.id === selId);
            const userEl = document.getElementById('rdp-native-user');
            const copyBtn = document.getElementById('btn-rdp-native-pam-copy');
            if (cred && userEl) userEl.value = cred.domain ? `${cred.domain}\\${cred.username}` : cred.username;
            if (copyBtn) copyBtn.style.display = cred ? 'inline-flex' : 'none';
        } else if (mode === 'native-ssh') {
            const selId = document.getElementById('ssh-native-pam-select')?.value || '';
            const cred = launcherPAMCache.find(c => c.id === selId);
            const userEl = document.getElementById('ssh-native-user');
            const copyBtn = document.getElementById('btn-ssh-native-pam-copy');
            if (cred && userEl) userEl.value = cred.username;
            if (copyBtn) copyBtn.style.display = cred ? 'inline-flex' : 'none';
        }
    }

    async function copyPAMPasswordFromLauncher(selectId) {
        const credId = document.getElementById(selectId)?.value || '';
        if (!credId) return;
        try {
            let reason = (document.getElementById('rdp-access-reason')?.value || '').trim();
            if (pamPolicyCache && pamPolicyCache.require_reason && !reason) {
                const isEn = window.i18n && window.i18n.currentLang === 'en';
                reason = prompt(isEn
                    ? 'Break-Glass PAM Policy: Enter ticket ID or reason to copy password:'
                    : 'Break-Glass PAM Politikası: Parolayı kopyalamak için talep no veya gerekçe girin:') || '';
                if (!reason.trim()) return;
            }
            const res = await fetch('/api/v1/pam/credentials/reveal', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: credId, reason: reason.trim() })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (data.password && navigator.clipboard) {
                await navigator.clipboard.writeText(data.password);
                if (typeof window.showToast === 'function') window.showToast('🔑 ' + t('pam_toast_copied', 'Password copied to clipboard (audit logged).'), 'success');
            }
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    // --- Dedicated Remote Access & PAM Menu Sub-Navigation & Views ---
    function switchRemotePAMSubSection(targetId) {
        if (!targetId) targetId = window.currentRemotePAMSection || 'pam-sec-targets';
        window.currentRemotePAMSection = targetId;

        document.querySelectorAll('#pane-remote-pam .pam-section').forEach(sec => {
            sec.style.display = (sec.id === targetId) ? 'block' : 'none';
            sec.classList.toggle('active', sec.id === targetId);
        });
        document.querySelectorAll('.pam-nav-btn').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-pam-target') === targetId);
        });
        document.querySelectorAll('#nav-submenu-remote-pam .nav-subitem').forEach(sub => {
            sub.classList.toggle('active', sub.getAttribute('data-pam-target') === targetId);
        });

        refreshActiveRemotePAMSection();
    }

    function refreshActiveRemotePAMSection() {
        const sec = window.currentRemotePAMSection || 'pam-sec-targets';
        if (sec === 'pam-sec-targets') loadPAMTargets();
        else if (sec === 'pam-sec-vault') loadPAMVault();
        else if (sec === 'pam-sec-sessions') loadPAMSessions();
        else if (sec === 'pam-sec-settings') loadPAMSettings();
    }

    async function loadPAMTargets() {
        const tbody = document.getElementById('pam-targets-tbody');
        if (!tbody) return;
        const tenant = getTenant();
        try {
            const [aRes, sRes, cRes, pRes] = await Promise.all([
                fetch(`/api/v1/endpoint/agents?tenant=${encodeURIComponent(tenant)}&limit=200`),
                fetch(`/api/v1/endpoint/remote/sessions?tenant=${encodeURIComponent(tenant)}`),
                fetch(`/api/v1/pam/credentials?tenant=${encodeURIComponent(tenant)}`),
                fetch(`/api/v1/pam/settings?tenant=${encodeURIComponent(tenant)}`)
            ]);
            const aData = aRes.ok ? await aRes.json() : {};
            const sData = sRes.ok ? await sRes.json() : {};
            const cData = cRes.ok ? await cRes.json() : {};
            const pData = pRes.ok ? await pRes.json() : {};

            pamTargetsCache = aData.agents || [];
            pamCredentialsCache = cData.credentials || [];
            pamOnlineTunnels = new Set(sData.online_agent_uuids || []);
            if (pData.settings) pamPolicyCache = pData.settings;

            const activeSessions = (sData.sessions || []).filter(s => s.status === 'active' || s.status === 'pending').length;
            const totalEl = document.getElementById('pam-targets-stat-total');
            const tunEl = document.getElementById('pam-targets-stat-tunnels');
            const sessEl = document.getElementById('pam-targets-stat-sessions');
            const guacEl = document.getElementById('pam-targets-stat-guacd');
            const guacAddrEl = document.getElementById('pam-targets-stat-guacd-addr');
            if (totalEl) totalEl.textContent = pamTargetsCache.length.toLocaleString();
            if (tunEl) tunEl.textContent = pamOnlineTunnels.size.toLocaleString();
            if (sessEl) sessEl.textContent = activeSessions.toLocaleString();
            if (pData.diagnostics) {
                if (guacEl) {
                    guacEl.textContent = pData.diagnostics.guacd_available ? '● Online' : '⚠ Offline';
                    guacEl.style.color = pData.diagnostics.guacd_available ? '#34d399' : '#f59e0b';
                }
                if (guacAddrEl) guacAddrEl.textContent = pData.diagnostics.guacd_addr || 'guacd:4822';
            }
            renderPAMTargetsTable();
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="5" class="text-center" style="color: var(--danger); padding: 20px;">${escHtml(err.message)}</td></tr>`;
        }
    }

    function renderPAMTargetsTable() {
        const tbody = document.getElementById('pam-targets-tbody');
        if (!tbody) return;
        const q = (document.getElementById('pam-targets-search')?.value || '').trim().toLowerCase();
        const filtered = pamTargetsCache.filter(a => {
            if (!q) return true;
            return (a.hostname || '').toLowerCase().includes(q) ||
                (a.ip_address || '').toLowerCase().includes(q) ||
                (a.os_type || '').toLowerCase().includes(q) ||
                (a.os_version || '').toLowerCase().includes(q);
        });
        if (filtered.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" class="text-center" style="color: var(--text-muted); padding: 24px;">${escHtml(t('pam_targets_empty', 'No manageable targets found.'))}</td></tr>`;
            return;
        }

        tbody.innerHTML = filtered.map(a => {
            const onlineTunnel = pamOnlineTunnels.has(a.agent_uuid);
            const tunnelBadge = onlineTunnel
                ? `<span class="badge badge-success">⚡ ${escHtml(t('pam_tunnel_ready', 'Tunnel Ready'))}</span>`
                : `<span class="badge badge-secondary">${escHtml(t('pam_tunnel_standby', 'Standby'))}</span>`;
            const matchingCreds = pamCredentialsCache.filter(c =>
                c.agent_id === a.id ||
                (c.group_id && a.group_id && c.group_id === a.group_id) ||
                (!c.agent_id && !c.group_id)
            );
            const safeId = escHtml(a.id);
            const safeHost = escHtml(a.hostname || a.ip_address || '-').replace(/'/g, '&#39;');
            const safeOS = escHtml(a.os_type || '').replace(/'/g, '&#39;');
            return `
                <tr>
                    <td>
                        <div style="font-weight: 600;">${escHtml(a.hostname || '-')}</div>
                        <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">${escHtml(a.ip_address || '-')}</div>
                    </td>
                    <td>${escHtml(a.os_version || a.os_type || '-')}</td>
                    <td>${tunnelBadge}</td>
                    <td>
                        <span class="badge ${matchingCreds.length ? 'badge-info' : 'badge-secondary'}">🔑 ${matchingCreds.length}</span>
                    </td>
                    <td style="text-align: right; white-space: nowrap;">
                        <button class="btn btn-sm btn-primary" style="font-size: 11.5px; padding: 4px 10px;" onclick="openRemoteDesktopModal('${safeId}', '${safeHost}', '${safeOS}')">
                            🖥️ RDP / SSH
                        </button>
                        <button class="btn btn-sm btn-outline" style="font-size: 11.5px; padding: 4px 10px; margin-left: 6px; color: #38bdf8; border-color: rgba(56,189,248,0.45);" onclick="openRemoteShellModal('${safeId}', '${safeHost}', '${safeOS}')">
                            &gt;_ ${escHtml(t('ep_op_shell', 'Shell'))}
                        </button>
                    </td>
                </tr>
            `;
        }).join('');
    }

    function fmtBytesShort(b) {
        const n = Number(b || 0);
        if (n < 1024) return `${n} B`;
        if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
        return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    }

    async function loadPAMSessions() {
        const tbody = document.getElementById('pam-sessions-tbody');
        if (!tbody) return;
        const tenant = getTenant();
        try {
            const res = await fetch(`/api/v1/endpoint/remote/sessions?tenant=${encodeURIComponent(tenant)}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const sessions = data.sessions || [];
            if (sessions.length === 0) {
                tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="color: var(--text-muted); padding: 24px;">${escHtml(t('pam_sessions_empty', 'No remote access sessions recorded yet.'))}</td></tr>`;
                return;
            }
            tbody.innerHTML = sessions.map(s => {
                const isLive = s.status === 'active' || s.status === 'pending';
                const statusBadge = s.status === 'active'
                    ? `<span class="badge badge-success">● Active</span>`
                    : (s.status === 'pending'
                        ? `<span class="badge badge-info">● Pending</span>`
                        : (s.status === 'terminated'
                            ? `<span class="badge badge-warning">Terminated</span>`
                            : (s.status === 'failed'
                                ? `<span class="badge badge-danger">Failed</span>`
                                : `<span class="badge badge-secondary">Closed</span>`)));
                const started = (s.started_at && typeof window.formatDateTime === 'function')
                    ? window.formatDateTime(s.started_at)
                    : (s.started_at || '-');
                const safeId = escHtml(s.id);
                return `
                    <tr>
                        <td><strong>${escHtml(s.hostname || '-')}</strong></td>
                        <td><span class="badge badge-info">${escHtml((s.protocol || '-').toUpperCase())}</span></td>
                        <td>
                            <div>${escHtml(s.started_by || '-')}</div>
                            <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">${escHtml(s.source_ip || '-')}</div>
                        </td>
                        <td>${statusBadge}</td>
                        <td style="font-family: var(--font-mono); font-size: 11.5px;">↑ ${fmtBytesShort(s.bytes_tx)} / ↓ ${fmtBytesShort(s.bytes_rx)}</td>
                        <td style="font-size: 11.5px; color: var(--text-muted);">${escHtml(started)}</td>
                        <td style="text-align: right;">
                            ${isLive ? `<button class="btn btn-sm btn-danger" style="font-size: 11px; padding: 3px 8px;" onclick="terminatePAMSession('${safeId}')">${escHtml(t('remote_btn_terminate', 'Terminate'))}</button>` : '<span style="color: var(--text-muted); font-size: 11px;">-</span>'}
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="color: var(--danger); padding: 20px;">${escHtml(err.message)}</td></tr>`;
        }
    }

    async function terminatePAMSession(sessionId) {
        try {
            const res = await fetch('/api/v1/endpoint/remote/sessions/terminate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ session_id: sessionId })
            });
            if (!res.ok) throw new Error('Terminate failed');
            if (typeof window.showToast === 'function') window.showToast('🛑 ' + t('remote_toast_terminated', 'Remote session terminated.'), 'info');
            loadPAMSessions();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function loadPAMSettings() {
        const tenant = getTenant();
        try {
            const res = await fetch(`/api/v1/pam/settings?tenant=${encodeURIComponent(tenant)}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const s = data.settings || {};
            const d = data.diagnostics || {};
            pamPolicyCache = s;

            const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
            const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = !!v; };

            setVal('pam-cfg-default-res', s.default_resolution || 'auto');
            setVal('pam-cfg-default-sec', s.default_rdp_security || 'any');
            setVal('pam-cfg-idle-min', s.idle_timeout_minutes || 30);
            setVal('pam-cfg-max-sessions', s.max_concurrent_sessions || 20);
            setVal('pam-cfg-allowed-ports', s.allowed_ports || '22,3389,5900,5985,5986');
            setChk('pam-cfg-enable-clipboard', s.enable_clipboard !== false);
            setChk('pam-cfg-allow-reveal', s.allow_credential_reveal !== false);
            setChk('pam-cfg-require-reason', !!s.require_reason);
            setChk('pam-cfg-ip-lock', s.native_proxy_ip_lock !== false);

            const gVal = document.getElementById('pam-diag-guacd-val');
            if (gVal) {
                gVal.innerHTML = d.guacd_available
                    ? `<span style="color:#34d399;">● Online</span> <span style="color:var(--text-muted); font-weight:400;">(${escHtml(d.guacd_addr || '')})</span>`
                    : `<span style="color:#f59e0b;">⚠ Offline</span> <span style="color:var(--text-muted); font-weight:400;">(${escHtml(d.guacd_addr || '')})</span>`;
            }
            const pVal = document.getElementById('pam-diag-proxy-val');
            if (pVal && d.proxy_port_min) pVal.textContent = `${d.proxy_port_min} – ${d.proxy_port_max}`;
            const vVal = document.getElementById('pam-diag-vault-val');
            if (vVal) vVal.textContent = `${d.vault_cipher || 'AES-256-GCM'} (${d.vault_key_source || 'keyfile'})`;
            const uVal = document.getElementById('pam-diag-updated-val');
            if (uVal) {
                const ts = (s.updated_at && typeof window.formatDateTime === 'function') ? window.formatDateTime(s.updated_at) : (s.updated_at || '-');
                uVal.textContent = s.updated_by ? `${s.updated_by} · ${ts}` : '-';
            }
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function savePAMSettings() {
        const btn = document.getElementById('btn-save-pam-settings');
        if (btn) btn.disabled = true;
        try {
            const payload = {
                default_resolution: document.getElementById('pam-cfg-default-res')?.value || 'auto',
                default_rdp_security: document.getElementById('pam-cfg-default-sec')?.value || 'any',
                idle_timeout_minutes: parseInt(document.getElementById('pam-cfg-idle-min')?.value || '30', 10),
                max_concurrent_sessions: parseInt(document.getElementById('pam-cfg-max-sessions')?.value || '20', 10),
                allowed_ports: (document.getElementById('pam-cfg-allowed-ports')?.value || '22,3389,5900,5985,5986').trim(),
                enable_clipboard: !!document.getElementById('pam-cfg-enable-clipboard')?.checked,
                allow_credential_reveal: !!document.getElementById('pam-cfg-allow-reveal')?.checked,
                require_reason: !!document.getElementById('pam-cfg-require-reason')?.checked,
                native_proxy_ip_lock: !!document.getElementById('pam-cfg-ip-lock')?.checked
            };
            const res = await fetch('/api/v1/pam/settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (data.settings) pamPolicyCache = data.settings;
            if (typeof window.showToast === 'function') window.showToast('✓ ' + t('pam_toast_settings_saved', 'Remote Connection & PAM settings saved.'), 'success');
            loadPAMSettings();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function applyPAMDefaultsToLauncher() {
        try {
            const tenant = getTenant();
            const res = await fetch(`/api/v1/pam/settings?tenant=${encodeURIComponent(tenant)}`);
            if (!res.ok) return;
            const data = await res.json();
            const s = data.settings;
            if (!s) return;
            pamPolicyCache = s;

            const resSel = document.getElementById('rdp-html5-res');
            if (resSel && s.default_resolution) resSel.value = s.default_resolution;
            const secSel = document.getElementById('rdp-html5-security');
            if (secSel && s.default_rdp_security) secSel.value = s.default_rdp_security;
            const reqBadge = document.getElementById('rdp-reason-required-badge');
            if (reqBadge) reqBadge.style.display = s.require_reason ? 'inline-block' : 'none';
        } catch (_) {}
    }

    window.switchRemotePAMSubSection = switchRemotePAMSubSection;
    window.refreshActiveRemotePAMSection = refreshActiveRemotePAMSection;
    window.loadPAMTargets = loadPAMTargets;
    window.renderPAMTargetsTable = renderPAMTargetsTable;
    window.loadPAMSessions = loadPAMSessions;
    window.terminatePAMSession = terminatePAMSession;
    window.loadPAMSettings = loadPAMSettings;
    window.savePAMSettings = savePAMSettings;
    window.applyPAMDefaultsToLauncher = applyPAMDefaultsToLauncher;
    window.loadPAMVault = loadPAMVault;
    window.openPAMCredentialModal = openPAMCredentialModal;
    window.closePAMCredentialModal = closePAMCredentialModal;
    window.onPAMScopeChange = onPAMScopeChange;
    window.generateStrongPAMPassword = generateStrongPAMPassword;
    window.togglePAMPassVisibility = togglePAMPassVisibility;
    window.savePAMCredential = savePAMCredential;
    window.revealPAMCredential = revealPAMCredential;
    window.closePAMRevealModal = closePAMRevealModal;
    window.deletePAMCredential = deletePAMCredential;
    window.loadPAMCredentialsForLauncher = loadPAMCredentialsForLauncher;
    window.onLauncherPAMSelectChange = onLauncherPAMSelectChange;
    window.copyPAMPasswordFromLauncher = copyPAMPasswordFromLauncher;
})();
