// Valtrivo LogSeal — Light PAM Encrypted Credential Vault (AES-256-GCM, Zero-Exposure RDP/SSH Injection)
(function () {
    'use strict';

    let pamCredentialsCache = [];
    let pamAgentsCache = [];
    let pamGroupsCache = [];
    let revealTimer = null;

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
            const res = await fetch('/api/v1/pam/credentials/reveal', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: credId })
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
            const res = await fetch('/api/v1/pam/credentials/reveal', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: credId })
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
