// Valtrivo LogSeal — FIM & USB/DLP Policy & Endpoint Groups Manager (TR/EN, Zero-CDN)
(function () {
    'use strict';

    let activeModule = 'fim'; // 'fim' | 'dlp'
    let cachedPolicies = [];
    let cachedGroups = [];
    let cachedAgents = [];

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

    function splitLines(val) {
        return String(val || '')
            .split(/[\n,]+/)
            .map(s => s.trim())
            .filter(Boolean);
    }

    function getTenant() {
        return (typeof currentTenantContext !== 'undefined' && currentTenantContext) ||
            localStorage.getItem('active_tenant_slug') || 'default';
    }

    async function fetchAllContext() {
        const tenant = getTenant();
        const [polRes, grpRes, agtRes] = await Promise.all([
            fetch(`/api/v1/endpoint/policies?tenant=${encodeURIComponent(tenant)}`),
            fetch(`/api/v1/endpoint/groups?tenant=${encodeURIComponent(tenant)}`),
            fetch(`/api/v1/endpoint/agents?tenant=${encodeURIComponent(tenant)}&limit=200`)
        ]);
        const polData = polRes.ok ? await polRes.json() : { policies: [] };
        const grpData = grpRes.ok ? await grpRes.json() : { groups: [] };
        const agtData = agtRes.ok ? await agtRes.json() : { agents: [] };

        cachedPolicies = polData.policies || [];
        cachedGroups = grpData.groups || [];
        cachedAgents = agtData.agents || [];
    }

    // --- Live Active Policy Strips in FIM & USB/DLP Views ---
    async function loadModulePolicySummary(mod) {
        const boxId = mod === 'dlp' ? 'dlp-active-policies-box' : 'fim-active-policies-box';
        const box = document.getElementById(boxId);
        if (!box) return;

        try {
            await fetchAllContext();
            if (cachedPolicies.length === 0) {
                box.innerHTML = `<div style="font-size: 12px; color: var(--text-muted);">${escHtml(t('mod_pol_none', 'No endpoint policies configured yet.'))}</div>`;
                return;
            }

            const groupByPolicy = new Map();
            cachedGroups.forEach(g => {
                if (g.policy_id) {
                    const arr = groupByPolicy.get(g.policy_id) || [];
                    arr.push(g.name);
                    groupByPolicy.set(g.policy_id, arr);
                }
            });

            box.innerHTML = `
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(270px, 1fr)); gap: 10px;">
                    ${cachedPolicies.map(p => {
                        const cfg = p.policy_config || {};
                        const grpNames = groupByPolicy.get(p.id) || [];
                        const grpLabel = grpNames.length > 0
                            ? grpNames.map(n => `<span class="badge badge-info" style="font-size: 10px;">👥 ${escHtml(n)}</span>`).join(' ')
                            : `<span style="font-size: 11px; color: var(--text-muted);">${escHtml(t('mod_pol_no_groups', 'No groups assigned'))}</span>`;

                        let detailBadges = '';
                        if (mod === 'fim') {
                            const on = cfg.fim_enabled !== false;
                            const pathsCount = (cfg.fim_paths || []).length;
                            const interval = cfg.fim_scan_interval_sec || 300;
                            const sev = cfg.fim_severity_threshold || 'MEDIUM';
                            detailBadges = `
                                <span class="badge ${on ? 'badge-success' : 'badge-secondary'}">${on ? 'FIM ON' : 'FIM OFF'}</span>
                                <span class="badge" style="background: rgba(56,189,248,0.14); color: #38bdf8;">${interval}s</span>
                                <span class="badge" style="background: rgba(168,85,247,0.14); color: #c084fc;">${pathsCount > 0 ? pathsCount + ' Paths' : 'OS Defaults'}</span>
                                <span class="badge badge-warning">${escHtml(sev)}+</span>
                            `;
                        } else {
                            const on = cfg.usb_control_enabled !== false;
                            const mode = (cfg.usb_storage_mode || 'allow').toLowerCase();
                            const modeClass = mode === 'block' ? 'badge-danger' : (mode === 'read_only' ? 'badge-warning' : 'badge-success');
                            const modeText = mode === 'block' ? 'BLOCK ALL' : (mode === 'read_only' ? 'READ-ONLY' : 'ALLOW');
                            const wl = cfg.usb_enforce_whitelist ? `<span class="badge badge-info">Whitelist</span>` : '';
                            detailBadges = `
                                <span class="badge ${on ? 'badge-success' : 'badge-secondary'}">${on ? 'DLP ON' : 'DLP OFF'}</span>
                                <span class="badge ${modeClass}" style="font-weight: 700;">${modeText}</span>
                                ${wl}
                            `;
                        }

                        const safeId = escHtml(p.id);
                        return `
                            <div style="background: rgba(15,23,42,0.45); border: 1px solid var(--border-color); border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 8px;">
                                <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 8px;">
                                    <div>
                                        <div style="font-weight: 700; font-size: 13px;">${escHtml(p.name)} <span style="font-size: 10.5px; color: var(--text-muted); font-family: var(--font-mono);">r${p.revision || 1}</span></div>
                                        <div style="font-size: 11px; color: var(--text-muted);">${p.agent_count || 0} ${escHtml(t('mod_pol_endpoints_lbl', 'endpoint(s)'))}</div>
                                    </div>
                                    <button class="btn btn-sm btn-outline" style="font-size: 11px; padding: 3px 9px;" onclick="openModulePolicyModal('${mod}', '${safeId}')">
                                        ⚙️ ${escHtml(t('mod_pol_btn_configure', 'Edit / Apply'))}
                                    </button>
                                </div>
                                <div style="display: flex; gap: 5px; flex-wrap: wrap;">${detailBadges}</div>
                                <div style="display: flex; gap: 5px; flex-wrap: wrap; align-items: center;">${grpLabel}</div>
                            </div>
                        `;
                    }).join('')}
                </div>
            `;
        } catch (err) {
            box.innerHTML = `<div style="font-size: 12px; color: var(--danger);">${escHtml(err.message)}</div>`;
        }
    }

    // --- Open Unified FIM / DLP Policy & Groups Modal ---
    async function openModulePolicyModal(mod, preselectPolicyId = '') {
        activeModule = mod === 'dlp' ? 'dlp' : 'fim';
        const modal = document.getElementById('modal-module-policy');
        if (!modal) return;

        const titleEl = document.getElementById('mod-policy-modal-title');
        const subEl = document.getElementById('mod-policy-modal-sub');
        if (activeModule === 'fim') {
            if (titleEl) titleEl.textContent = t('fim_policy_modal_title', '📁 FIM Integrity Policy & Group Assignment');
            if (subEl) subEl.textContent = t('fim_policy_modal_sub', 'Configure monitored files, exclusions, registry keys, and apply to specific endpoints or endpoint groups');
        } else {
            if (titleEl) titleEl.textContent = t('dlp_policy_modal_title', '🛡️ USB & Peripheral DLP Policy & Group Assignment');
            if (subEl) subEl.textContent = t('dlp_policy_modal_sub', 'Configure USB storage blocking, read-only enforcement, whitelist rules, and apply to endpoints or groups');
        }

        document.getElementById('mod-policy-fim-fields').style.display = activeModule === 'fim' ? 'block' : 'none';
        document.getElementById('mod-policy-dlp-fields').style.display = activeModule === 'dlp' ? 'block' : 'none';

        switchModulePolicyTab('policy');
        modal.style.display = 'flex';

        await fetchAllContext();
        populatePolicyDropdown(preselectPolicyId);
        renderTargetSelectors();
        renderGroupsManager();
    }

    function closeModulePolicyModal() {
        const modal = document.getElementById('modal-module-policy');
        if (modal) modal.style.display = 'none';
    }

    function switchModulePolicyTab(tab) {
        const isPol = tab !== 'groups';
        const pPane = document.getElementById('mod-pol-pane-policy');
        const gPane = document.getElementById('mod-pol-pane-groups');
        const pBtn = document.getElementById('mod-pol-tab-policy');
        const gBtn = document.getElementById('mod-pol-tab-groups');
        if (pPane) pPane.style.display = isPol ? 'block' : 'none';
        if (gPane) gPane.style.display = isPol ? 'none' : 'block';
        if (pBtn) {
            pBtn.classList.toggle('btn-primary', isPol);
            pBtn.classList.toggle('btn-outline', !isPol);
        }
        if (gBtn) {
            gBtn.classList.toggle('btn-primary', !isPol);
            gBtn.classList.toggle('btn-outline', isPol);
        }
    }

    function populatePolicyDropdown(selectedId) {
        const sel = document.getElementById('mod-pol-existing-select');
        if (!sel) return;
        sel.innerHTML = `<option value="">+ ${escHtml(t('mod_pol_create_new_opt', 'Create New Dedicated Policy'))}</option>` +
            cachedPolicies.map(p => `<option value="${escHtml(p.id)}" ${p.id === selectedId ? 'selected' : ''}>${escHtml(p.name)} (r${p.revision || 1} · ${p.agent_count || 0} hosts)</option>`).join('');
        onModulePolicySelectChange();
    }

    function onModulePolicySelectChange() {
        const sel = document.getElementById('mod-pol-existing-select');
        const pid = sel ? sel.value : '';
        const pol = cachedPolicies.find(p => p.id === pid);
        const cfg = (pol && pol.policy_config) ? pol.policy_config : {};

        document.getElementById('mod-pol-name').value = pol ? pol.name : (activeModule === 'fim' ? 'FIM Integrity Policy' : 'USB DLP Enforcement Policy');
        document.getElementById('mod-pol-desc').value = pol ? (pol.description || '') : '';

        // Populate FIM fields
        document.getElementById('mod-fim-enabled').checked = cfg.fim_enabled !== false;
        document.getElementById('mod-fim-interval').value = cfg.fim_scan_interval_sec || 300;
        document.getElementById('mod-fim-threshold').value = cfg.fim_severity_threshold || 'MEDIUM';
        document.getElementById('mod-fim-paths').value = (cfg.fim_paths || []).join('\n');
        document.getElementById('mod-fim-exclude').value = (cfg.fim_exclude_paths || []).join('\n');
        document.getElementById('mod-fim-regkeys').value = (cfg.fim_registry_keys || []).join('\n');

        // Populate DLP fields
        document.getElementById('mod-dlp-enabled').checked = cfg.usb_control_enabled !== false;
        document.getElementById('mod-dlp-mode').value = cfg.usb_storage_mode || 'block';
        document.getElementById('mod-dlp-interval').value = cfg.usb_scan_interval_sec || 30;
        document.getElementById('mod-dlp-whitelist').checked = !!cfg.usb_enforce_whitelist;
        document.getElementById('mod-dlp-alert').checked = cfg.usb_alert_on_insertion !== false;
        document.getElementById('mod-dlp-allowed').value = (cfg.usb_allowed_devices || []).join('\n');

        const blocked = new Set((cfg.usb_blocked_classes || ['mass_storage']).map(s => s.toLowerCase()));
        ['mass_storage', 'mtp', 'ptp', 'cdrom'].forEach(cls => {
            const cb = document.getElementById(`mod-dlp-cls-${cls}`);
            if (cb) cb.checked = blocked.has(cls);
        });
    }

    function appendFIMPathPreset(osKind) {
        const ta = document.getElementById('mod-fim-paths');
        if (!ta) return;
        const presets = {
            linux: ['/etc/passwd', '/etc/shadow', '/etc/group', '/etc/sudoers', '/etc/ssh/sshd_config', '/etc/crontab', '/usr/bin/sudo'],
            windows: ['C:\\Windows\\System32\\drivers\\etc\\hosts', 'C:\\Windows\\System32\\cmd.exe', 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'],
            darwin: ['/etc/sudoers', '/etc/ssh/sshd_config', '/Library/LaunchDaemons', '/etc/hosts']
        };
        const current = new Set(splitLines(ta.value));
        (presets[osKind] || []).forEach(p => current.add(p));
        ta.value = Array.from(current).join('\n');
    }

    function onModuleTargetScopeChange() {
        const scope = document.querySelector('input[name="mod-pol-scope"]:checked')?.value || 'endpoints';
        const epBox = document.getElementById('mod-pol-target-endpoints');
        const grpBox = document.getElementById('mod-pol-target-groups');
        if (epBox) epBox.style.display = scope === 'endpoints' ? 'block' : 'none';
        if (grpBox) grpBox.style.display = scope === 'groups' ? 'block' : 'none';
    }

    function renderTargetSelectors() {
        const epList = document.getElementById('mod-pol-endpoints-checklist');
        if (epList) {
            if (cachedAgents.length === 0) {
                epList.innerHTML = `<div style="font-size: 12px; color: var(--text-muted); padding: 8px;">${escHtml(t('ep_no_agents', 'No endpoints enrolled.'))}</div>`;
            } else {
                epList.innerHTML = cachedAgents.map(a => `
                    <label style="display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 6px; cursor: pointer; font-size: 12px; border-bottom: 1px solid rgba(255,255,255,0.04);">
                        <input type="checkbox" class="mod-pol-agent-cb" value="${escHtml(a.id)}">
                        <strong style="flex: 1;">${escHtml(a.hostname || a.ip_address)}</strong>
                        <span style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);">${escHtml(a.ip_address || '')}</span>
                        <span class="badge badge-secondary" style="font-size: 10px;">${escHtml(a.os_type || '')}</span>
                        ${a.group_name ? `<span class="badge badge-info" style="font-size: 10px;">👥 ${escHtml(a.group_name)}</span>` : ''}
                    </label>
                `).join('');
            }
        }

        const grpList = document.getElementById('mod-pol-groups-checklist');
        if (grpList) {
            if (cachedGroups.length === 0) {
                grpList.innerHTML = `<div style="font-size: 12px; color: var(--text-muted); padding: 8px;">${escHtml(t('mod_grp_empty', 'No endpoint groups created yet. Use the "Endpoint Groups" tab to create one.'))}</div>`;
            } else {
                grpList.innerHTML = cachedGroups.map(g => `
                    <label style="display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 6px; cursor: pointer; font-size: 12px; border-bottom: 1px solid rgba(255,255,255,0.04);">
                        <input type="checkbox" class="mod-pol-group-cb" value="${escHtml(g.id)}">
                        <strong style="flex: 1;">👥 ${escHtml(g.name)}</strong>
                        <span class="badge badge-info" style="font-size: 10px;">${g.agent_count || 0} ${escHtml(t('mod_pol_endpoints_lbl', 'endpoint(s)'))}</span>
                        ${g.policy_name ? `<span style="font-size: 11px; color: var(--text-muted);">${escHtml(g.policy_name)}</span>` : ''}
                    </label>
                `).join('');
            }
        }
        onModuleTargetScopeChange();
    }

    function toggleAllTargetCheckboxes(kind, checked) {
        const cls = kind === 'groups' ? '.mod-pol-group-cb' : '.mod-pol-agent-cb';
        document.querySelectorAll(cls).forEach(cb => { cb.checked = checked; });
    }

    async function saveAndApplyModulePolicy() {
        const btn = document.getElementById('btn-mod-pol-apply');
        const policyID = document.getElementById('mod-pol-existing-select')?.value || '';
        const name = (document.getElementById('mod-pol-name')?.value || '').trim();
        const desc = (document.getElementById('mod-pol-desc')?.value || '').trim();
        const scope = document.querySelector('input[name="mod-pol-scope"]:checked')?.value || 'endpoints';

        const agentIDs = Array.from(document.querySelectorAll('.mod-pol-agent-cb:checked')).map(el => el.value);
        const groupIDs = Array.from(document.querySelectorAll('.mod-pol-group-cb:checked')).map(el => el.value);

        if (scope === 'endpoints' && agentIDs.length === 0) {
            if (typeof window.showToast === 'function') window.showToast(t('mod_pol_err_select_ep', 'Please select at least one endpoint.'), 'warning');
            return;
        }
        if (scope === 'groups' && groupIDs.length === 0) {
            if (typeof window.showToast === 'function') window.showToast(t('mod_pol_err_select_grp', 'Please select at least one group.'), 'warning');
            return;
        }

        const blockedClasses = ['mass_storage', 'mtp', 'ptp', 'cdrom']
            .filter(cls => document.getElementById(`mod-dlp-cls-${cls}`)?.checked);

        const cfg = activeModule === 'fim' ? {
            fim_enabled: !!document.getElementById('mod-fim-enabled')?.checked,
            fim_scan_interval_sec: parseInt(document.getElementById('mod-fim-interval')?.value || '300', 10),
            fim_severity_threshold: document.getElementById('mod-fim-threshold')?.value || 'MEDIUM',
            fim_paths: splitLines(document.getElementById('mod-fim-paths')?.value),
            fim_exclude_paths: splitLines(document.getElementById('mod-fim-exclude')?.value),
            fim_registry_keys: splitLines(document.getElementById('mod-fim-regkeys')?.value)
        } : {
            usb_control_enabled: !!document.getElementById('mod-dlp-enabled')?.checked,
            usb_storage_mode: document.getElementById('mod-dlp-mode')?.value || 'block',
            usb_scan_interval_sec: parseInt(document.getElementById('mod-dlp-interval')?.value || '30', 10),
            usb_enforce_whitelist: !!document.getElementById('mod-dlp-whitelist')?.checked,
            usb_alert_on_insertion: !!document.getElementById('mod-dlp-alert')?.checked,
            usb_blocked_classes: blockedClasses,
            usb_allowed_devices: splitLines(document.getElementById('mod-dlp-allowed')?.value)
        };

        if (btn) btn.disabled = true;
        try {
            const res = await fetch('/api/v1/endpoint/policies/apply-module', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    policy_id: policyID,
                    module: activeModule,
                    name,
                    description: desc,
                    target_scope: scope,
                    agent_ids: agentIDs,
                    group_ids: groupIDs,
                    config: cfg
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

            if (typeof window.showToast === 'function') {
                window.showToast(`✓ ${data.message || t('mod_pol_applied_ok', 'Policy saved and pushed to targets.')}`, 'success');
            }
            closeModulePolicyModal();
            loadModulePolicySummary('fim');
            loadModulePolicySummary('dlp');
            if (typeof window.loadEndpointPolicies === 'function') window.loadEndpointPolicies();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    // --- Tab 2: Endpoint Groups CRUD ---
    function renderGroupsManager() {
        const createList = document.getElementById('mod-grp-new-members');
        if (createList) {
            createList.innerHTML = cachedAgents.length === 0
                ? `<div style="font-size: 11.5px; color: var(--text-muted);">${escHtml(t('ep_no_agents', 'No endpoints enrolled.'))}</div>`
                : cachedAgents.map(a => `
                    <label style="display: inline-flex; align-items: center; gap: 6px; background: rgba(255,255,255,0.04); padding: 4px 8px; border-radius: 6px; font-size: 11.5px; cursor: pointer;">
                        <input type="checkbox" class="mod-grp-new-member-cb" value="${escHtml(a.id)}">
                        <span>${escHtml(a.hostname || a.ip_address)}</span>
                    </label>
                `).join('');
        }

        const tbody = document.getElementById('mod-grp-list-tbody');
        if (!tbody) return;
        if (cachedGroups.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" class="text-center" style="color: var(--text-muted); padding: 14px;">${escHtml(t('mod_grp_empty', 'No endpoint groups created yet.'))}</td></tr>`;
            return;
        }
        tbody.innerHTML = cachedGroups.map(g => {
            const safeId = escHtml(g.id);
            return `
                <tr>
                    <td>
                        <div style="font-weight: 600;">👥 ${escHtml(g.name)}</div>
                        <div style="font-size: 11px; color: var(--text-muted);">${escHtml(g.description || '')}</div>
                    </td>
                    <td><span class="badge badge-info">${g.agent_count || 0}</span></td>
                    <td style="font-size: 12px;">${escHtml(g.policy_name || '-')}</td>
                    <td style="text-align: right; white-space: nowrap;">
                        <button class="btn btn-sm btn-outline" style="font-size: 11px; padding: 2px 8px;" onclick="openEditGroupMembers('${safeId}')">${escHtml(t('mod_grp_btn_members', 'Members'))}</button>
                        <button class="btn btn-sm btn-danger" style="font-size: 11px; padding: 2px 8px; margin-left: 4px;" onclick="deleteEndpointGroup('${safeId}')"><i class="fas fa-trash"></i></button>
                    </td>
                </tr>
            `;
        }).join('');
    }

    async function createNewEndpointGroup() {
        const nameEl = document.getElementById('mod-grp-name');
        const descEl = document.getElementById('mod-grp-desc');
        const name = (nameEl?.value || '').trim();
        if (!name) {
            if (typeof window.showToast === 'function') window.showToast(t('mod_grp_err_name', 'Please enter a group name.'), 'warning');
            return;
        }
        const memberIDs = Array.from(document.querySelectorAll('.mod-grp-new-member-cb:checked')).map(el => el.value);
        try {
            const res = await fetch('/api/v1/endpoint/groups', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, description: descEl?.value || '', agent_ids: memberIDs })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (nameEl) nameEl.value = '';
            if (descEl) descEl.value = '';
            if (typeof window.showToast === 'function') window.showToast('✓ ' + t('mod_grp_created_ok', 'Endpoint group created.'), 'success');
            await fetchAllContext();
            renderTargetSelectors();
            renderGroupsManager();
            loadModulePolicySummary('fim');
            loadModulePolicySummary('dlp');
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    function openEditGroupMembers(groupId) {
        const grp = cachedGroups.find(g => g.id === groupId);
        const box = document.getElementById('mod-grp-edit-members-box');
        if (!grp || !box) return;
        const memberSet = new Set(grp.member_agent_ids || []);
        box.style.display = 'block';
        box.innerHTML = `
            <div style="font-weight: 700; font-size: 12.5px; margin-bottom: 8px;">👥 ${escHtml(grp.name)} — ${escHtml(t('mod_grp_select_members', 'Select Member Endpoints'))}</div>
            <div style="display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px;">
                ${cachedAgents.map(a => `
                    <label style="display: inline-flex; align-items: center; gap: 6px; background: rgba(255,255,255,0.05); padding: 4px 8px; border-radius: 6px; font-size: 12px; cursor: pointer;">
                        <input type="checkbox" class="mod-grp-edit-member-cb" value="${escHtml(a.id)}" ${memberSet.has(a.id) ? 'checked' : ''}>
                        <span>${escHtml(a.hostname || a.ip_address)}</span>
                    </label>
                `).join('')}
            </div>
            <div style="display: flex; gap: 8px; justify-content: flex-end;">
                <button class="btn btn-sm btn-outline" onclick="document.getElementById('mod-grp-edit-members-box').style.display='none'">${escHtml(t('btn_cancel', 'Cancel'))}</button>
                <button class="btn btn-sm btn-primary" onclick="saveGroupMembers('${escHtml(grp.id)}')">${escHtml(t('btn_save', 'Save'))}</button>
            </div>
        `;
    }

    async function saveGroupMembers(groupId) {
        const ids = Array.from(document.querySelectorAll('.mod-grp-edit-member-cb:checked')).map(el => el.value);
        try {
            const res = await fetch('/api/v1/endpoint/groups/members', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ group_id: groupId, agent_ids: ids })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            const box = document.getElementById('mod-grp-edit-members-box');
            if (box) box.style.display = 'none';
            if (typeof window.showToast === 'function') window.showToast('✓ ' + t('mod_grp_members_saved', 'Group members updated.'), 'success');
            await fetchAllContext();
            renderTargetSelectors();
            renderGroupsManager();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function deleteEndpointGroup(groupId) {
        const isEn = window.i18n && window.i18n.currentLang === 'en';
        if (!confirm(isEn ? 'Delete this endpoint group?' : 'Bu uç nokta grubu silinsin mi?')) return;
        try {
            const res = await fetch(`/api/v1/endpoint/groups/${encodeURIComponent(groupId)}`, { method: 'DELETE' });
            if (!res.ok) throw new Error('Delete failed');
            await fetchAllContext();
            renderTargetSelectors();
            renderGroupsManager();
            loadModulePolicySummary('fim');
            loadModulePolicySummary('dlp');
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    window.loadModulePolicySummary = loadModulePolicySummary;
    window.openModulePolicyModal = openModulePolicyModal;
    window.closeModulePolicyModal = closeModulePolicyModal;
    window.switchModulePolicyTab = switchModulePolicyTab;
    window.onModulePolicySelectChange = onModulePolicySelectChange;
    window.appendFIMPathPreset = appendFIMPathPreset;
    window.onModuleTargetScopeChange = onModuleTargetScopeChange;
    window.toggleAllTargetCheckboxes = toggleAllTargetCheckboxes;
    window.saveAndApplyModulePolicy = saveAndApplyModulePolicy;
    window.createNewEndpointGroup = createNewEndpointGroup;
    window.openEditGroupMembers = openEditGroupMembers;
    window.saveGroupMembers = saveGroupMembers;
    window.deleteEndpointGroup = deleteEndpointGroup;
})();
