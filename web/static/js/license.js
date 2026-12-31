// Valtrivo LogSeal — Offline Ed25519 Modular License Manager & Sub-Tenant Entitlements
(function () {
    'use strict';

    let licenseStatusCache = null;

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

    async function fetchLicenseStatus(applyMenu = true) {
        try {
            const tenant = getTenant();
            const res = await fetch(`/api/v1/license/status?tenant=${encodeURIComponent(tenant)}`);
            if (!res.ok) return null;
            const data = await res.json();
            licenseStatusCache = data;
            window.currentLicenseStatus = data;
            if (applyMenu) applyLicenseMenuVisibility(data);
            return data;
        } catch (_) {
            return null;
        }
    }

    function applyLicenseMenuVisibility(data) {
        if (!data || !data.platform) return;
        const p = data.platform;
        const effSet = new Set(data.effective_modules || p.modules || []);
        const isSingle = p.deployment_mode === 'single';

        // Lock or hide unlicensed sidebar items & sub-items cleanly
        document.querySelectorAll('[data-module]').forEach(el => {
            const mod = el.getAttribute('data-module');
            if (!mod || mod === 'core_syslog') return;
            const allowed = effSet.has(mod);
            el.classList.toggle('license-locked-item', !allowed);
            el.style.opacity = allowed ? '' : '0.45';
            el.title = allowed ? '' : t('lic_module_locked_tip', 'Module not enabled in active license for this organization');
        });

        // In Single-Customer mode, display licensed Customer / Sub-Company and disable Add Tenant button
        const addTenantBtn = document.getElementById('btn-open-add-tenant');
        if (addTenantBtn) {
            if (isSingle) {
                addTenantBtn.disabled = true;
                addTenantBtn.title = t('lic_single_blocks_tenants', 'Single-Customer mode active; MSSP license required to add sub-tenants');
            } else {
                addTenantBtn.disabled = false;
                addTenantBtn.title = '';
            }
        }

        // Update sidebar license mode pill if present
        const modePill = document.getElementById('sidebar-license-mode-pill');
        if (modePill) {
            if (isSingle) {
                const label = p.sub_company ? `${p.customer_name || 'Customer'} / ${p.sub_company}` : (p.customer_name || 'Single Customer');
                modePill.textContent = label;
                modePill.style.display = 'inline-block';
            } else if (p.state === 'active') {
                modePill.textContent = `MSSP · ${p.customer_name || 'Licensed'}`;
                modePill.style.display = 'inline-block';
            } else {
                modePill.textContent = 'Evaluation';
                modePill.style.display = 'inline-block';
            }
        }
    }

    function isModuleEnabledForCurrentContext(moduleID) {
        if (!licenseStatusCache) return true;
        const eff = licenseStatusCache.effective_modules || [];
        return eff.includes(moduleID);
    }

    async function loadLicenseView() {
        const data = await fetchLicenseStatus(true);
        if (!data || !data.platform) return;
        const p = data.platform;
        const effSet = new Set(data.effective_modules || []);
        const platSet = new Set(p.modules || []);
        const isTR = window.i18n && window.i18n.currentLang === 'tr';

        // KPI Cards
        const stateEl = document.getElementById('lic-stat-state');
        const stateSubEl = document.getElementById('lic-stat-state-sub');
        if (stateEl) {
            const labels = {
                active: isTR ? 'Aktif (İmzalı)' : 'Active (Signed)',
                evaluation: isTR ? 'Değerlendirme Modu' : 'Evaluation Mode',
                expired: isTR ? 'Süresi Dolmuş' : 'Expired',
                invalid: isTR ? 'Geçersiz Lisans' : 'Invalid License'
            };
            stateEl.textContent = labels[p.state] || p.state;
            stateEl.style.color = p.state === 'active' ? '#10b981' : (p.state === 'evaluation' ? '#38bdf8' : '#ef4444');
        }
        if (stateSubEl) {
            stateSubEl.textContent = p.error || (p.license_id ? `ID: ${p.license_id}` : (isTR ? 'Offline Ed25519 lisans bekleniyor' : 'Awaiting offline Ed25519 license'));
        }

        const modeEl = document.getElementById('lic-stat-mode');
        const modeSubEl = document.getElementById('lic-stat-mode-sub');
        if (modeEl) {
            modeEl.textContent = p.deployment_mode === 'single'
                ? (isTR ? 'Tek Müşteri' : 'Single Customer')
                : (isTR ? 'MSSP Çoklu Kiracı' : 'MSSP Multi-Tenant');
        }
        if (modeSubEl) {
            const parts = [p.customer_name, p.sub_company].filter(Boolean);
            modeSubEl.textContent = parts.length ? parts.join(' — ') : (p.deployment_mode === 'single' ? '-' : (p.max_tenants > 0 ? `Max ${p.max_tenants} tenants` : (isTR ? 'Sınırsız alt kiracı' : 'Unlimited sub-tenants')));
        }

        const expEl = document.getElementById('lic-stat-expiry');
        const expSubEl = document.getElementById('lic-stat-expiry-sub');
        if (expEl) {
            if (p.state === 'evaluation') {
                expEl.textContent = isTR ? 'Deneme' : 'Trial';
            } else if (!p.expires_at || p.days_remaining < 0) {
                expEl.textContent = isTR ? 'Süresiz' : 'Perpetual';
            } else {
                expEl.textContent = `${p.days_remaining} ${isTR ? 'Gün' : 'Days'}`;
                expEl.style.color = p.days_remaining <= 30 ? '#f59e0b' : '#38bdf8';
            }
        }
        if (expSubEl) {
            expSubEl.textContent = p.expires_at ? p.expires_at.split('T')[0] : (p.max_agents > 0 ? `Max ${p.max_agents} agents` : 'Ed25519 Offline');
        }

        const modsCntEl = document.getElementById('lic-stat-modules-count');
        if (modsCntEl) modsCntEl.textContent = `${effSet.size} / ${(p.catalog || []).length}`;

        // Sync Deployment Mode & Offline Request Form
        const modeSel = document.getElementById('lic-deploy-mode');
        if (modeSel) modeSel.value = p.deployment_mode || 'mssp';
        const custIn = document.getElementById('lic-deploy-customer');
        if (custIn && p.customer_name) custIn.value = p.customer_name;
        const subIn = document.getElementById('lic-deploy-subcompany');
        if (subIn && p.sub_company) subIn.value = p.sub_company;
        onLicenseDeployModeChange();

        const pubEl = document.getElementById('lic-current-pubkey');
        if (pubEl) pubEl.textContent = p.public_key_hex || '-';

        const deactBtn = document.getElementById('btn-lic-deactivate');
        if (deactBtn) deactBtn.style.display = p.enforced ? 'inline-flex' : 'none';

        // Render Modules Grid & Offline Request Module Selector
        const grid = document.getElementById('lic-modules-grid');
        const reqModsBox = document.getElementById('lic-req-modules-list');
        const catalog = p.catalog || [];
        if (grid) {
            grid.innerHTML = catalog.map(m => {
                const onPlatform = platSet.has(m.id);
                const onTenant = effSet.has(m.id);
                const title = isTR ? (m.name_tr || m.name) : m.name;
                let badge = `<span class="badge badge-secondary">${isTR ? 'Lisanssız' : 'Unlicensed'}</span>`;
                let borderCol = 'var(--border-color)';
                if (onPlatform && onTenant) {
                    badge = `<span class="badge badge-success">${isTR ? 'Aktif' : 'Active'}</span>`;
                    borderCol = 'rgba(16, 185, 129, 0.35)';
                } else if (onPlatform && !onTenant) {
                    badge = `<span class="badge badge-warning">${isTR ? 'Kiracıda Kapalı' : 'Disabled for Tenant'}</span>`;
                    borderCol = 'rgba(245, 158, 11, 0.35)';
                }
                return `
                    <div style="padding: 14px; border-radius: 8px; background: rgba(15, 23, 42, 0.55); border: 1px solid ${borderCol}; display: flex; flex-direction: column; gap: 6px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px;">
                            <strong style="font-size: 13px;">${escHtml(title)}</strong>
                            ${badge}
                        </div>
                        <div style="font-size: 11.5px; color: var(--text-muted); line-height: 1.4;">${escHtml(m.description)}</div>
                        <div style="font-size: 10.5px; font-family: var(--font-mono); color: var(--accent); margin-top: auto;">${escHtml(m.id)}</div>
                    </div>
                `;
            }).join('');
        }

        if (reqModsBox) {
            reqModsBox.innerHTML = catalog.map(m => {
                const title = isTR ? (m.name_tr || m.name) : m.name;
                const checked = platSet.has(m.id) || m.always_core;
                const disabled = m.always_core ? 'disabled checked' : (checked ? 'checked' : '');
                return `
                    <label style="display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 6px; background: rgba(255,255,255,0.03); border: 1px solid var(--border-color); font-size: 12px; cursor: pointer;">
                        <input type="checkbox" class="lic-req-mod-chk" value="${escHtml(m.id)}" ${disabled}>
                        <span>${escHtml(title)}</span>
                    </label>
                `;
            }).join('');
        }
    }

    function onLicenseDeployModeChange() {
        const mode = document.getElementById('lic-deploy-mode')?.value || 'mssp';
        const subWrap = document.getElementById('lic-deploy-subcompany-wrap');
        if (subWrap) {
            subWrap.style.display = mode === 'single' ? 'block' : 'none';
        }
    }

    function handleLicenseFileUpload(input) {
        const file = input?.files?.[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
            const ta = document.getElementById('lic-offline-key-input');
            if (ta) ta.value = String(reader.result || '').trim();
        };
        reader.readAsText(file);
    }

    async function activateOfflineLicense() {
        const raw = (document.getElementById('lic-offline-key-input')?.value || '').trim();
        if (!raw) {
            if (typeof window.showToast === 'function') window.showToast(t('lic_err_empty_key', 'Paste or upload a signed offline license key first.'), 'warning');
            return;
        }
        const btn = document.getElementById('btn-lic-activate');
        if (btn) btn.disabled = true;
        try {
            const res = await fetch('/api/v1/license/activate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ license_key: raw })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            document.getElementById('lic-offline-key-input').value = '';
            if (typeof window.showToast === 'function') window.showToast(t('lic_toast_activated', 'Offline license verified and activated.'), 'success');
            await loadLicenseView();
            if (typeof window.loadTenants === 'function') window.loadTenants();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function deactivateOfflineLicense() {
        const isTR = window.i18n && window.i18n.currentLang === 'tr';
        if (!confirm(isTR ? 'Aktif offline lisansı kaldırıp değerlendirme moduna dönmek istiyor musunuz?' : 'Remove the installed offline license and revert to Evaluation mode?')) return;
        try {
            const res = await fetch('/api/v1/license/deactivate', { method: 'POST' });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (typeof window.showToast === 'function') window.showToast(t('lic_toast_deactivated', 'License removed. Platform reverted to Evaluation mode.'), 'info');
            await loadLicenseView();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function saveDeploymentModeProfile() {
        const mode = document.getElementById('lic-deploy-mode')?.value || 'mssp';
        const customerName = (document.getElementById('lic-deploy-customer')?.value || '').trim();
        const subCompany = (document.getElementById('lic-deploy-subcompany')?.value || '').trim();
        try {
            const res = await fetch('/api/v1/license/deployment-mode', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    deployment_mode: mode,
                    customer_name: customerName,
                    sub_company: subCompany
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (typeof window.showToast === 'function') window.showToast(t('lic_toast_mode_saved', 'Deployment mode saved.'), 'success');
            await loadLicenseView();
            if (typeof window.loadTenants === 'function') window.loadTenants();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function generateOfflineLicenseRequest() {
        const mode = document.getElementById('lic-deploy-mode')?.value || 'mssp';
        const customerName = (document.getElementById('lic-deploy-customer')?.value || '').trim();
        const subCompany = (document.getElementById('lic-deploy-subcompany')?.value || '').trim();
        const modules = Array.from(document.querySelectorAll('.lic-req-mod-chk:checked')).map(el => el.value);

        try {
            const res = await fetch('/api/v1/license/request', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    deployment_mode: mode,
                    customer_name: customerName,
                    sub_company: subCompany,
                    modules
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

            const blob = new Blob([data.request_json], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = data.filename || 'logseal-license-request.req';
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);

            const cliBox = document.getElementById('lic-offline-cli-hint');
            if (cliBox) {
                cliBox.style.display = 'block';
                cliBox.textContent = `logseal-keygen sign --priv vendor_private.key --request logseal-license-request.req --days 365 --out license.lic`;
            }
            if (typeof window.showToast === 'function') window.showToast(t('lic_toast_req_downloaded', 'Offline license request (.req) downloaded.'), 'success');
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    async function saveCustomLicensePublicKey() {
        const pubKey = (document.getElementById('lic-custom-pubkey-input')?.value || '').trim();
        if (!pubKey) return;
        try {
            const res = await fetch('/api/v1/license/public-key', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ public_key: pubKey })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            document.getElementById('lic-custom-pubkey-input').value = '';
            if (typeof window.showToast === 'function') window.showToast(t('lic_toast_pubkey_saved', 'Custom verification public key installed.'), 'success');
            await loadLicenseView();
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
        }
    }

    // --- Sub-Tenant Module Checkboxes Helper (for MSSP Add/Edit Tenant Modals) ---
    async function renderTenantModuleCheckboxes(containerId, selectedModules) {
        const box = document.getElementById(containerId);
        if (!box) return;
        if (!licenseStatusCache) await fetchLicenseStatus(false);
        const p = licenseStatusCache?.platform;
        const catalog = p?.catalog || [];
        const platSet = new Set(p?.modules || catalog.map(m => m.id));
        const hasExplicit = Array.isArray(selectedModules) && selectedModules.length > 0;
        const selSet = new Set(hasExplicit ? selectedModules : Array.from(platSet));
        const isTR = window.i18n && window.i18n.currentLang === 'tr';

        box.innerHTML = catalog
            .filter(m => m.id !== 'mssp_multitenant')
            .map(m => {
                const title = isTR ? (m.name_tr || m.name) : m.name;
                const licensedOnPlat = platSet.has(m.id);
                const checked = m.always_core || (licensedOnPlat && selSet.has(m.id));
                const disabled = m.always_core || !licensedOnPlat;
                return `
                    <label style="display: flex; align-items: center; gap: 6px; padding: 5px 8px; border-radius: 6px; background: rgba(255,255,255,0.03); border: 1px solid var(--border-color); font-size: 11.5px; opacity: ${licensedOnPlat ? '1' : '0.45'}; cursor: ${disabled ? 'not-allowed' : 'pointer'};">
                        <input type="checkbox" class="tenant-mod-chk" value="${escHtml(m.id)}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''}>
                        <span>${escHtml(title)}${!licensedOnPlat ? ` (${isTR ? 'Lisanssız' : 'Unlicensed'})` : ''}</span>
                    </label>
                `;
            }).join('');
    }

    function collectTenantModuleCheckboxes(containerId) {
        const box = document.getElementById(containerId);
        if (!box) return [];
        return Array.from(box.querySelectorAll('.tenant-mod-chk:checked')).map(el => el.value);
    }

    window.addEventListener('DOMContentLoaded', () => {
        fetchLicenseStatus(true);
    });

    window.fetchLicenseStatus = fetchLicenseStatus;
    window.applyLicenseMenuVisibility = applyLicenseMenuVisibility;
    window.isModuleEnabledForCurrentContext = isModuleEnabledForCurrentContext;
    window.loadLicenseView = loadLicenseView;
    window.onLicenseDeployModeChange = onLicenseDeployModeChange;
    window.handleLicenseFileUpload = handleLicenseFileUpload;
    window.activateOfflineLicense = activateOfflineLicense;
    window.deactivateOfflineLicense = deactivateOfflineLicense;
    window.saveDeploymentModeProfile = saveDeploymentModeProfile;
    window.generateOfflineLicenseRequest = generateOfflineLicenseRequest;
    window.saveCustomLicensePublicKey = saveCustomLicensePublicKey;
    window.renderTenantModuleCheckboxes = renderTenantModuleCheckboxes;
    window.collectTenantModuleCheckboxes = collectTenantModuleCheckboxes;
})();
