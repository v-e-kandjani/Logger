// ==============================================================================
// Storage Capacity Intelligence & Interactive Disk Planner (v1.16.2)
// ==============================================================================
(function () {
    let lastCapacityData = null;
    let activeCapTab = 'clickhouse';

    function tr(key, fallback) {
        if (window.i18n && typeof window.i18n.t === 'function') {
            const v = window.i18n.t(key);
            if (v && v !== key) return v;
        }
        return fallback;
    }

    function lang() {
        return (window.i18n && window.i18n.currentLang) || localStorage.getItem('logseal_lang') || 'tr';
    }

    function fmtBytes(b) {
        const n = Number(b) || 0;
        if (n <= 0) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
        const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
        const val = n / Math.pow(1024, i);
        return (val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)) + ' ' + units[i];
    }

    function fmtCount(n) {
        const v = Number(n) || 0;
        if (v >= 1e9) return (v / 1e9).toFixed(2) + 'B';
        if (v >= 1e6) return (v / 1e6).toFixed(2) + 'M';
        if (v >= 1e3) return (v / 1e3).toFixed(1) + 'K';
        return Math.round(v).toLocaleString();
    }

    function esc(s) {
        if (typeof escapeHtml === 'function') return escapeHtml(String(s ?? ''));
        return String(s ?? '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
    }

    window.loadStorageCapacityPlanner = async function () {
        try {
            const res = await fetch('/api/v1/system/storage/capacity');
            if (!res.ok) return;
            const data = await res.json();
            lastCapacityData = data;
            renderStorageCapacity(data);
        } catch (e) {
            console.error('Failed loading storage capacity report:', e);
        }
    };

    window.optimizeStorageNow = async function () {
        const msg = tr('cap_confirm_optimize', 'ClickHouse indeks sıkıştırma, ZSTD-9 soğuk katman kuralı ve eski PostgreSQL görev temizliği çalıştırılsın mı?');
        if (!confirm(msg)) return;
        const btn = document.getElementById('btn-storage-optimize-now');
        const origText = btn ? btn.textContent : '';
        if (btn) {
            btn.disabled = true;
            btn.textContent = tr('cap_optimizing', 'Optimize ediliyor...');
        }
        try {
            const res = await fetch('/api/v1/system/storage/optimize', { method: 'POST' });
            const raw = await res.text();
            let data = {};
            try { data = raw ? JSON.parse(raw) : {}; } catch (_) {}
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            const reclaimed = data.clickhouse?.reclaimed_bytes || 0;
            const acts = (data.actions || []).length;
            const summary = `${tr('cap_optimize_done', 'Depolama optimizasyonu tamamlandı')} (${acts} ${tr('cap_actions_lbl', 'işlem')}${reclaimed > 0 ? ', -' + fmtBytes(reclaimed) : ''})`;
            if (typeof showToast === 'function') showToast(summary, 'success');
            else alert(summary);
            await window.loadStorageCapacityPlanner();
        } catch (e) {
            if (typeof showToast === 'function') showToast('Storage optimize failed: ' + e.message, 'error');
            else alert('Storage optimize failed: ' + e.message);
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.textContent = origText;
            }
        }
    };

    window.switchStorageCapTab = function (tab) {
        activeCapTab = tab;
        document.querySelectorAll('.storage-cap-tab-btn').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.capTab === tab);
        });
        document.querySelectorAll('.storage-cap-tab-body').forEach(el => {
            el.style.display = el.id === 'storage-cap-body-' + tab ? 'block' : 'none';
        });
        if (tab === 'planner') {
            recalcStorageWhatIf();
        } else if (tab === 'pg') {
            window.loadStorageArtifactFiles();
        } else if (tab === 'compress') {
            window.loadStorageCompressionSettings();
            window.pollClickHouseCompactionStatus();
        }
    };

    let chCompactPollTimer = null;

    window.loadStorageCompressionSettings = async function () {
        try {
            const res = await fetch('/api/v1/system/storage/compression-settings');
            if (!res.ok) return;
            const cfg = await res.json();
            const fmtEl = document.getElementById('comp-archive-format');
            const intEl = document.getElementById('comp-archive-interval');
            const cmpEl = document.getElementById('comp-archive-compact');
            const retEl = document.getElementById('comp-archive-retention-days');
            if (fmtEl && cfg.archive_compression) fmtEl.value = cfg.archive_compression;
            if (intEl && cfg.archive_interval) intEl.value = cfg.archive_interval;
            if (cmpEl && typeof cfg.archive_compact_jsonl === 'boolean') cmpEl.checked = cfg.archive_compact_jsonl;
            if (retEl && cfg.archive_retention_days != null) retEl.value = cfg.archive_retention_days;
        } catch (e) {
            console.error('Failed loading compression settings:', e);
        }
    };

    window.saveStorageCompressionSettings = async function () {
        const btn = document.getElementById('btn-save-comp-settings');
        if (btn) btn.disabled = true;
        try {
            const retRaw = parseInt(document.getElementById('comp-archive-retention-days')?.value ?? '30', 10);
            const payload = {
                archive_compression: document.getElementById('comp-archive-format')?.value || 'zstd',
                archive_interval: document.getElementById('comp-archive-interval')?.value || 'daily',
                archive_compact_jsonl: !!document.getElementById('comp-archive-compact')?.checked,
                archive_retention_days: isNaN(retRaw) || retRaw < 0 ? 30 : retRaw
            };
            const res = await fetch('/api/v1/system/storage/compression-settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            const msg = tr('cap_comp_saved', 'Arşiv sıkıştırma ayarları kaydedildi.');
            if (typeof showToast === 'function') showToast(msg, 'success');
        } catch (e) {
            if (typeof showToast === 'function') showToast(e.message, 'error');
            else alert(e.message);
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    function renderCHCompactStatus(st) {
        if (!st) return;
        const wrap = document.getElementById('comp-ch-progress-wrap');
        const msgEl = document.getElementById('comp-ch-progress-msg');
        const pctEl = document.getElementById('comp-ch-progress-pct');
        const barEl = document.getElementById('comp-ch-progress-bar');
        const resEl = document.getElementById('comp-ch-result');
        const btn = document.getElementById('btn-compact-ch-history');

        if (st.state === 'running') {
            if (wrap) wrap.style.display = 'block';
            if (msgEl) msgEl.textContent = st.message || st.stage || '...';
            if (pctEl) pctEl.textContent = `${st.percent || 0}%`;
            if (barEl) barEl.style.width = `${st.percent || 0}%`;
            if (btn) btn.disabled = true;
        } else if (st.state === 'completed') {
            if (wrap) wrap.style.display = 'block';
            if (msgEl) msgEl.textContent = tr('cap_comp_done_lbl', 'Tamamlandı');
            if (pctEl) pctEl.textContent = '100%';
            if (barEl) barEl.style.width = '100%';
            if (btn) btn.disabled = false;
            if (resEl && st.result) {
                const r = st.result;
                const saved = r.reclaimed_bytes > 0 ? fmtBytes(r.reclaimed_bytes) : '0 B';
                resEl.style.color = '#34d399';
                resEl.textContent = `${fmtBytes(r.bytes_before)} → ${fmtBytes(r.bytes_after)} (-${saved}, ${r.partitions_compacted || 0} part, ${fmtCount(r.deduped_rows || 0)} dedup)`;
            }
        } else if (st.state === 'failed') {
            if (btn) btn.disabled = false;
            if (resEl) {
                resEl.style.color = '#f87171';
                resEl.textContent = st.error || 'Failed';
            }
        }
    }

    window.pollClickHouseCompactionStatus = async function () {
        try {
            const res = await fetch('/api/v1/system/storage/compact-history');
            if (!res.ok) return;
            const st = await res.json();
            renderCHCompactStatus(st);
            if (st.state === 'running') {
                if (!chCompactPollTimer) {
                    chCompactPollTimer = setInterval(window.pollClickHouseCompactionStatus, 2500);
                }
            } else {
                if (chCompactPollTimer) {
                    clearInterval(chCompactPollTimer);
                    chCompactPollTimer = null;
                    window.loadStorageCapacityPlanner();
                }
            }
        } catch (e) {
            console.error('Failed polling CH compaction status:', e);
        }
    };

    window.runClickHouseHistoricalCompact = async function () {
        const msg = tr('cap_confirm_retro_ch', 'Mevcut ClickHouse geçmiş kayıtları çift message alanından arındırılıp ZSTD(3) ile yeniden sıkıştırılsın mı? (Arka planda kademeli çalışır, 5651 raw_message korunur.)');
        if (!confirm(msg)) return;
        const btn = document.getElementById('btn-compact-ch-history');
        if (btn) btn.disabled = true;
        try {
            const res = await fetch('/api/v1/system/storage/compact-history', { method: 'POST' });
            const data = await res.json().catch(() => ({}));
            if (!res.ok && res.status !== 409) throw new Error(data.error || `HTTP ${res.status}`);
            renderCHCompactStatus(data.status || data);
            if (!chCompactPollTimer) {
                chCompactPollTimer = setInterval(window.pollClickHouseCompactionStatus, 2500);
            }
            if (typeof showToast === 'function') showToast(tr('cap_retro_ch_started', 'ClickHouse geçmiş sıkıştırma görevi başlatıldı.'), 'info');
        } catch (e) {
            if (btn) btn.disabled = false;
            if (typeof showToast === 'function') showToast(e.message, 'error');
            else alert(e.message);
        }
    };

    window.runRecompressExistingArchives = async function () {
        const allowReseal = !!document.getElementById('comp-arch-allow-reseal')?.checked;
        const compactJSONL = !!document.getElementById('comp-archive-compact')?.checked;
        const confirmMsg = allowReseal
            ? tr('cap_confirm_retro_arch_reseal', 'DİKKAT: Gerçek KamuSM (.zd) mühürlü eski arşivler de .jsonl.zst olarak sıkıştırılıp BUGÜNÜN zaman damgasıyla yeniden mühürlenecek. Devam edilsin mi?')
            : tr('cap_confirm_retro_arch', 'Mühürsüz/test eski .gz arşivler .jsonl.zst formatına sıkıştırılsın mı? (Gerçek KamuSM .zd mühürlü arşivler dokunulmadan korunur.)');
        if (!confirm(confirmMsg)) return;
        const btn = document.getElementById('btn-recompress-archives');
        const resEl = document.getElementById('comp-arch-result');
        if (btn) btn.disabled = true;
        if (resEl) { resEl.style.color = 'var(--text-muted)'; resEl.textContent = tr('cap_optimizing', 'Sıkıştırılıyor...'); }
        try {
            const res = await fetch('/api/v1/system/storage/recompress-archives', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ allow_reseal: allowReseal, compact_jsonl: compactJSONL })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (resEl) {
                resEl.style.color = '#34d399';
                resEl.textContent = `${data.recompressed_count || 0} → .zst (-${fmtBytes(Math.max(0, data.reclaimed_bytes || 0))}), ${data.skipped_sealed_count || 0} .zd ${tr('cap_protected_lbl', 'korundu')}`;
            }
            if (typeof showToast === 'function') showToast((data.actions || []).join(' • ') || tr('cap_comp_done_lbl', 'Tamamlandı'), 'success');
            await window.loadStorageCapacityPlanner();
            await window.loadStorageArtifactFiles();
        } catch (e) {
            if (resEl) { resEl.style.color = '#f87171'; resEl.textContent = e.message; }
            if (typeof showToast === 'function') showToast(e.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.runReclaimPostgresStorage = async function () {
        const deepFull = !!document.getElementById('comp-pg-vacuum-full')?.checked;
        const confirmMsg = deepFull
            ? tr('cap_confirm_pg_full', 'Eski telemetri kayıtları silinip VACUUM FULL çalıştırılsın mı? (Tablolar kısa süreliğine kilitlenir ancak disk alanı işletim sistemine anında iade edilir.)')
            : tr('cap_confirm_pg_std', 'Eski ağ/DNS kayıtları (>14g), kapatılmış SIEM alarmları (>30g) temizlenip VACUUM ANALYZE çalıştırılsın mı?');
        if (!confirm(confirmMsg)) return;
        const btn = document.getElementById('btn-reclaim-pg');
        const resEl = document.getElementById('comp-pg-result');
        if (btn) btn.disabled = true;
        if (resEl) { resEl.style.color = 'var(--text-muted)'; resEl.textContent = tr('cap_optimizing', 'Temizleniyor...'); }
        try {
            const res = await fetch('/api/v1/system/storage/reclaim-postgres', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ siem_resolved_days: 30, deep_vacuum_full: deepFull })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
            if (resEl) {
                resEl.style.color = '#34d399';
                resEl.textContent = `${fmtBytes(data.bytes_before)} → ${fmtBytes(data.bytes_after)} (-${fmtBytes(Math.max(0, data.reclaimed_bytes || 0))}, ${data.vacuum_mode})`;
            }
            if (typeof showToast === 'function') showToast((data.actions || []).join(' • ') || tr('cap_comp_done_lbl', 'Tamamlandı'), 'success');
            await window.loadStorageCapacityPlanner();
        } catch (e) {
            if (resEl) { resEl.style.color = '#f87171'; resEl.textContent = e.message; }
            if (typeof showToast === 'function') showToast(e.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.loadStorageArtifactFiles = async function () {
        const cat = document.getElementById('cap-files-category-filter')?.value || 'all';
        const tbody = document.getElementById('cap-files-body');
        try {
            const res = await fetch('/api/v1/system/storage/files?category=' + encodeURIComponent(cat));
            if (!res.ok) return;
            const data = await res.json();
            const files = data.files || [];
            const sumEl = document.getElementById('cap-files-summary');
            if (sumEl) {
                sumEl.textContent = `${files.length} ${tr('cap_files_unit', 'dosya')} • ${fmtBytes(data.total_bytes || 0)}`;
            }
            if (!tbody) return;
            if (!files.length) {
                tbody.innerHTML = `<tr><td colspan="5" class="text-center text-muted">${tr('cap_no_files', 'Kayıtlı dışa aktarma, TAR veya arşiv dosyası yok')}</td></tr>`;
                return;
            }
            const catLabels = {
                custom_export: { lbl: tr('cap_cat_custom_export', 'Özel Dışa Aktarma'), cls: 'badge-warning' },
                support_tar: { lbl: tr('cap_cat_support_tar', 'Destek TAR.GZ'), cls: 'badge-info' },
                custom_report: { lbl: tr('cap_cat_custom_report', 'Özel Rapor'), cls: 'badge-primary' },
                archive_5651: { lbl: tr('cap_cat_archive_5651', '5651 Arşiv'), cls: 'badge-success' }
            };
            tbody.innerHTML = files.map(f => {
                const cInfo = catLabels[f.category] || { lbl: f.category, cls: 'badge-outline' };
                const createdStr = f.created_at ? new Date(f.created_at).toLocaleString() : '-';
                let expiryHtml = '<span class="text-muted">-</span>';
                if (f.auto_delete_at) {
                    const hrs = Number(f.expires_in_hours || 0);
                    const d = Math.floor(hrs / 24);
                    const h = Math.round(hrs % 24);
                    expiryHtml = hrs <= 0
                        ? `<span class="badge badge-danger">${tr('cap_expired_soon', 'Silinmek üzere')}</span>`
                        : `<span class="badge badge-outline">${d}${tr('cap_day_short', 'g')} ${h}h</span>`;
                }
                return `
                    <tr>
                        <td class="mono-code" style="max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(f.relative_path)}">${esc(f.name)}</td>
                        <td><span class="badge ${cInfo.cls}">${esc(cInfo.lbl)}</span></td>
                        <td><strong>${fmtBytes(f.size_bytes)}</strong></td>
                        <td style="font-size:11px; color:var(--text-muted);">${esc(createdStr)}</td>
                        <td style="white-space:nowrap;">
                            ${expiryHtml}
                            <button type="button" class="btn btn-sm btn-danger" style="margin-left:6px; padding:2px 8px; font-size:11px;" onclick="deleteStoredArtifactFile('${esc(f.file_key)}', '${esc(f.name)}')">${tr('btn_delete', 'Sil')}</button>
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (e) {
            console.error('Failed loading stored artifact files:', e);
        }
    };

    window.deleteStoredArtifactFile = async function (fileKey, displayName) {
        const msg = `${tr('cap_confirm_del_file', 'Bu dosya diskten kalıcı olarak silinsin mi?')} (${displayName})`;
        if (!confirm(msg)) return;
        try {
            const res = await fetch('/api/v1/system/storage/files/delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ file_key: fileKey })
            });
            const raw = await res.text();
            let data = {};
            try { data = raw ? JSON.parse(raw) : {}; } catch (_) {}
            if (!res.ok) throw new Error(data.error || raw || `HTTP ${res.status}`);
            const okMsg = `${tr('cap_deleted_freed', 'Silindi, kazanılan alan')}: ${fmtBytes(data.freed_bytes || 0)}`;
            if (typeof showToast === 'function') showToast(okMsg, 'success');
            await window.loadStorageArtifactFiles();
            await window.loadStorageCapacityPlanner();
        } catch (e) {
            if (typeof showToast === 'function') showToast(e.message, 'error');
            else alert(e.message);
        }
    };

    window.purgeStorageArtifacts = async function (action) {
        const retDaysInput = parseInt(document.getElementById('comp-archive-retention-days')?.value || '30', 10);
        const retDays = (!isNaN(retDaysInput) && retDaysInput > 0) ? retDaysInput : 30;
        const confirmMap = {
            purge_custom_exports: tr('cap_confirm_purge_exports', 'Tüm özel dışa aktarma dosyaları (ZIP/JSONL/CSV) diskten silinsin mi? (Resmi 5651 arşivleri korunur)'),
            purge_support_tars: tr('cap_confirm_purge_tars', 'Tüm destek/tanılama TAR.GZ paketleri diskten silinsin mi?'),
            purge_old_5651_archives: `${tr('cap_confirm_purge_old_5651', 'Belirtilen günden eski tüm 5651 arşiv dosyaları ve yan dosyaları diskten kalıcı olarak silinsin mi?')} (>${retDays} ${tr('cap_day_short', 'gün')})`
        };
        if (!confirm(confirmMap[action] || 'Delete selected files?')) return;
        const resEl = action === 'purge_old_5651_archives' ? document.getElementById('comp-arch-result') : null;
        if (resEl) { resEl.style.color = 'var(--text-muted)'; resEl.textContent = tr('cap_optimizing', 'Siliniyor...'); }
        try {
            const payload = { action };
            if (action === 'purge_old_5651_archives') {
                payload.retention_days = retDays;
            }
            const res = await fetch('/api/v1/system/storage/files/delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const raw = await res.text();
            let data = {};
            try { data = raw ? JSON.parse(raw) : {}; } catch (_) {}
            if (!res.ok) throw new Error(data.error || raw || `HTTP ${res.status}`);
            const okMsg = `${data.deleted_count || 0} ${tr('cap_files_unit', 'dosya')} ${tr('cap_deleted_freed', 'silindi, kazanılan alan')}: ${fmtBytes(data.freed_bytes || 0)}`;
            if (resEl) {
                resEl.style.color = '#34d399';
                resEl.textContent = okMsg;
            }
            if (typeof showToast === 'function') showToast(okMsg, 'success');
            await window.loadStorageArtifactFiles();
            await window.loadStorageCapacityPlanner();
        } catch (e) {
            if (resEl) { resEl.style.color = '#f87171'; resEl.textContent = e.message; }
            if (typeof showToast === 'function') showToast(e.message, 'error');
            else alert(e.message);
        }
    };
    window.purgeStoredArtifactGroup = window.purgeStorageArtifacts;

    function renderStorageCapacity(data) {
        const disk = data.disk || {};
        const cons = data.consumers || {};
        const fc = data.forecast || {};
        const total = Number(disk.total_bytes) || 1;

        // 1. Segmented Disk Allocation Bar
        const segs = [
            { id: 'seg-ch', val: cons.clickhouse_bytes || 0 },
            { id: 'seg-arch', val: cons.archive_bytes || 0 },
            { id: 'seg-pg', val: cons.postgres_bytes || 0 },
            { id: 'seg-os', val: cons.os_other_bytes || 0 },
            { id: 'seg-free', val: disk.remaining_usable_bytes || 0 },
            { id: 'seg-fifo', val: disk.fifo_reserve_bytes || 0 }
        ];
        segs.forEach(s => {
            const el = document.getElementById(s.id);
            if (el) {
                const pct = Math.max(0, Math.min(100, (s.val / total) * 100));
                el.style.width = pct.toFixed(2) + '%';
                el.title = `${fmtBytes(s.val)} (${pct.toFixed(1)}%)`;
            }
        });

        const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
        setTxt('cap-leg-ch', fmtBytes(cons.clickhouse_bytes));
        setTxt('cap-leg-arch', fmtBytes(cons.archive_bytes));
        setTxt('cap-leg-pg', fmtBytes(cons.postgres_bytes));
        setTxt('cap-leg-os', fmtBytes(cons.os_other_bytes));
        setTxt('cap-leg-free', fmtBytes(disk.remaining_usable_bytes));
        setTxt('cap-leg-fifo', fmtBytes(disk.fifo_reserve_bytes));

        // 2. Exact Capacity KPIs
        const isTR = lang() === 'tr';
        const cov = data.log_coverage_5651 || {};
        if (cov.has_logs) {
            const dayWord = isTR ? 'Gün' : 'Days';
            setTxt('cap-kpi-5651-days', `${cov.active_days || cov.span_days || 0} ${dayWord}`);
            const fmtDate = (iso) => iso ? new Date(iso).toISOString().slice(0, 10) : '';
            const rangeText = (cov.earliest_at && cov.latest_at)
                ? `${fmtDate(cov.earliest_at)} → ${fmtDate(cov.latest_at)}`
                : '';
            const sealedText = `${cov.sealed_archive_count || 0} ${tr('cap_sealed_arch_short', 'mühürlü arşiv')}`;
            setTxt('cap-kpi-5651-sub', rangeText ? `${rangeText} • ${sealedText}` : sealedText);
        } else {
            setTxt('cap-kpi-5651-days', `0 ${isTR ? 'Gün' : 'Days'}`);
            setTxt('cap-kpi-5651-sub', tr('cap_no_data', 'Henüz veri yok'));
        }

        setTxt('cap-kpi-max-events', fmtCount(fc.total_event_capacity));
        setTxt('cap-kpi-rem-events', `${tr('cap_remaining_prefix', 'Kalan')}: ${fmtCount(fc.remaining_event_capacity)}`);
        setTxt('cap-kpi-bytes-event', `${fc.compressed_bytes_per_event || 0} B`);
        setTxt('cap-kpi-raw-event', `${tr('cap_raw_prefix', 'Ham')}: ${fc.raw_bytes_per_event || 0} B (${fc.compression_ratio || 1}x)`);
        setTxt('cap-kpi-daily-growth', fmtBytes(fc.daily_compressed_bytes) + '/' + tr('cap_day_short', 'gün'));
        setTxt('cap-kpi-monthly-growth', `${fmtBytes(fc.monthly_compressed_bytes)}/${tr('cap_mo_short', 'ay')} • ${fmtBytes(fc.yearly_compressed_bytes)}/${tr('cap_yr_short', 'yıl')}`);

        setTxt('cap-kpi-runway', isTR ? (fc.runway_label_tr || fc.runway_label || '-') : (fc.runway_label || '-'));
        setTxt('cap-kpi-runway-sub', isTR ? (fc.runway_sub_label_tr || fc.runway_sub_label || '') : (fc.runway_sub_label || ''));

        // Sync top-level metric cards as well
        setTxt('metric-storage-runway', isTR ? (fc.runway_label_tr || fc.runway_label || '-') : (fc.runway_label || '-'));
        setTxt('metric-storage-runway-sub', isTR ? (fc.runway_sub_label_tr || fc.runway_sub_label || '') : (fc.runway_sub_label || ''));

        // 3. ClickHouse Tables & Top Columns & Bloom Indexes
        const tblBody = document.getElementById('cap-ch-tables-body');
        if (tblBody) {
            const rows = data.clickhouse_tables || [];
            tblBody.innerHTML = rows.length ? rows.map(t => `
                <tr>
                    <td class="mono-code">${esc(t.table)}</td>
                    <td>${Number(t.rows || 0).toLocaleString()}</td>
                    <td><strong>${fmtBytes(t.bytes_on_disk)}</strong></td>
                    <td>${fmtBytes(t.uncompressed_bytes)}</td>
                    <td><span class="badge badge-success">${t.compression_ratio || 1}x</span></td>
                    <td>${t.part_count || 0}</td>
                </tr>
            `).join('') : `<tr><td colspan="6" class="text-center text-muted">${tr('cap_no_data', 'Veri yok')}</td></tr>`;
        }

        const colBody = document.getElementById('cap-ch-cols-body');
        if (colBody) {
            const cols = (data.clickhouse_columns || []).slice(0, 10);
            colBody.innerHTML = cols.length ? cols.map(c => `
                <tr>
                    <td class="mono-code">${esc(c.table)}.<strong>${esc(c.column)}</strong></td>
                    <td class="mono-code" style="font-size:11px; color:var(--text-muted);">${esc(c.type)}</td>
                    <td><strong>${fmtBytes(c.bytes_on_disk)}</strong></td>
                    <td>${fmtBytes(c.uncompressed_bytes)}</td>
                    <td>${c.compression_ratio || 1}x</td>
                    <td>${c.share_percent || 0}%</td>
                </tr>
            `).join('') : `<tr><td colspan="6" class="text-center text-muted">${tr('cap_no_data', 'Veri yok')}</td></tr>`;
        }

        const idxBody = document.getElementById('cap-ch-idx-body');
        if (idxBody) {
            const idxs = data.clickhouse_indexes || [];
            idxBody.innerHTML = idxs.length ? idxs.map(ix => `
                <tr>
                    <td class="mono-code">${esc(ix.table)}.<strong>${esc(ix.name)}</strong></td>
                    <td class="mono-code">${esc(ix.type)}</td>
                    <td>${ix.granularity}</td>
                    <td><strong>${fmtBytes(ix.bytes_on_disk)}</strong></td>
                    <td>${fmtBytes(ix.uncompressed_bytes)}</td>
                </tr>
            `).join('') : `<tr><td colspan="5" class="text-center text-muted">${tr('cap_no_data', 'Veri yok')}</td></tr>`;
        }

        // 4. Optimization Hints
        const hintsBox = document.getElementById('cap-optimization-hints');
        if (hintsBox) {
            const hints = data.optimization_hints || [];
            if (!hints.length) {
                hintsBox.innerHTML = `<div style="font-size:12px; color:var(--color-success);">${tr('cap_all_optimized', 'Depolama şeması optimize edilmiş durumda.')}</div>`;
            } else {
                const totalSave = data.estimated_savings_bytes || 0;
                hintsBox.innerHTML = `
                    <div style="font-size:12px; font-weight:600; margin-bottom:8px; color:var(--text-main);">
                        ${tr('cap_savings_potential', 'Tahmini Tasarruf Potansiyeli')}: <span style="color:#10b981;">~${fmtBytes(totalSave)}</span>
                    </div>
                    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap:8px;">
                        ${hints.map(h => `
                            <div style="padding:10px 12px; border-radius:6px; border:1px solid var(--border-color); background:rgba(255,255,255,0.02);">
                                <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                                    <strong style="font-size:12px;">${esc(isTR ? h.title_tr : h.title_en)}</strong>
                                    ${h.estimated_save_bytes > 0 ? `<span class="badge badge-success">-${fmtBytes(h.estimated_save_bytes)}</span>` : ''}
                                </div>
                                <div style="font-size:11px; color:var(--text-muted); line-height:1.4;">${esc(isTR ? h.detail_tr : h.detail_en)}</div>
                            </div>
                        `).join('')}
                    </div>
                `;
            }
        }

        // 5. PostgreSQL & 5651 Archives Tab
        const pgBody = document.getElementById('cap-pg-tables-body');
        if (pgBody) {
            const pgRows = data.postgres_tables || [];
            pgBody.innerHTML = pgRows.length ? pgRows.map(t => `
                <tr>
                    <td class="mono-code">${esc(t.table_name)}</td>
                    <td>${Number(t.live_rows || 0).toLocaleString()}</td>
                    <td><strong>${fmtBytes(t.total_bytes)}</strong></td>
                </tr>
            `).join('') : `<tr><td colspan="3" class="text-center text-muted">${tr('cap_no_data', 'Veri yok')}</td></tr>`;
        }
        const arch = data.archives || {};
        setTxt('cap-arch-dir', arch.directory || '-');
        setTxt('cap-arch-files', `${arch.file_count || 0} (${arch.timestamp_files || 0} .zd)`);
        setTxt('cap-arch-size', fmtBytes(arch.total_bytes));
        setTxt('cap-arch-custom-size', `${arch.custom_export_count || 0} (${fmtBytes(arch.custom_export_bytes)})`);
        setTxt('cap-arch-tar-size', `${arch.support_tar_count || 0} (${fmtBytes(arch.support_tar_bytes)})`);
        setTxt('cap-arch-5651-days', `${cov.active_days || 0} ${isTR ? 'gün log' : 'log days'} • ${cov.sealed_archive_days || 0} ${isTR ? 'gün mühürlü' : 'sealed days'}`);
        if (activeCapTab === 'pg') {
            window.loadStorageArtifactFiles();
        }

        // 6. Seed What-If Calculator defaults from live telemetry (once)
        const epsIn = document.getElementById('cap-sim-eps');
        const sizeIn = document.getElementById('cap-sim-bytes');
        if (epsIn && !epsIn.dataset.touched && fc.avg_eps > 0) {
            epsIn.value = Math.max(1, Math.round(fc.avg_eps));
        }
        if (sizeIn && !sizeIn.dataset.touched && fc.raw_bytes_per_event > 0) {
            sizeIn.value = Math.max(50, Math.round(fc.raw_bytes_per_event));
        }
        recalcStorageWhatIf();
    }

    window.recalcStorageWhatIf = function () {
        const eps = Math.max(1, Number(document.getElementById('cap-sim-eps')?.value) || 100);
        const rawB = Math.max(50, Number(document.getElementById('cap-sim-bytes')?.value) || 420);
        const daysGoal = Math.max(1, Number(document.getElementById('cap-sim-days')?.value) || 365);
        const profile = document.getElementById('cap-sim-profile')?.value || 'actual';

        const actualRatio = (lastCapacityData?.forecast?.compression_ratio) || 6.0;
        let ratio = actualRatio;
        if (profile === 'standard') ratio = 6.0;
        else if (profile === 'optimized') ratio = Math.max(actualRatio * 1.65, 11.0);

        const compPerEvent = rawB / Math.max(1, ratio);
        const dailyEvents = eps * 86400;
        const dailyDisk = dailyEvents * compPerEvent;
        const requiredDisk = dailyDisk * daysGoal;

        const disk = lastCapacityData?.disk || {};
        const chBytes = lastCapacityData?.consumers?.clickhouse_bytes || 0;
        const hostUsableForLogs = (Number(disk.remaining_usable_bytes) || 0) + Number(chBytes);

        const maxDaysOnHost = dailyDisk > 0 && hostUsableForLogs > 0 ? Math.floor(hostUsableForLogs / dailyDisk) : 0;
        const maxEventsOnHost = compPerEvent > 0 && hostUsableForLogs > 0 ? Math.floor(hostUsableForLogs / compPerEvent) : 0;

        const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
        setTxt('cap-sim-out-per-event', `${compPerEvent.toFixed(1)} B (${ratio.toFixed(1)}x)`);
        setTxt('cap-sim-out-daily', fmtBytes(dailyDisk) + '/' + tr('cap_day_short', 'gün'));
        setTxt('cap-sim-out-required', fmtBytes(requiredDisk));
        setTxt('cap-sim-out-host-days', maxDaysOnHost > 3650 ? '10+ ' + tr('cap_yr_short', 'yıl') : `${maxDaysOnHost} ${tr('cap_day_short', 'gün')}`);
        setTxt('cap-sim-out-host-events', fmtCount(maxEventsOnHost));

        const verdictEl = document.getElementById('cap-sim-verdict');
        if (verdictEl && hostUsableForLogs > 0) {
            if (hostUsableForLogs >= requiredDisk) {
                verdictEl.style.color = '#10b981';
                verdictEl.textContent = tr('cap_verdict_fits', 'Mevcut disk hedef saklama süresi için yeterli.');
            } else {
                const deficit = requiredDisk - hostUsableForLogs;
                verdictEl.style.color = '#f59e0b';
                verdictEl.textContent = `${tr('cap_verdict_need', 'Hedef süre için ek disk ihtiyacı')}: +${fmtBytes(deficit)}`;
            }
        }
    };

    document.addEventListener('DOMContentLoaded', () => {
        ['cap-sim-eps', 'cap-sim-bytes', 'cap-sim-days', 'cap-sim-profile'].forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.addEventListener('input', () => {
                    el.dataset.touched = '1';
                    recalcStorageWhatIf();
                });
                el.addEventListener('change', () => {
                    el.dataset.touched = '1';
                    recalcStorageWhatIf();
                });
            }
        });
        setTimeout(() => {
            if (document.getElementById('storage-capacity-planner-section')) {
                window.loadStorageCapacityPlanner();
            }
        }, 600);
    });
})();
