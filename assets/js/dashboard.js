/**
 * SecureDocs - Security Operations Dashboard Interactivity & Accessible Charts
 *
 * - Zero external CDNs; 100% CSP-compliant (no inline handlers or eval)
 * - Lazy-loads telemetry charts via IntersectionObserver
 * - Colour-blind-safe Okabe-Ito-inspired palette + data-table alternatives
 * - Live Security Events filter chips, Document search/sort/pagination,
 *   Restricted download confirmation, and CSRF-protected governance actions
 */

(function () {
    'use strict';

    const root = document.getElementById('dashboardRoot');
    if (!root) return;

    const CHARTS_URL  = root.getAttribute('data-charts-url') || '';
    const EVENTS_URL  = root.getAttribute('data-events-url') || '';
    const DOCS_URL    = root.getAttribute('data-docs-url') || '';
    const ACTIONS_URL = root.getAttribute('data-actions-url') || '';

    const PALETTE = ['#0072b2', '#d55e00', '#e69f00', '#009e73', '#cc79a7'];
    const TIER_COLORS = {
        Public: '#0072b2',
        Internal: '#009e73',
        Confidential: '#e69f00',
        Restricted: '#cc79a7',
    };

    const state = {
        chartRange: '7d',
        chartsLoaded: false,
        chartsCache: null,
        eventFilter: 'all',
        docsQuery: {
            q: '',
            classification: '',
            integrity: '',
            sort: 'updated_at',
            dir: 'desc',
            page: 1,
            per_page: 6,
        },
    };

    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') || '' : '';
    }

    function showToast(message) {
        const container = document.getElementById('toastContainer');
        if (!container) return;
        const el = document.createElement('div');
        el.className = 'toast';
        el.textContent = message;
        container.appendChild(el);
        setTimeout(() => el.remove(), 3000);
    }

    function el(tag, attrs, text) {
        const node = document.createElement(tag);
        if (attrs) {
            Object.entries(attrs).forEach(([k, v]) => {
                if (v !== null && v !== undefined) {
                    node.setAttribute(k, String(v));
                }
            });
        }
        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }
        return node;
    }

    function svgEl(tag, attrs) {
        const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
        if (attrs) {
            Object.entries(attrs).forEach(([k, v]) => {
                if (v !== null && v !== undefined) {
                    node.setAttribute(k, String(v));
                }
            });
        }
        return node;
    }

    function clearNode(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function renderEmptyChart(stage, message, hint) {
        clearNode(stage);
        const box = el('div', { class: 'empty-panel' });
        box.appendChild(el('p', null, message));
        if (hint) {
            box.appendChild(el('span', { class: 'text-muted' }, hint));
        }
        stage.appendChild(box);
    }

    function renderChartError(stage, onRetry) {
        clearNode(stage);
        const box = el('div', { class: 'empty-panel' });
        box.appendChild(el('p', null, 'Unable to load chart telemetry.'));
        const btn = el('button', { type: 'button', class: 'btn btn-secondary btn-sm' }, 'Retry');
        btn.addEventListener('click', onRetry);
        box.appendChild(btn);
        stage.appendChild(box);
    }

    function buildDataTable(headers, rows) {
        const table = el('table', { class: 'data-table' });
        const thead = el('thead');
        const trH = el('tr');
        headers.forEach((h) => trH.appendChild(el('th', { scope: 'col' }, h)));
        thead.appendChild(trH);
        table.appendChild(thead);

        const tbody = el('tbody');
        if (!rows.length) {
            const trE = el('tr');
            const tdE = el('td', { colspan: headers.length, class: 'empty-state' }, 'No records in selected window.');
            trE.appendChild(tdE);
            tbody.appendChild(trE);
        } else {
            rows.forEach((row) => {
                const tr = el('tr');
                row.forEach((cell) => tr.appendChild(el('td', null, cell)));
                tbody.appendChild(tr);
            });
        }
        table.appendChild(tbody);
        return table;
    }

    function attachTooltip(stage, target, labelText) {
        target.setAttribute('tabindex', '0');
        target.setAttribute('aria-label', labelText);
        let tip = null;

        function show(ev) {
            if (tip) tip.remove();
            tip = el('div', { class: 'chart-tooltip', role: 'status' }, labelText);
            stage.appendChild(tip);
            const rect = stage.getBoundingClientRect();
            const tRect = target.getBoundingClientRect();
            const left = Math.min(rect.width - tip.offsetWidth - 8, Math.max(4, (tRect.left - rect.left) + (tRect.width / 2) - (tip.offsetWidth / 2)));
            const top = Math.max(4, (tRect.top - rect.top) - tip.offsetHeight - 6);
            tip.style.left = `${left}px`;
            tip.style.top = `${top}px`;
        }

        function hide() {
            if (tip) {
                tip.remove();
                tip = null;
            }
        }

        target.addEventListener('mouseenter', show);
        target.addEventListener('focus', show);
        target.addEventListener('mouseleave', hide);
        target.addEventListener('blur', hide);
    }

    // -------------------------------------------------------------------------
    // Chart 1: Failed Logins & Unauthorized Attempts (Stacked Bar Chart)
    // -------------------------------------------------------------------------
    function renderTimeseriesChart(ts) {
        const stage = document.getElementById('chartTimeseriesStage');
        const tableWrap = document.getElementById('chartTimeseriesTable');
        if (!stage || !tableWrap) return;

        const labels = ts.labels || [];
        const datasets = ts.datasets || [];

        // Build accessible table alternative
        clearNode(tableWrap);
        const tblHeaders = ['Window', ...datasets.map((d) => d.label), 'Total'];
        const tblRows = labels.map((lbl, idx) => {
            let sum = 0;
            const vals = datasets.map((d) => {
                const v = Number(d.values[idx] || 0);
                sum += v;
                return String(v);
            });
            return [lbl, ...vals, String(sum)];
        });
        tableWrap.appendChild(buildDataTable(tblHeaders, tblRows));

        if (!ts.has_data) {
            renderEmptyChart(stage, 'No failed logins or unauthorized attempts in this window.', 'Zero security rejections recorded.');
            return;
        }

        clearNode(stage);
        const wrap = el('div', { class: 'chart-canvas-wrap' });
        const w = Math.max(480, labels.length * 24 + 50);
        const h = 190;
        const padL = 36;
        const padB = 26;
        const padT = 12;
        const chartH = h - padB - padT;
        const colW = (w - padL - 12) / Math.max(1, labels.length);
        const barW = Math.max(8, Math.min(22, colW * 0.68));

        let maxStack = 1;
        labels.forEach((_, idx) => {
            const sum = datasets.reduce((acc, d) => acc + Number(d.values[idx] || 0), 0);
            if (sum > maxStack) maxStack = sum;
        });

        const svg = svgEl('svg', {
            viewBox: `0 0 ${w} ${h}`,
            width: '100%',
            height: h,
            role: 'img',
            'aria-label': 'Stacked bar chart of failed logins and unauthorized attempts',
        });

        // Horizontal gridlines (0, mid, max)
        [0, 0.5, 1].forEach((ratio) => {
            const y = padT + chartH - (ratio * chartH);
            svg.appendChild(svgEl('line', {
                x1: padL, y1: y, x2: w - 8, y2: y,
                stroke: 'var(--border-color)', 'stroke-dasharray': ratio > 0 ? '3 3' : null,
            }));
            const lbl = svgEl('text', {
                x: padL - 6, y: y + 4, 'text-anchor': 'end',
                fill: 'var(--text-muted)', 'font-size': '11',
            });
            lbl.textContent = String(Math.round(maxStack * ratio));
            svg.appendChild(lbl);
        });

        const labelStep = Math.max(1, Math.ceil(labels.length / 8));
        labels.forEach((lbl, idx) => {
            const x = padL + idx * colW + (colW - barW) / 2;
            let yCursor = padT + chartH;
            const breakdown = [];

            datasets.forEach((ds, dIdx) => {
                const val = Number(ds.values[idx] || 0);
                if (val <= 0) return;
                const segH = Math.max(2, (val / maxStack) * chartH);
                yCursor -= segH;
                const rect = svgEl('rect', {
                    x: x.toFixed(1),
                    y: yCursor.toFixed(1),
                    width: barW.toFixed(1),
                    height: segH.toFixed(1),
                    rx: 2,
                    fill: PALETTE[dIdx % PALETTE.length],
                });
                svg.appendChild(rect);
                breakdown.push(`${ds.label}: ${val}`);
            });

            if (breakdown.length) {
                const hit = svgEl('rect', {
                    x: (padL + idx * colW).toFixed(1),
                    y: padT,
                    width: colW.toFixed(1),
                    height: chartH,
                    fill: 'transparent',
                });
                svg.appendChild(hit);
                attachTooltip(stage, hit, `${lbl} — ${breakdown.join(', ')}`);
            }

            if (idx % labelStep === 0 || idx === labels.length - 1) {
                const t = svgEl('text', {
                    x: (x + barW / 2).toFixed(1),
                    y: h - 6,
                    'text-anchor': 'middle',
                    fill: 'var(--text-muted)',
                    'font-size': '11',
                });
                t.textContent = lbl;
                svg.appendChild(t);
            }
        });

        wrap.appendChild(svg);
        stage.appendChild(wrap);

        const legend = el('div', { class: 'chart-legend' });
        datasets.forEach((ds, dIdx) => {
            const item = el('span', { class: 'legend-item' });
            const sw = el('span', { class: 'legend-swatch' });
            sw.style.backgroundColor = PALETTE[dIdx % PALETTE.length];
            item.appendChild(sw);
            item.appendChild(document.createTextNode(ds.label));
            legend.appendChild(item);
        });
        stage.appendChild(legend);
    }

    // -------------------------------------------------------------------------
    // Chart 2: Access Activity by Hour Heatmap (7 Days x 24 Hours)
    // -------------------------------------------------------------------------
    function renderHeatmapChart(hm) {
        const stage = document.getElementById('chartHeatmapStage');
        const tableWrap = document.getElementById('chartHeatmapTable');
        const subtitle = document.getElementById('heatmapSubtitle');
        if (!stage || !tableWrap) return;

        const rows = hm.rows || [];
        if (subtitle) {
            subtitle.textContent = `Off-hours (22:00–05:59): ${hm.off_hours_total || 0} events in last 7d`;
        }

        clearNode(tableWrap);
        const tblHeaders = ['Day', 'Total', 'Off-Hours (22–05)', 'Peak Hour'];
        const tblRows = rows.map((r) => {
            const hrs = r.hours || [];
            const total = hrs.reduce((a, b) => a + Number(b || 0), 0);
            const off = hrs.reduce((a, b, h) => a + ((h < 6 || h >= 22) ? Number(b || 0) : 0), 0);
            let peakH = 0;
            let peakV = -1;
            hrs.forEach((v, h) => {
                if (Number(v) > peakV) { peakV = Number(v); peakH = h; }
            });
            return [r.label, String(total), String(off), `${String(peakH).padStart(2, '0')}:00 (${Math.max(0, peakV)})`];
        });
        tableWrap.appendChild(buildDataTable(tblHeaders, tblRows));

        if (!hm.has_data) {
            renderEmptyChart(stage, 'No access activity recorded in the last 7 days.', 'Events appear as users sign in and view documents.');
            return;
        }

        clearNode(stage);
        const maxV = Math.max(1, Number(hm.max_value || 1));
        const wrap = el('div', { class: 'heatmap-wrap' });

        rows.forEach((r) => {
            const rowEl = el('div', { class: 'heatmap-row' });
            rowEl.appendChild(el('span', { class: 'heatmap-day' }, r.label.slice(0, 3)));
            (r.hours || []).forEach((cnt, hr) => {
                const isOff = hr < 6 || hr >= 22;
                const intensity = Number(cnt) / maxV;
                const cell = el('div', {
                    class: 'heatmap-cell' + (isOff ? ' heatmap-cell--offhours' : ''),
                });
                if (cnt > 0) {
                    const alpha = (0.22 + intensity * 0.78).toFixed(2);
                    cell.style.backgroundColor = isOff
                        ? `rgba(213, 94, 0, ${alpha})`
                        : `rgba(0, 114, 178, ${alpha})`;
                }
                attachTooltip(stage, cell, `${r.label} ${String(hr).padStart(2, '0')}:00 — ${cnt} event(s)${isOff ? ' [Off-hours]' : ''}`);
                rowEl.appendChild(cell);
            });
            wrap.appendChild(rowEl);
        });

        const hrRow = el('div', { class: 'heatmap-hours' });
        hrRow.appendChild(el('span', null, ''));
        for (let h = 0; h < 24; h++) {
            hrRow.appendChild(el('span', null, h % 4 === 0 ? String(h).padStart(2, '0') : ''));
        }
        wrap.appendChild(hrRow);
        stage.appendChild(wrap);

        const legend = el('div', { class: 'chart-legend' });
        const i1 = el('span', { class: 'legend-item' });
        const s1 = el('span', { class: 'legend-swatch' }); s1.style.backgroundColor = '#0072b2';
        i1.appendChild(s1); i1.appendChild(document.createTextNode('Business Hours'));
        const i2 = el('span', { class: 'legend-item' });
        const s2 = el('span', { class: 'legend-swatch' }); s2.style.backgroundColor = '#d55e00';
        i2.appendChild(s2); i2.appendChild(document.createTextNode('Off-Hours (22:00–05:59)'));
        legend.appendChild(i1); legend.appendChild(i2);
        stage.appendChild(legend);
    }

    // -------------------------------------------------------------------------
    // Chart 3: Documents by Classification Tier (Counts + % + No-Data vs Zero)
    // -------------------------------------------------------------------------
    function renderClassificationChart(cb) {
        const stage = document.getElementById('chartClassificationStage');
        const tableWrap = document.getElementById('chartClassificationTable');
        if (!stage || !tableWrap) return;

        const items = cb.items || [];
        clearNode(tableWrap);
        tableWrap.appendChild(buildDataTable(
            ['Classification Tier', 'Documents', 'Share (%)', 'State'],
            items.map((it) => [it.tier, String(it.count), `${it.percent}%`, it.is_zero ? 'Zero in scope' : (cb.has_data ? 'Active' : 'No data')])
        ));

        if (!cb.has_data) {
            renderEmptyChart(stage, 'No documents available in your scope.', 'Upload a document or request access from your Department Head.');
            return;
        }

        clearNode(stage);
        const list = el('div', { class: 'bar-chart' });
        items.forEach((it) => {
            const row = el('div', { class: 'bar-row' });
            row.appendChild(el('span', null, it.tier));

            const track = el('div', { class: 'bar-track' });
            const fill = el('div', { class: 'bar-fill' });
            fill.style.width = `${Math.max(it.count > 0 ? 3 : 0, it.percent)}%`;
            fill.style.backgroundColor = TIER_COLORS[it.tier] || '#0072b2';
            track.appendChild(fill);
            row.appendChild(track);

            const stat = el('span', { class: 'mono' }, it.is_zero ? '0 (0%)' : `${it.count} (${it.percent}%)`);
            row.appendChild(stat);
            list.appendChild(row);
        });
        stage.appendChild(list);
    }

    // -------------------------------------------------------------------------
    // Chart 4: Integrity Check History Timeline
    // -------------------------------------------------------------------------
    function renderIntegrityChart(ih) {
        const stage = document.getElementById('chartIntegrityStage');
        const tableWrap = document.getElementById('chartIntegrityTable');
        const subtitle = document.getElementById('integrityLastRunLabel');
        if (!stage || !tableWrap) return;

        const timeline = ih.timeline || [];
        if (subtitle) {
            subtitle.textContent = ih.last_run
                ? `Last run: ${ih.last_run.ran_at} (${ih.last_run.actor})`
                : 'No verification runs recorded yet';
        }

        clearNode(tableWrap);
        tableWrap.appendChild(buildDataTable(
            ['Run Time', 'Type', 'Passed', 'Failed', 'Actor'],
            timeline.map((r) => [r.ran_at, r.run_type, String(r.passed), String(r.failed), r.actor])
        ));

        if (!ih.has_data) {
            renderEmptyChart(stage, 'No SHA-256 verification runs logged yet.', 'Run an integrity check to establish a baseline.');
            return;
        }

        clearNode(stage);
        const wrap = el('div', { class: 'chart-canvas-wrap' });
        const w = Math.max(440, timeline.length * 36 + 44);
        const h = 180;
        const padL = 34;
        const padB = 26;
        const padT = 12;
        const chartH = h - padB - padT;
        const colW = (w - padL - 10) / timeline.length;
        const barW = Math.max(10, Math.min(24, colW * 0.65));
        const maxTotal = Math.max(1, ...timeline.map((r) => Number(r.total || 0)));

        const svg = svgEl('svg', {
            viewBox: `0 0 ${w} ${h}`,
            width: '100%',
            height: h,
            role: 'img',
            'aria-label': 'SHA-256 integrity verification run history',
        });

        timeline.forEach((r, idx) => {
            const x = padL + idx * colW + (colW - barW) / 2;
            const passH = (Number(r.passed || 0) / maxTotal) * chartH;
            const failH = (Number(r.failed || 0) / maxTotal) * chartH;

            if (passH > 0) {
                svg.appendChild(svgEl('rect', {
                    x: x.toFixed(1),
                    y: (padT + chartH - passH).toFixed(1),
                    width: barW.toFixed(1),
                    height: passH.toFixed(1),
                    fill: '#009e73',
                    rx: 2,
                }));
            }
            if (failH > 0) {
                svg.appendChild(svgEl('rect', {
                    x: x.toFixed(1),
                    y: (padT + chartH - passH - failH).toFixed(1),
                    width: barW.toFixed(1),
                    height: failH.toFixed(1),
                    fill: '#d55e00',
                    rx: 2,
                }));
            }

            const hit = svgEl('rect', {
                x: (padL + idx * colW).toFixed(1),
                y: padT,
                width: colW.toFixed(1),
                height: chartH,
                fill: 'transparent',
            });
            svg.appendChild(hit);
            attachTooltip(stage, hit, `${r.ran_at}: ${r.passed} passed, ${r.failed} failed (${r.run_type})`);

            if (idx % Math.max(1, Math.ceil(timeline.length / 6)) === 0 || idx === timeline.length - 1) {
                const t = svgEl('text', {
                    x: (x + barW / 2).toFixed(1),
                    y: h - 6,
                    'text-anchor': 'middle',
                    fill: 'var(--text-muted)',
                    'font-size': '10',
                });
                t.textContent = r.label;
                svg.appendChild(t);
            }
        });

        wrap.appendChild(svg);
        stage.appendChild(wrap);
    }

    async function loadCharts(range) {
        if (!CHARTS_URL) return;
        state.chartRange = range || state.chartRange;

        try {
            const resp = await fetch(`${CHARTS_URL}?range=${encodeURIComponent(state.chartRange)}`, {
                headers: { Accept: 'application/json' },
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) {
                throw new Error(data.error || 'Chart API error');
            }
            state.chartsLoaded = true;
            state.chartsCache = data.charts;
            renderTimeseriesChart(data.charts.security_timeseries);
            renderHeatmapChart(data.charts.access_heatmap);
            renderClassificationChart(data.charts.classification_breakdown);
            renderIntegrityChart(data.charts.integrity_history);
        } catch (_err) {
            ['chartTimeseriesStage', 'chartHeatmapStage', 'chartClassificationStage', 'chartIntegrityStage'].forEach((id) => {
                const st = document.getElementById(id);
                if (st) renderChartError(st, () => loadCharts(state.chartRange));
            });
        }
    }

    function initLazyCharts() {
        const grid = document.getElementById('chartsGrid');
        if (!grid) return;

        if ('IntersectionObserver' in window) {
            const obs = new IntersectionObserver((entries) => {
                if (entries.some((e) => e.isIntersecting) && !state.chartsLoaded) {
                    obs.disconnect();
                    loadCharts(state.chartRange);
                }
            }, { rootMargin: '120px' });
            obs.observe(grid);
        } else {
            loadCharts(state.chartRange);
        }

        document.querySelectorAll('[data-chart-range]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const r = btn.getAttribute('data-chart-range') || '7d';
                document.querySelectorAll('[data-chart-range]').forEach((b) => {
                    const active = b === btn;
                    b.classList.toggle('is-active', active);
                    b.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                loadCharts(r);
            });
        });

        document.querySelectorAll('[data-toggle-table]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const key = btn.getAttribute('data-toggle-table');
                const map = {
                    timeseries: 'chartTimeseriesTable',
                    heatmap: 'chartHeatmapTable',
                    classification: 'chartClassificationTable',
                    integrity: 'chartIntegrityTable',
                };
                const tbl = document.getElementById(map[key] || '');
                if (!tbl) return;
                const hidden = tbl.classList.toggle('is-hidden');
                btn.setAttribute('aria-expanded', hidden ? 'false' : 'true');
            });
        });
    }

    // -------------------------------------------------------------------------
    // Security Events Live Feed
    // -------------------------------------------------------------------------
    function renderEventsFeed(items) {
        const feed = document.getElementById('securityEventsFeed');
        if (!feed) return;
        clearNode(feed);

        if (!items || !items.length) {
            const li = el('li', { class: 'empty-panel' });
            li.appendChild(el('p', null, 'No security events match this filter.'));
            feed.appendChild(li);
            return;
        }

        items.forEach((ev) => {
            const sev = String(ev.severity || 'INFO').toLowerCase();
            const li = el('li', { class: `event-row event-row--${sev}` });

            const top = el('div', { class: 'event-row-top' });
            const badgeClass = ev.severity === 'CRITICAL' ? 'badge-compromised' : (ev.severity === 'WARNING' ? 'badge-warning' : 'badge-verified');
            top.appendChild(el('span', { class: `badge ${badgeClass}` }, ev.severity));
            top.appendChild(el('span', { class: 'event-action mono' }, ev.action));
            top.appendChild(el('span', { class: 'event-time', title: ev.timestamp }, ev.timestamp_rel));
            li.appendChild(top);

            const meta = el('div', { class: 'event-row-meta' });
            const actorSpan = el('span');
            actorSpan.appendChild(document.createTextNode('Actor: '));
            actorSpan.appendChild(el('strong', { class: 'mono' }, ev.actor));
            meta.appendChild(actorSpan);

            const resSpan = el('span');
            resSpan.appendChild(document.createTextNode('Resource: '));
            if (ev.resource_url) {
                resSpan.appendChild(el('a', { href: ev.resource_url, class: 'mono' }, ev.resource));
            } else {
                resSpan.appendChild(el('span', { class: 'mono' }, ev.resource));
            }
            meta.appendChild(resSpan);

            const resultSpan = el('span');
            resultSpan.appendChild(document.createTextNode('Result: '));
            resultSpan.appendChild(el('strong', null, ev.result));
            meta.appendChild(resultSpan);

            li.appendChild(meta);
            feed.appendChild(li);
        });
    }

    async function fetchEvents(filter) {
        if (!EVENTS_URL) return;
        state.eventFilter = filter || state.eventFilter;
        try {
            const resp = await fetch(`${EVENTS_URL}?filter=${encodeURIComponent(state.eventFilter)}&limit=10`, {
                headers: { Accept: 'application/json' },
            });
            const data = await resp.json();
            if (resp.ok && data.ok) {
                renderEventsFeed(data.events.items);
            }
        } catch (_err) {
            showToast('Could not refresh security events.');
        }
    }

    function initEventsFeed() {
        document.querySelectorAll('[data-event-filter]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const f = btn.getAttribute('data-event-filter') || 'all';
                document.querySelectorAll('[data-event-filter]').forEach((b) => {
                    const active = b === btn;
                    b.classList.toggle('is-active', active);
                    b.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                fetchEvents(f);
            });
        });

        const refreshBtn = document.getElementById('refreshEventsBtn');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => fetchEvents(state.eventFilter));
        }

        setInterval(() => {
            if (!document.hidden) {
                fetchEvents(state.eventFilter);
            }
        }, 45000);
    }

    // -------------------------------------------------------------------------
    // Authorized Documents Table (Search, Sort, Pagination, Restricted Modal)
    // -------------------------------------------------------------------------
    function renderDocumentsTable(payload) {
        const tbody = document.getElementById('dashboardDocsBody');
        const info = document.getElementById('docsPaginationInfo');
        const pageLbl = document.getElementById('docsPageLabel');
        const prevBtn = document.getElementById('docsPrevPage');
        const nextBtn = document.getElementById('docsNextPage');
        if (!tbody) return;

        clearNode(tbody);
        const items = payload.items || [];

        if (!items.length) {
            const tr = el('tr');
            const td = el('td', { colspan: '7', class: 'empty-cell' });
            const box = el('div', { class: 'empty-panel' });
            box.appendChild(el('p', null, 'No authorized documents match your filter criteria.'));
            td.appendChild(box);
            tr.appendChild(td);
            tbody.appendChild(tr);
        } else {
            items.forEach((doc) => {
                const tr = el('tr', doc.integrity_status === 'Compromised' ? { class: 'row-compromised' } : null);

                const tdTitle = el('td');
                tdTitle.appendChild(el('a', { href: doc.view_url, class: 'doc-title-link' }, doc.title));
                tdTitle.appendChild(el('span', { class: 'cell-sub mono' }, `${doc.document_code} · ${doc.department_code} · ${doc.current_version_label}`));
                tr.appendChild(tdTitle);

                const tdTier = el('td');
                tdTier.appendChild(el('span', { class: `badge badge-${doc.classification.toLowerCase()}` }, doc.classification));
                tr.appendChild(tdTier);

                tr.appendChild(el('td', null, doc.owner_name));

                const tdMod = el('td');
                tdMod.appendChild(el('span', { title: doc.updated_at }, doc.updated_rel));
                tr.appendChild(tdMod);

                const tdChk = el('td');
                tdChk.appendChild(el('span', { title: doc.last_verified_at }, doc.last_verified_rel));
                tr.appendChild(tdChk);

                const tdInt = el('td');
                const intCls = doc.integrity_status === 'Verified' ? 'badge-verified' : (doc.integrity_status === 'Compromised' ? 'badge-compromised' : 'badge-unverified');
                tdInt.appendChild(el('span', { class: `badge ${intCls}` }, doc.integrity_status === 'Compromised' ? 'COMPROMISED' : doc.integrity_status));
                tr.appendChild(tdInt);

                const tdAct = el('td');
                const actWrap = el('div', { class: 'table-actions' });
                actWrap.appendChild(el('a', { href: doc.view_url, class: 'btn btn-primary btn-sm' }, 'Details'));
                if (doc.can_download) {
                    actWrap.appendChild(el('a', {
                        href: doc.download_url,
                        class: 'btn btn-secondary btn-sm',
                        'data-download-btn': '',
                        'data-doc-title': doc.title,
                        'data-requires-confirm': doc.requires_confirm ? '1' : '0',
                        title: 'Audited download action',
                    }, 'Download'));
                }
                tdAct.appendChild(actWrap);
                tr.appendChild(tdAct);

                tbody.appendChild(tr);
            });
        }

        if (info) {
            info.textContent = `Showing ${items.length} of ${payload.total} records · Downloads are logged`;
        }
        if (pageLbl) {
            pageLbl.textContent = `Page ${payload.page} / ${payload.total_pages}`;
        }
        if (prevBtn) prevBtn.disabled = payload.page <= 1;
        if (nextBtn) nextBtn.disabled = payload.page >= payload.total_pages;
    }

    async function fetchDocuments() {
        if (!DOCS_URL) return;
        const params = new URLSearchParams(state.docsQuery);
        try {
            const resp = await fetch(`${DOCS_URL}?${params.toString()}`, {
                headers: { Accept: 'application/json' },
            });
            const data = await resp.json();
            if (resp.ok && data.ok) {
                renderDocumentsTable(data.documents);
            }
        } catch (_err) {
            showToast('Unable to update documents table.');
        }
    }

    function initDocumentsTable() {
        const search = document.getElementById('docSearchInput');
        const clsSel = document.getElementById('docClassFilter');
        const intSel = document.getElementById('docIntegrityFilter');
        const prevBtn = document.getElementById('docsPrevPage');
        const nextBtn = document.getElementById('docsNextPage');

        let timer = null;
        if (search) {
            search.addEventListener('input', () => {
                clearTimeout(timer);
                timer = setTimeout(() => {
                    state.docsQuery.q = search.value.trim();
                    state.docsQuery.page = 1;
                    fetchDocuments();
                }, 250);
            });
        }
        if (clsSel) {
            clsSel.addEventListener('change', () => {
                state.docsQuery.classification = clsSel.value;
                state.docsQuery.page = 1;
                fetchDocuments();
            });
        }
        if (intSel) {
            intSel.addEventListener('change', () => {
                state.docsQuery.integrity = intSel.value;
                state.docsQuery.page = 1;
                fetchDocuments();
            });
        }

        document.querySelectorAll('.sort-btn[data-sort]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const col = btn.getAttribute('data-sort') || 'updated_at';
                if (state.docsQuery.sort === col) {
                    state.docsQuery.dir = state.docsQuery.dir === 'asc' ? 'desc' : 'asc';
                } else {
                    state.docsQuery.sort = col;
                    state.docsQuery.dir = 'desc';
                }
                document.querySelectorAll('.sort-btn').forEach((b) => b.classList.remove('is-sorted'));
                btn.classList.add('is-sorted');
                fetchDocuments();
            });
        });

        if (prevBtn) {
            prevBtn.addEventListener('click', () => {
                if (state.docsQuery.page > 1) {
                    state.docsQuery.page--;
                    fetchDocuments();
                }
            });
        }
        if (nextBtn) {
            nextBtn.addEventListener('click', () => {
                state.docsQuery.page++;
                fetchDocuments();
            });
        }

        // Restricted Document Download Confirmation Modal
        const modal = document.getElementById('restrictedDownloadModal');
        const docTitleEl = document.getElementById('restrictedModalDocTitle');
        const confirmBtn = document.getElementById('confirmRestrictedDownloadBtn');
        const cancelBtn = document.getElementById('cancelRestrictedDownloadBtn');
        const tbody = document.getElementById('dashboardDocsBody');

        if (tbody && modal && confirmBtn && cancelBtn) {
            tbody.addEventListener('click', (ev) => {
                const link = ev.target.closest('[data-download-btn]');
                if (!link) return;
                if (link.getAttribute('data-requires-confirm') === '1') {
                    ev.preventDefault();
                    if (docTitleEl) docTitleEl.textContent = link.getAttribute('data-doc-title') || 'this document';
                    confirmBtn.setAttribute('href', link.getAttribute('href') || '#');
                    modal.classList.remove('is-hidden');
                    confirmBtn.focus();
                }
            });

            confirmBtn.addEventListener('click', () => modal.classList.add('is-hidden'));
            cancelBtn.addEventListener('click', () => modal.classList.add('is-hidden'));
        }
    }

    // -------------------------------------------------------------------------
    // Actionable Governance & Session Revocation
    // -------------------------------------------------------------------------
    async function postDashboardAction(payload) {
        const resp = await fetch(ACTIONS_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
                Accept: 'application/json',
            },
            body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
            throw new Error(data.error || 'Action failed');
        }
        return data;
    }

    function initActions() {
        document.addEventListener('click', async (ev) => {
            const govBtn = ev.target.closest('[data-gov-action]');
            if (govBtn) {
                const action = govBtn.getAttribute('data-gov-action');
                govBtn.disabled = true;
                try {
                    if (action === 'resolve_access_request') {
                        const res = await postDashboardAction({
                            action,
                            request_id: Number(govBtn.getAttribute('data-request-id')),
                            decision: govBtn.getAttribute('data-decision'),
                        });
                        showToast(res.message);
                        const item = govBtn.closest('.queue-item');
                        if (item) item.remove();
                    } else if (action === 'unlock_account') {
                        const res = await postDashboardAction({
                            action,
                            user_id: Number(govBtn.getAttribute('data-user-id')),
                        });
                        showToast(res.message);
                        const item = govBtn.closest('.queue-item');
                        if (item) item.remove();
                    }
                } catch (err) {
                    showToast(err.message);
                    govBtn.disabled = false;
                }
                return;
            }

            const revBtn = ev.target.closest('[data-revoke-session]');
            if (revBtn) {
                const isCurrent = revBtn.getAttribute('data-is-current') === '1';
                if (isCurrent && !window.confirm('Revoking your current session will sign you out immediately. Continue?')) {
                    return;
                }
                revBtn.disabled = true;
                try {
                    const res = await postDashboardAction({
                        action: 'revoke_session',
                        session_pk: Number(revBtn.getAttribute('data-revoke-session')),
                    });
                    showToast(res.message);
                    if (res.self_revoked) {
                        window.location.href = document.body.getAttribute('data-logout-url') || 'login.php';
                        return;
                    }
                    const row = revBtn.closest('.session-item');
                    if (row) row.remove();
                } catch (err) {
                    showToast(err.message);
                    revBtn.disabled = false;
                }
            }
        });
    }

    function initAccountSessionCountdown() {
        const elTimer = document.getElementById('accountSessionCountdown');
        if (!elTimer) return;
        let secs = parseInt(elTimer.getAttribute('data-seconds') || '900', 10);
        const render = () => {
            const s = Math.max(0, secs);
            const mm = String(Math.floor(s / 60)).padStart(2, '0');
            const ss = String(s % 60).padStart(2, '0');
            elTimer.textContent = `${mm}:${ss}`;
        };
        render();
        setInterval(() => {
            secs = Math.max(0, secs - 1);
            render();
        }, 1000);
    }

    function initGovernanceTabs() {
        const tabs = root.querySelectorAll('[data-gov-tab]');
        const panels = root.querySelectorAll('[data-gov-panel]');
        if (!tabs.length || !panels.length) return;

        tabs.forEach((tab) => {
            tab.addEventListener('click', () => {
                const target = tab.getAttribute('data-gov-tab');
                tabs.forEach((t) => {
                    const active = t === tab;
                    t.classList.toggle('is-active', active);
                    t.setAttribute('aria-selected', active ? 'true' : 'false');
                });
                panels.forEach((p) => {
                    p.classList.toggle('is-hidden', p.getAttribute('data-gov-panel') !== target);
                });
            });
        });
    }

    initLazyCharts();
    initEventsFeed();
    initDocumentsTable();
    initActions();
    initAccountSessionCountdown();
    initGovernanceTabs();
})();
