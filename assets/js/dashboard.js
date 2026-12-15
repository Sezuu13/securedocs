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
    function renderTimeseriesChart(ts, hiddenSeries) {
        const stage = document.getElementById('chartTimeseriesStage');
        const tableWrap = document.getElementById('chartTimeseriesTable');
        if (!stage || !tableWrap) return;

        const labels = ts.labels || [];
        const datasets = ts.datasets || [];
        const hiddenSet = hiddenSeries instanceof Set ? hiddenSeries : new Set();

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

        if (!ts || !ts.has_data) {
            renderEmptyChart(stage, 'No failed logins or unauthorized attempts in this window.', 'Zero security rejections recorded.');
            return;
        }

        clearNode(stage);

        // Compute per-series totals, overall total, and peak bucket
        const visibleDatasets = datasets.filter((_, i) => !hiddenSet.has(i));
        const activeDatasets = visibleDatasets.length ? visibleDatasets : datasets;
        const seriesTotals = datasets.map((ds) =>
            (ds.values || []).reduce((acc, v) => acc + Number(v || 0), 0)
        );
        const totalEvents = activeDatasets.reduce(
            (acc, ds) => acc + (ds.values || []).reduce((s, v) => s + Number(v || 0), 0),
            0
        );

        let peakIdx = -1;
        let peakVal = 0;
        let maxStack = 1;
        labels.forEach((_, idx) => {
            const sum = activeDatasets.reduce((acc, d) => acc + Number(d.values[idx] || 0), 0);
            if (sum > peakVal) {
                peakVal = sum;
                peakIdx = idx;
            }
            if (sum > maxStack) maxStack = sum;
        });

        let topSeriesIdx = -1;
        let topSeriesVal = 0;
        seriesTotals.forEach((tot, i) => {
            if (!hiddenSet.has(i) && tot > topSeriesVal) {
                topSeriesVal = tot;
                topSeriesIdx = i;
            }
        });

        // Summary KPI strip above chart
        const summary = el('div', { class: 'ts-summary-strip' });
        const statTotal = el('div', { class: 'ts-stat' });
        statTotal.appendChild(el('span', { class: 'ts-stat-label' }, 'Total'));
        statTotal.appendChild(el('strong', { class: 'ts-stat-value' }, String(totalEvents)));
        summary.appendChild(statTotal);

        const statPeak = el('div', { class: 'ts-stat' });
        statPeak.appendChild(el('span', { class: 'ts-stat-label' }, 'Peak'));
        statPeak.appendChild(
            el('strong', { class: 'ts-stat-value' }, peakIdx >= 0 ? `${labels[peakIdx]} (${peakVal})` : '—')
        );
        summary.appendChild(statPeak);

        const statTop = el('div', { class: 'ts-stat' });
        statTop.appendChild(el('span', { class: 'ts-stat-label' }, 'Top Type'));
        const topValWrap = el('strong', { class: 'ts-stat-value ts-stat-value--dot' });
        if (topSeriesIdx >= 0) {
            const dot = el('span', { class: 'legend-swatch' });
            dot.style.backgroundColor = PALETTE[topSeriesIdx % PALETTE.length];
            topValWrap.appendChild(dot);
            topValWrap.appendChild(document.createTextNode(datasets[topSeriesIdx].label));
        } else {
            topValWrap.textContent = 'None';
        }
        statTop.appendChild(topValWrap);
        summary.appendChild(statTop);
        stage.appendChild(summary);

        // Size SVG to actual container width & available height so fonts & bars stay crisp
        const stageW = stage.clientWidth || 380;
        const w = Math.max(240, Math.floor(stageW));
        const availH = stage.clientHeight ? Math.max(204, stage.clientHeight - 110) : 204;
        const h = Math.min(360, availH);
        const padL = 28;
        const padR = 10;
        const padT = 14;
        const padB = 26;
        const plotW = w - padL - padR;
        const chartH = h - padT - padB;
        const colW = plotW / Math.max(1, labels.length);
        const barW = Math.max(6, Math.min(22, colW * 0.62));

        // Clean integer Y-axis ticks (no duplicate 0, 1, 1 when maxStack === 1)
        const rawTicks = maxStack <= 3
            ? Array.from({ length: maxStack + 1 }, (_, i) => i)
            : [0, Math.round(maxStack / 3), Math.round((maxStack * 2) / 3), maxStack];
        const yTicks = [...new Set(rawTicks)];
        const yMax = Math.max(1, yTicks[yTicks.length - 1]);

        const wrap = el('div', { class: 'chart-canvas-wrap' });
        const svg = svgEl('svg', {
            viewBox: `0 0 ${w} ${h}`,
            width: '100%',
            height: h,
            class: 'ts-svg',
            role: 'img',
            'aria-label': 'Stacked bar chart of failed logins and unauthorized attempts',
        });

        // Horizontal gridlines & integer Y labels
        yTicks.forEach((tick) => {
            const ratio = tick / yMax;
            const y = padT + chartH - (ratio * chartH);
            svg.appendChild(svgEl('line', {
                x1: padL,
                y1: y.toFixed(1),
                x2: w - padR,
                y2: y.toFixed(1),
                stroke: 'var(--border-color)',
                'stroke-width': tick === 0 ? '1.2' : '1',
                'stroke-dasharray': tick > 0 ? '3 3' : null,
                opacity: tick === 0 ? '0.9' : '0.65',
            }));
            const lbl = svgEl('text', {
                x: padL - 6,
                y: (y + 3.5).toFixed(1),
                'text-anchor': 'end',
                fill: 'var(--text-muted)',
                'font-size': '10.5',
            });
            lbl.textContent = String(tick);
            svg.appendChild(lbl);
        });

        // Compute evenly spaced X-axis label indices without overlap
        const maxLabels = Math.max(4, Math.floor(plotW / 46));
        const labelStep = Math.max(1, Math.ceil(labels.length / maxLabels));

        labels.forEach((lbl, idx) => {
            const colX = padL + idx * colW;
            const barX = colX + (colW - barW) / 2;

            // Hover highlight column (behind bar)
            const hoverBg = svgEl('rect', {
                x: colX.toFixed(1),
                y: padT,
                width: colW.toFixed(1),
                height: chartH,
                rx: 4,
                class: 'ts-col-hover',
            });
            svg.appendChild(hoverBg);

            let yCursor = padT + chartH;
            const breakdown = [];
            let bucketSum = 0;

            const activeSegs = [];
            datasets.forEach((ds, dIdx) => {
                if (hiddenSet.has(dIdx)) return;
                const val = Number(ds.values[idx] || 0);
                if (val <= 0) return;
                bucketSum += val;
                activeSegs.push({ dIdx, label: ds.label, val });
            });

            const segRects = [];
            if (activeSegs.length === 0) {
                // Subtle baseline marker for empty buckets so timeline structure is clear
                svg.appendChild(svgEl('rect', {
                    x: barX.toFixed(1),
                    y: (padT + chartH - 3).toFixed(1),
                    width: barW.toFixed(1),
                    height: 3,
                    rx: 1.5,
                    fill: 'var(--border-color)',
                    opacity: '0.55',
                }));
            } else {
                activeSegs.forEach((seg, sIdx) => {
                    const isTop = sIdx === activeSegs.length - 1;
                    const gap = sIdx > 0 ? 1.5 : 0;
                    const segH = Math.max(4, (seg.val / yMax) * chartH - gap);
                    yCursor -= (segH + gap);
                    const rect = svgEl('rect', {
                        x: barX.toFixed(1),
                        y: Math.max(padT, yCursor).toFixed(1),
                        width: barW.toFixed(1),
                        height: segH.toFixed(1),
                        rx: isTop ? 3 : 1.5,
                        fill: PALETTE[seg.dIdx % PALETTE.length],
                        class: 'ts-bar-seg',
                    });
                    rect.style.animationDelay = `${Math.min(idx * 22 + sIdx * 35, 340)}ms`;
                    svg.appendChild(rect);
                    segRects.push(rect);
                    breakdown.push(`${seg.label}: ${seg.val}`);
                });
            }

            // Full-column interactive hit target
            const hit = svgEl('rect', {
                x: colX.toFixed(1),
                y: padT,
                width: colW.toFixed(1),
                height: chartH,
                fill: 'transparent',
                class: 'ts-col-hit',
            });
            const setHover = (on) => {
                hoverBg.classList.toggle('is-hovered', on);
                segRects.forEach((r) => r.classList.toggle('is-hovered', on));
            };
            hit.addEventListener('mouseenter', () => setHover(true));
            hit.addEventListener('mouseleave', () => setHover(false));
            hit.addEventListener('focus', () => setHover(true));
            hit.addEventListener('blur', () => setHover(false));
            svg.appendChild(hit);

            const tipText = breakdown.length
                ? `${lbl} — Total: ${bucketSum} (${breakdown.join(', ')})`
                : `${lbl} — 0 events`;
            attachTooltip(stage, hit, tipText);

            const isLast = idx === labels.length - 1;
            const nearLast = !isLast && (labels.length - 1 - idx) < Math.ceil(labelStep * 0.55);
            if ((idx % labelStep === 0 && !nearLast) || isLast) {
                const t = svgEl('text', {
                    x: (barX + barW / 2).toFixed(1),
                    y: h - 6,
                    'text-anchor': isLast ? 'end' : (idx === 0 ? 'start' : 'middle'),
                    fill: 'var(--text-muted)',
                    'font-size': '10.5',
                });
                t.textContent = lbl;
                svg.appendChild(t);
            }
        });

        wrap.appendChild(svg);
        stage.appendChild(wrap);

        // Interactive legend with per-series counts
        const legend = el('div', { class: 'chart-legend chart-legend--interactive' });
        datasets.forEach((ds, dIdx) => {
            const count = seriesTotals[dIdx] || 0;
            const isHidden = hiddenSet.has(dIdx);
            const item = el('button', {
                type: 'button',
                class: `legend-item legend-item--btn${count > 0 ? ' is-nonzero' : ' is-zero'}${isHidden ? ' is-muted' : ''}`,
                'aria-pressed': isHidden ? 'false' : 'true',
                title: isHidden ? `Show ${ds.label}` : `Hide ${ds.label}`,
            });
            const sw = el('span', { class: 'legend-swatch' });
            sw.style.backgroundColor = PALETTE[dIdx % PALETTE.length];
            item.appendChild(sw);
            item.appendChild(document.createTextNode(ds.label));
            item.appendChild(el('span', { class: 'legend-count' }, String(count)));

            item.addEventListener('click', () => {
                const next = new Set(hiddenSet);
                if (next.has(dIdx)) {
                    next.delete(dIdx);
                } else if (next.size < datasets.length - 1) {
                    next.add(dIdx);
                } else {
                    next.clear();
                }
                renderTimeseriesChart(ts, next);
            });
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
                const passRect = svgEl('rect', {
                    x: x.toFixed(1),
                    y: (padT + chartH - passH).toFixed(1),
                    width: barW.toFixed(1),
                    height: passH.toFixed(1),
                    fill: '#009e73',
                    rx: 2,
                    class: 'integrity-bar-rect',
                });
                passRect.style.animationDelay = `${Math.min(idx * 30, 360)}ms`;
                svg.appendChild(passRect);
            }
            if (failH > 0) {
                const failRect = svgEl('rect', {
                    x: x.toFixed(1),
                    y: (padT + chartH - passH - failH).toFixed(1),
                    width: barW.toFixed(1),
                    height: failH.toFixed(1),
                    fill: '#d55e00',
                    rx: 2,
                    class: 'integrity-bar-rect',
                });
                failRect.style.animationDelay = `${Math.min(idx * 30 + 60, 420)}ms`;
                svg.appendChild(failRect);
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
        const tsStage = document.getElementById('chartTimeseriesStage');
        const grid = document.getElementById('chartsGrid');
        if (!tsStage && !grid) return;

        if ('IntersectionObserver' in window) {
            const obs = new IntersectionObserver((entries) => {
                if (entries.some((e) => e.isIntersecting) && !state.chartsLoaded) {
                    obs.disconnect();
                    loadCharts(state.chartRange);
                }
            }, { rootMargin: '120px' });
            if (tsStage) obs.observe(tsStage);
            if (grid) obs.observe(grid);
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

        let resizeTimer = null;
        let lastStageWidth = tsStage ? tsStage.clientWidth : 0;
        const scheduleChartResize = () => {
            clearTimeout(resizeTimer);
            resizeTimer = setTimeout(() => {
                if (state.chartsCache && state.chartsCache.security_timeseries) {
                    const nextW = tsStage ? tsStage.clientWidth : 0;
                    if (!tsStage || Math.abs(nextW - lastStageWidth) > 8) {
                        lastStageWidth = nextW;
                        renderTimeseriesChart(state.chartsCache.security_timeseries);
                    }
                }
            }, 150);
        };
        window.addEventListener('resize', scheduleChartResize);
        if (tsStage && 'ResizeObserver' in window) {
            const ro = new ResizeObserver(scheduleChartResize);
            ro.observe(tsStage);
        }
    }

    // -------------------------------------------------------------------------
    // Security Events Live Table
    // -------------------------------------------------------------------------
    function renderEventsState(feed, kind, message, onRetry) {
        clearNode(feed);
        const tr = el('tr');
        const td = el('td', { colspan: '6', class: 'events-state-cell' });
        const box = el('div', { class: 'events-state-box' });
        if (kind === 'loading') {
            box.appendChild(el('span', { class: 'events-spinner', 'aria-hidden': 'true' }));
        }
        box.appendChild(el('p', null, message));
        if (kind === 'error' && typeof onRetry === 'function') {
            const retryBtn = el('button', { type: 'button', class: 'btn btn-secondary btn-sm' }, 'Retry');
            retryBtn.addEventListener('click', onRetry);
            box.appendChild(retryBtn);
        }
        td.appendChild(box);
        tr.appendChild(td);
        feed.appendChild(tr);
    }

    function renderEventsFeed(items) {
        const feed = document.getElementById('securityEventsFeed');
        if (!feed) return;
        clearNode(feed);

        if (!items || !items.length) {
            renderEventsState(feed, 'empty', 'No security events match this filter.');
            return;
        }

        items.forEach((ev) => {
            const tr = el('tr');
            const sevUpper = String(ev.severity || 'INFO').toUpperCase();
            const sevPillClass = sevUpper === 'CRITICAL'
                ? 'badge-critical'
                : (sevUpper === 'WARNING' ? 'badge-elevated' : 'badge-healthy');

            const tdSev = el('td');
            tdSev.appendChild(el('span', { class: `badge-pill ${sevPillClass}` }, sevUpper));
            tr.appendChild(tdSev);

            const tdEvent = el('td');
            tdEvent.appendChild(el('span', { class: 'mono' }, ev.action));
            tr.appendChild(tdEvent);

            const tdActor = el('td');
            tdActor.appendChild(el('span', { class: 'mono' }, ev.actor));
            tr.appendChild(tdActor);

            const tdRes = el('td');
            if (ev.resource_url) {
                tdRes.appendChild(el('a', { href: ev.resource_url, class: 'mono' }, ev.resource));
            } else {
                tdRes.appendChild(el('span', { class: 'mono' }, ev.resource));
            }
            tr.appendChild(tdRes);

            const resLabel = String(ev.result || 'Allowed');
            const resPillClass = ['Tampered', 'Failed', 'Blocked'].includes(resLabel)
                ? (resLabel === 'Tampered' ? 'badge-critical' : 'badge-elevated')
                : (resLabel === 'Revoked' ? 'badge-neutral' : 'badge-healthy');
            const tdResult = el('td');
            tdResult.appendChild(el('span', { class: `badge-pill ${resPillClass}` }, resLabel));
            tr.appendChild(tdResult);

            const tdTime = el('td');
            tdTime.appendChild(el('span', { title: ev.timestamp || '' }, ev.timestamp_rel || ''));
            tr.appendChild(tdTime);

            feed.appendChild(tr);
        });
    }

    async function fetchEvents(filter, showLoading = true) {
        if (!EVENTS_URL) return;
        const feed = document.getElementById('securityEventsFeed');
        state.eventFilter = filter || state.eventFilter;
        if (feed && showLoading) {
            renderEventsState(feed, 'loading', 'Loading security events...');
        }
        try {
            const resp = await fetch(`${EVENTS_URL}?filter=${encodeURIComponent(state.eventFilter)}&limit=10`, {
                headers: { Accept: 'application/json' },
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) {
                throw new Error(data.error || 'Unable to load security events.');
            }
            renderEventsFeed(data.events && data.events.items ? data.events.items : []);
        } catch (_err) {
            if (feed) {
                renderEventsState(feed, 'error', 'Unable to load security events.', () => fetchEvents(state.eventFilter, true));
            }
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
                fetchEvents(f, true);
            });
        });

        const refreshBtn = document.getElementById('refreshEventsBtn');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => fetchEvents(state.eventFilter, true));
        }

        setInterval(() => {
            if (!document.hidden) {
                fetchEvents(state.eventFilter, false);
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
