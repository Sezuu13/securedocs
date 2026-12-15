<?php
/**
 * SecureDocs - Role-Aware Security Operations Dashboard Controller
 *
 * Server-side role scoping, KPI computation, governance queues, and initial
 * document/event/account state. Charts lazy-load via /api/dashboard/charts.php
 * to keep initial TTFB & page load under 2 seconds.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$scope = dashboard_role_scope($currentUser);
$authorizedDocs = dashboard_fetch_authorized_docs($pdo, $currentUser);
$kpis = dashboard_fetch_kpis($pdo, $currentUser, $authorizedDocs);
$initialDocs = dashboard_fetch_documents($pdo, $currentUser, [
    'page'     => 1,
    'per_page' => TABLE_DASHBOARD_DOCS_LIMIT,
    'sort'     => 'updated_at',
    'dir'      => 'desc',
], $authorizedDocs);
$initialEvents = dashboard_fetch_events($pdo, $currentUser, 'all', 10);
$accountSec = dashboard_fetch_account_security($pdo, $currentUser);
$governance = dashboard_fetch_governance($pdo, $currentUser);

// Count active tamper alerts from KPI #1
$compromisedCount = (int) ($kpis[0]['value'] ?? 0);

$pageTitle = 'Security Operations Dashboard';
$pageSubtitle = $scope['role_label'] . ' · Scope: ' . $scope['scope_label'];
$activeNav = 'dashboard';
$loadDashboardJs = true;

/**
 * Renders a compact, accessible inline SVG sparkline for 24h KPI trends.
 *
 * @param int[] $points
 */
function render_kpi_sparkline(array $points, string $severity): string
{
    $count = count($points);
    if ($count < 2) {
        return '';
    }
    $max = max(1, max($points));
    $w = 96;
    $h = 28;
    $pad = 2;
    $stepX = ($w - 2 * $pad) / ($count - 1);

    $coords = [];
    foreach ($points as $i => $val) {
        $x = round($pad + ($i * $stepX), 2);
        $y = round(($h - $pad) - (($val / $max) * ($h - 2 * $pad)), 2);
        $coords[] = $x . ',' . $y;
    }
    $polyline = implode(' ', $coords);
    $area = $pad . ',' . ($h - $pad) . ' ' . $polyline . ' ' . ($w - $pad) . ',' . ($h - $pad);

    return '<svg class="kpi-sparkline kpi-sparkline--' . e($severity) . '" viewBox="0 0 ' . $w . ' ' . $h . '" width="' . $w . '" height="' . $h . '" aria-hidden="true" focusable="false">'
        . '<polygon class="spark-area" points="' . e($area) . '"></polygon>'
        . '<polyline class="spark-line" fill="none" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" points="' . e($polyline) . '"></polyline>'
        . '</svg>';
}

include APP_ROOT . '/includes/header.php';
?>

<div class="dashboard-root"
     id="dashboardRoot"
     data-charts-url="<?= e(app_url('api/dashboard/charts.php')) ?>"
     data-events-url="<?= e(app_url('api/dashboard/events.php')) ?>"
     data-docs-url="<?= e(app_url('api/dashboard/documents.php')) ?>"
     data-actions-url="<?= e(app_url('api/dashboard/actions.php')) ?>"
     data-role-key="<?= e($scope['role_key']) ?>">

    <!-- A. Overview Container Card (Image 2 Top Section) -->
    <section class="card overview-panel" aria-label="Security Posture Overview">
        <div class="overview-panel-head">
            <div>
                <h2 class="overview-panel-title">Security Posture Overview</h2>
                <p class="overview-panel-subtitle"><?= e($scope['scope_detail']) ?></p>
            </div>
            <div class="overview-panel-actions">
                <span class="overview-scope-badge">
                    <?= svg_icon('shield', 'icon-xs') ?>
                    <span><?= e($scope['scope_label']) ?></span>
                </span>
                <?php if (in_array($currentUser['role'], ['System Administrator', 'Department Manager', 'Document Officer'], true)): ?>
                    <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">
                        <?= svg_icon('check', 'icon-xs') ?>
                        <span>Verify Integrity</span>
                    </a>
                <?php endif; ?>
                <a href="<?= e($scope['full_audit_url']) ?>" class="btn btn-secondary btn-sm">
                    <?= svg_icon('activity', 'icon-xs') ?>
                    <span><?= e($scope['full_audit_label']) ?></span>
                </a>
            </div>
        </div>

        <?php if ($compromisedCount > 0): ?>
        <div class="callout callout-danger overview-callout" role="alert">
            <div class="callout-content">
                <?= svg_icon('alert', 'icon-md') ?>
                <div>
                    <strong>Active Integrity Alert:</strong>
                    <?= e($compromisedCount) ?> document(s) in your scope failed SHA-256 verification and are flagged as <strong>COMPROMISED</strong>.
                </div>
            </div>
            <a href="<?= e(app_url('documents/verify_integrity.php?status=Compromised')) ?>" class="btn btn-danger btn-sm">
                Investigate Now <?= svg_icon('arrow_right', 'icon-xs') ?>
            </a>
        </div>
        <?php endif; ?>

        <!-- 3x2 Metric Cards Grid -->
        <div class="kpi-grid" aria-label="Key Security Indicators">
            <?php
            $kpiAccents = ['rose', 'blue', 'emerald', 'purple', 'amber', 'orange'];
            $canUpload = ($currentUser['role'] !== 'Auditor');
            foreach ($kpis as $idx => $kpi):
                $sev = (string) $kpi['severity'];
                $prio = (string) $kpi['priority'];
                $delta = $kpi['delta'];
                $accent = $kpiAccents[$idx % count($kpiAccents)];
                $isEmptyKpi = ($kpi['key'] === 'accessible_documents' && (int) $kpi['value'] === 0)
                    || ($kpi['key'] === 'integrity_verified' && (string) $kpi['display'] === '0 / 0');

                if ($isEmptyKpi) {
                    $sev = 'neutral';
                    $statusLabel = 'No Data';
                    $barWidth = 0;
                } else {
                    $statusLabel = (string) $kpi['status_text'];
                    if (isset($kpi['progress']) && is_numeric($kpi['progress'])) {
                        $barWidth = max(0, min(100, (int) round((float) $kpi['progress'])));
                    } elseif ($kpi['key'] === 'integrity_verified' && preg_match('/^(\d+)\s*\/\s*(\d+)$/', (string) $kpi['display'], $m) && (int) $m[2] > 0) {
                        $barWidth = (int) round(((int) $m[1] / (int) $m[2]) * 100);
                    } elseif ($sev === 'healthy' && (int) $kpi['value'] === 0) {
                        $barWidth = 100;
                    } else {
                        $barWidth = min(100, max(28, (int) $kpi['value'] * 15));
                    }
                }
            ?>
            <?php if ($isEmptyKpi): ?>
            <div class="kpi-card kpi-card--neutral kpi-card--accent-<?= e($accent) ?> kpi-card--priority-<?= e($prio) ?>"
                 aria-label="<?= e($kpi['label'] . ': No documents yet, ' . $statusLabel) ?>">
                <div class="kpi-head">
                    <span class="kpi-pill kpi-pill--<?= e($accent) ?>"><?= e($kpi['label']) ?></span>
                    <span class="kpi-status-text kpi-status-text--neutral">
                        <?= e($statusLabel) ?>
                    </span>
                </div>

                <div class="kpi-body">
                    <div class="kpi-value-wrap">
                        <span class="kpi-value kpi-value--neutral">No documents yet</span>
                        <?php if ($canUpload): ?>
                            <a href="<?= e(app_url('documents/upload.php')) ?>" class="kpi-empty-action">
                                <?= svg_icon('upload', 'icon-xs') ?>
                                <span>Upload document</span>
                            </a>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="kpi-progress" aria-hidden="true">
                    <div class="kpi-progress-bar kpi-progress-bar--<?= e($accent) ?>" data-bar-width="<?= e($barWidth) ?>"></div>
                </div>

                <div class="kpi-foot">
                    <span class="kpi-delta kpi-delta--flat">0 in scope</span>
                    <span class="kpi-note"><?= e($kpi['sub_note']) ?></span>
                </div>
            </div>
            <?php else: ?>
            <a href="<?= e($kpi['href']) ?>"
               class="kpi-card kpi-card--<?= e($sev) ?> kpi-card--accent-<?= e($accent) ?> kpi-card--priority-<?= e($prio) ?>"
               aria-label="<?= e($kpi['label'] . ': ' . $kpi['display'] . ', ' . $statusLabel . '. ' . $kpi['cta_hint']) ?>">
                <div class="kpi-head">
                    <span class="kpi-pill kpi-pill--<?= e($accent) ?>"><?= e($kpi['label']) ?></span>
                    <span class="kpi-status-text kpi-status-text--<?= e($sev) ?>">
                        <?= e($statusLabel) ?>
                    </span>
                </div>

                <div class="kpi-body">
                    <div class="kpi-value-wrap">
                        <span class="kpi-value"><?= e($kpi['display']) ?></span>
                    </div>
                </div>

                <div class="kpi-progress" aria-hidden="true">
                    <div class="kpi-progress-bar kpi-progress-bar--<?= e($accent) ?>" data-bar-width="<?= e($barWidth) ?>"></div>
                </div>

                <div class="kpi-foot">
                    <span class="kpi-delta kpi-delta--<?= e($delta['direction']) ?>"><?= e($delta['text']) ?></span>
                    <span class="kpi-note"><?= e($kpi['sub_note']) ?></span>
                </div>
            </a>
            <?php endif; ?>
            <?php endforeach; ?>

            <!-- 6th Card: Active Sessions & MFA Posture (completes symmetric 3x2 grid) -->
            <?php
            $activeSessCount = count($accountSec['active_sessions']);
            $mfaOk = !empty($accountSec['mfa_enabled']);
            ?>
            <a href="<?= e(app_url('profile.php')) ?>"
               class="kpi-card kpi-card--<?= $mfaOk ? 'healthy' : 'warning' ?> kpi-card--accent-orange"
               aria-label="Active Sessions and Account Posture">
                <div class="kpi-head">
                    <span class="kpi-pill kpi-pill--orange">Account &amp; Sessions</span>
                    <span class="kpi-status-text kpi-status-text--<?= $mfaOk ? 'healthy' : 'warning' ?>">
                        <?= $mfaOk ? 'MFA Active' : 'MFA Off' ?>
                    </span>
                </div>

                <div class="kpi-body">
                    <div class="kpi-value-wrap">
                        <span class="kpi-value"><?= e($activeSessCount) ?></span>
                    </div>
                </div>

                <div class="kpi-progress" aria-hidden="true">
                    <div class="kpi-progress-bar kpi-progress-bar--orange" data-bar-width="<?= e($mfaOk ? 100 : 45) ?>"></div>
                </div>

                <div class="kpi-foot">
                    <span class="kpi-delta kpi-delta--flat"><?= e($accountSec['device_label']) ?></span>
                    <span class="kpi-note">Last login <?= e($accountSec['last_login_rel']) ?></span>
                </div>
            </a>
        </div>
    </section>

    <!-- B. 3-Column Bento Row (Image 2 Bottom Section: Activity | Trend Chart | Events Feed) -->
    <section class="bento-grid" aria-label="Operational Activity, Telemetry Trend, and Security Events">
        <!-- Bento Column 1: Governance & Operational Activity -->
        <article class="card bento-card bento-activity">
            <div class="card-header">
                <div>
                    <h2 class="card-title">Governance &amp; Activity</h2>
                    <p class="card-subtitle">Access requests, reviews &amp; compliance</p>
                </div>
            </div>

            <?php
            $reqCount = !empty($governance['enabled']) ? count($governance['pending_access_requests']) : 0;
            $revCount = !empty($governance['enabled']) ? count($governance['overdue_reviews']) : 0;
            $lockCount = (!empty($governance['enabled']) && !empty($governance['is_admin'])) ? count($governance['locked_accounts']) : 0;
            ?>

            <div class="bento-tabs" role="tablist" aria-label="Governance Queues">
                <button type="button" class="bento-tab is-active" role="tab" aria-selected="true" data-gov-tab="requests">
                    Requests <span class="bento-tab-count"><?= e($reqCount) ?></span>
                </button>
                <button type="button" class="bento-tab" role="tab" aria-selected="false" data-gov-tab="reviews">
                    Reviews <span class="bento-tab-count"><?= e($revCount) ?></span>
                </button>
                <?php if (!empty($governance['is_admin'])): ?>
                <button type="button" class="bento-tab" role="tab" aria-selected="false" data-gov-tab="lockouts">
                    Locked <span class="bento-tab-count"><?= e($lockCount) ?></span>
                </button>
                <?php endif; ?>
            </div>

            <!-- Tab Panel: Pending Access Requests -->
            <div class="bento-tab-panel" data-gov-panel="requests">
                <div class="bento-highlight-box">
                    <div>
                        <span class="bento-highlight-label">Pending Access Requests</span>
                        <div class="bento-highlight-val"><?= e($reqCount) ?></div>
                        <span class="bento-highlight-sub">Clearance approvals in queue</span>
                    </div>
                    <a href="<?= e(app_url('documents/index.php')) ?>" class="btn-bento-action">
                        <?= svg_icon('shield', 'icon-xs') ?>
                        <span>Review ACLs</span>
                    </a>
                </div>

                <?php if (!empty($governance['enabled']) && !empty($governance['pending_access_requests'])): ?>
                    <ul class="queue-list queue-list--compact" id="accessRequestsList">
                        <?php foreach (array_slice($governance['pending_access_requests'], 0, 3) as $req): ?>
                        <li class="queue-item" data-request-id="<?= e($req['request_id']) ?>">
                            <div class="queue-item-main">
                                <div class="queue-item-title">
                                    <span class="mono"><?= e($req['document_code']) ?></span>
                                    <span class="badge <?= e(classification_badge_class($req['classification'])) ?>"><?= e($req['classification']) ?></span>
                                </div>
                                <div class="queue-item-sub">
                                    <strong><?= e($req['requester_display']) ?></strong> &middot; <?= e($req['created_rel']) ?>
                                </div>
                            </div>
                            <div class="queue-item-actions">
                                <button type="button" class="btn btn-primary btn-sm" data-gov-action="resolve_access_request" data-request-id="<?= e($req['request_id']) ?>" data-decision="Approved">Approve</button>
                                <button type="button" class="btn btn-secondary btn-sm" data-gov-action="resolve_access_request" data-request-id="<?= e($req['request_id']) ?>" data-decision="Denied">Deny</button>
                            </div>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>

            <!-- Tab Panel: Expiring & Overdue Reviews -->
            <div class="bento-tab-panel is-hidden" data-gov-panel="reviews">
                <div class="bento-highlight-box">
                    <div>
                        <span class="bento-highlight-label">Expiring &amp; Overdue Reviews</span>
                        <div class="bento-highlight-val"><?= e($revCount) ?></div>
                        <span class="bento-highlight-sub">Due within 14 days</span>
                    </div>
                    <a href="<?= e(app_url('documents/index.php')) ?>" class="btn-bento-action">
                        <?= svg_icon('file', 'icon-xs') ?>
                        <span>Browse Vault</span>
                    </a>
                </div>

                <?php if (!empty($governance['enabled']) && !empty($governance['overdue_reviews'])): ?>
                    <ul class="queue-list queue-list--compact">
                        <?php foreach (array_slice($governance['overdue_reviews'], 0, 3) as $rev): ?>
                        <li class="queue-item">
                            <div class="queue-item-main">
                                <div class="queue-item-title">
                                    <a href="<?= e($rev['view_url']) ?>" class="doc-title-link"><?= e($rev['title']) ?></a>
                                    <span class="badge <?= $rev['is_overdue'] ? 'badge-compromised' : 'badge-warning' ?>">
                                        <?= $rev['is_overdue'] ? 'Overdue' : 'Due Soon' ?>
                                    </span>
                                </div>
                                <div class="queue-item-sub">
                                    <span class="mono"><?= e($rev['document_code']) ?></span> &middot; Due <?= e($rev['due_rel']) ?>
                                </div>
                            </div>
                            <div class="queue-item-actions">
                                <a href="<?= e($rev['view_url']) ?>" class="btn btn-secondary btn-sm">Review</a>
                            </div>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>

            <?php if (!empty($governance['is_admin'])): ?>
            <!-- Tab Panel: Locked Accounts -->
            <div class="bento-tab-panel is-hidden" data-gov-panel="lockouts">
                <div class="bento-highlight-box">
                    <div>
                        <span class="bento-highlight-label">Locked Accounts</span>
                        <div class="bento-highlight-val"><?= e($lockCount) ?></div>
                        <span class="bento-highlight-sub">Repeated auth failures</span>
                    </div>
                    <a href="<?= e(app_url('admin/users.php')) ?>" class="btn-bento-action">
                        <?= svg_icon('users', 'icon-xs') ?>
                        <span>Manage Users</span>
                    </a>
                </div>

                <?php if (!empty($governance['locked_accounts'])): ?>
                    <ul class="queue-list queue-list--compact" id="lockedAccountsList">
                        <?php foreach (array_slice($governance['locked_accounts'], 0, 3) as $lu): ?>
                        <li class="queue-item" data-user-id="<?= e($lu['user_id']) ?>">
                            <div class="queue-item-main">
                                <div class="queue-item-title">
                                    <strong><?= e($lu['full_name']) ?></strong>
                                    <span class="badge badge-dept"><?= e($lu['department_code']) ?></span>
                                </div>
                                <div class="queue-item-sub">
                                    <?= e($lu['failed_attempts']) ?> failed attempts &middot; Until <?= e($lu['locked_until']) ?>
                                </div>
                            </div>
                            <div class="queue-item-actions">
                                <button type="button" class="btn btn-primary btn-sm" data-gov-action="unlock_account" data-user-id="<?= e($lu['user_id']) ?>">Unlock</button>
                            </div>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>
            <?php endif; ?>

            <!-- Retention Tiers Mini-Grid (mirrors Image 2's 2-col breakdown pills) -->
            <div class="bento-mini-section">
                <div class="bento-mini-heading">
                    <span>Retention Policy Posture</span>
                    <?php if (!empty($governance['is_admin'])): ?>
                        <a href="<?= e(app_url('admin/reports.php')) ?>" class="bento-mini-link">Reports</a>
                    <?php endif; ?>
                </div>
                <?php if (!empty($governance['retention_policies'])): ?>
                <div class="tier-mini-grid">
                    <?php foreach ($governance['retention_policies'] as $rp):
                        $tierClass = strtolower((string) $rp['classification']);
                    ?>
                    <div class="tier-mini-pill">
                        <span class="tier-mini-name tier-mini-name--<?= e($tierClass) ?>"><?= e($rp['classification']) ?></span>
                        <span class="tier-mini-count"><?= e($rp['doc_count']) ?></span>
                    </div>
                    <?php endforeach; ?>
                </div>
                <?php else: ?>
                <div class="tier-mini-grid">
                    <div class="tier-mini-pill"><span class="tier-mini-name tier-mini-name--public">Public</span><span class="tier-mini-count"><?= e($kpis[4]['display'] ?? '0') ?></span></div>
                    <div class="tier-mini-pill"><span class="tier-mini-name tier-mini-name--internal">Verified</span><span class="tier-mini-count"><?= e($kpis[3]['display'] ?? '0/0') ?></span></div>
                </div>
                <?php endif; ?>
            </div>
        </article>

        <!-- Bento Column 2: Security Telemetry Trend Chart -->
        <article class="card bento-card chart-card" data-chart-card="timeseries">
            <div class="card-header">
                <div>
                    <h2 class="card-title">Security Events Trend</h2>
                    <p class="card-subtitle">Failed logins &amp; unauthorized attempts</p>
                </div>
                <div class="bento-chart-controls">
                    <div class="range-toggle" role="group" aria-label="Chart Time Window">
                        <button type="button" class="chip-btn" data-chart-range="24h" aria-pressed="false">24h</button>
                        <button type="button" class="chip-btn is-active" data-chart-range="7d" aria-pressed="true">7d</button>
                        <button type="button" class="chip-btn" data-chart-range="30d" aria-pressed="false">30d</button>
                    </div>
                    <button type="button" class="btn btn-secondary btn-sm" data-toggle-table="timeseries" aria-expanded="false" title="Toggle Data Table">
                        <?= svg_icon('table', 'icon-xs') ?>
                    </button>
                </div>
            </div>
            <div class="chart-stage" id="chartTimeseriesStage">
                <div class="skeleton-box" aria-hidden="true"></div>
            </div>
            <div class="chart-table-wrap is-hidden" id="chartTimeseriesTable"></div>
        </article>
    </section>

    <!-- C. Operational Row: Access Activity Heatmap (1fr) + Authorized Documents (2fr) -->
    <section class="dashboard-activity-docs-grid" id="chartsGrid" aria-label="Access Activity and Authorized Documents">
        <!-- Left: Access Activity Heatmap -->
        <article class="card chart-card" data-chart-card="heatmap">
            <div class="card-header">
                <div>
                    <h3 class="card-title">Access Activity by Hour</h3>
                    <p class="card-subtitle" id="heatmapSubtitle">Spot off-hours access (22:00–05:59)</p>
                </div>
                <button type="button" class="btn btn-secondary btn-sm" data-toggle-table="heatmap" aria-expanded="false">
                    <?= svg_icon('table', 'icon-xs') ?>
                    <span>Data Table</span>
                </button>
            </div>
            <div class="chart-stage" id="chartHeatmapStage">
                <div class="skeleton-box" aria-hidden="true"></div>
            </div>
            <div class="chart-table-wrap is-hidden" id="chartHeatmapTable"></div>
        </article>

        <!-- Right: Authorized Documents Table -->
        <section class="card docs-panel" aria-label="Authorized Documents">
            <div class="card-header">
                <div>
                    <h2 class="card-title">Authorized Documents</h2>
                    <p class="card-subtitle">Sorted by recent activity; Restricted downloads require confirmation and are audited.</p>
                </div>
                <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">Open Vault</a>
            </div>

            <div class="table-toolbar">
                <div class="search-input-wrap">
                    <?= svg_icon('search', 'icon-xs') ?>
                    <input type="search"
                           id="docSearchInput"
                           class="form-input form-input-sm"
                           placeholder="Search title, code, owner, dept..."
                           aria-label="Search authorized documents">
                </div>
                <select id="docClassFilter" class="form-select form-select-sm" aria-label="Filter by classification">
                    <option value="">All Tiers</option>
                    <?php foreach (CLASSIFICATIONS as $cls): ?>
                        <option value="<?= e($cls) ?>"><?= e($cls) ?></option>
                    <?php endforeach; ?>
                </select>
                <select id="docIntegrityFilter" class="form-select form-select-sm" aria-label="Filter by integrity status">
                    <option value="">All Integrity</option>
                    <option value="Verified">Verified</option>
                    <option value="Compromised">Compromised</option>
                    <option value="Unverified">Unverified</option>
                </select>
            </div>

            <div class="table-wrap">
                <table class="data-table" id="dashboardDocsTable">
                    <thead>
                        <tr>
                            <th><button type="button" class="sort-btn" data-sort="title">Document</button></th>
                            <th><button type="button" class="sort-btn" data-sort="classification">Tier</button></th>
                            <th><button type="button" class="sort-btn" data-sort="owner_name">Owner</button></th>
                            <th><button type="button" class="sort-btn" data-sort="updated_at">Modified</button></th>
                            <th><button type="button" class="sort-btn" data-sort="last_verified_at">Last Check</button></th>
                            <th><button type="button" class="sort-btn" data-sort="integrity_status">Integrity</button></th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody id="dashboardDocsBody">
                    <?php if (empty($initialDocs['items'])): ?>
                        <tr>
                            <td colspan="7" class="empty-cell">
                                <div class="empty-panel">
                                    <?= svg_icon('file', 'icon-md') ?>
                                    <p>No authorized documents match your current clearance.</p>
                                    <?php if ($currentUser['role'] !== 'Auditor'): ?>
                                        <a href="<?= e(app_url('documents/upload.php')) ?>" class="btn btn-primary btn-sm">Upload First Document</a>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($initialDocs['items'] as $doc): ?>
                        <tr class="<?= $doc['integrity_status'] === 'Compromised' ? 'row-compromised' : '' ?>">
                            <td>
                                <a href="<?= e($doc['view_url']) ?>" class="doc-title-link"><?= e($doc['title']) ?></a>
                                <span class="cell-sub mono"><?= e($doc['document_code']) ?> &middot; <?= e($doc['department_code']) ?> &middot; <?= e($doc['current_version_label']) ?></span>
                            </td>
                            <td>
                                <span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span>
                            </td>
                            <td><?= e($doc['owner_name']) ?></td>
                            <td>
                                <span title="<?= e($doc['updated_at']) ?>"><?= e($doc['updated_rel']) ?></span>
                            </td>
                            <td>
                                <span title="<?= e($doc['last_verified_at']) ?>"><?= e($doc['last_verified_rel']) ?></span>
                            </td>
                            <td>
                                <span class="badge <?= e(integrity_badge_class($doc['integrity_status'])) ?>">
                                    <?= svg_icon($doc['integrity_status'] === 'Compromised' ? 'alert' : 'check', 'icon-xs') ?>
                                    <span><?= e($doc['integrity_status'] === 'Compromised' ? 'COMPROMISED' : $doc['integrity_status']) ?></span>
                                </span>
                            </td>
                            <td>
                                <div class="table-actions">
                                    <a href="<?= e($doc['view_url']) ?>" class="btn btn-primary btn-sm">Details</a>
                                    <?php if ($doc['can_download']): ?>
                                        <a href="<?= e($doc['download_url']) ?>"
                                           class="btn btn-secondary btn-sm"
                                           data-download-btn
                                           data-doc-title="<?= e($doc['title']) ?>"
                                           data-requires-confirm="<?= $doc['requires_confirm'] ? '1' : '0' ?>"
                                           title="Audited download action">Download</a>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>

            <div class="table-footer">
                <span class="table-meta" id="docsPaginationInfo">
                    Showing <?= e(count($initialDocs['items'])) ?> of <?= e($initialDocs['total']) ?> records &middot; Downloads are logged
                </span>
                <div class="pagination-controls">
                    <button type="button" class="btn btn-secondary btn-sm" id="docsPrevPage" <?= $initialDocs['page'] <= 1 ? 'disabled' : '' ?>>Prev</button>
                    <span class="mono" id="docsPageLabel">Page <?= e($initialDocs['page']) ?> / <?= e($initialDocs['total_pages']) ?></span>
                    <button type="button" class="btn btn-secondary btn-sm" id="docsNextPage" <?= $initialDocs['page'] >= $initialDocs['total_pages'] ? 'disabled' : '' ?>>Next</button>
                </div>
            </div>
        </section>
    </section>

    <!-- E. Full-Width Security Events Table -->
    <section class="card card-brand-top events-panel" aria-label="Security Events">
        <div class="card-header">
            <div>
                <h2 class="card-title">Security Events</h2>
                <p class="card-subtitle">Role-scoped immutable audit stream</p>
            </div>
            <div class="btn-row">
                <button type="button" class="btn btn-secondary btn-sm" id="refreshEventsBtn" aria-label="Refresh security events">
                    <?= svg_icon('refresh', 'icon-xs') ?>
                    <span>Refresh</span>
                </button>
                <a href="<?= e($scope['full_audit_url']) ?>" class="btn btn-primary btn-sm">Full Log</a>
            </div>
        </div>

        <div class="events-toolbar">
            <div class="filter-chips" role="group" aria-label="Filter Security Events">
                <button type="button" class="chip-btn is-active" data-event-filter="all" aria-pressed="true">All</button>
                <button type="button" class="chip-btn" data-event-filter="critical" aria-pressed="false">Critical</button>
                <button type="button" class="chip-btn" data-event-filter="unauthorized" aria-pressed="false">Blocked</button>
                <button type="button" class="chip-btn" data-event-filter="integrity" aria-pressed="false">Integrity</button>
                <button type="button" class="chip-btn" data-event-filter="auth" aria-pressed="false">Auth</button>
                <button type="button" class="chip-btn" data-event-filter="documents" aria-pressed="false">Docs</button>
            </div>
            <span class="events-stream-tag">
                <span class="events-stream-dot" aria-hidden="true"></span>
                <span>Immutable Audit Stream</span>
            </span>
        </div>

        <div class="table-wrap events-table-wrap">
            <table class="data-table events-table" id="securityEventsTable">
                <thead>
                    <tr>
                        <th scope="col">Severity</th>
                        <th scope="col">Event</th>
                        <th scope="col">Actor</th>
                        <th scope="col">Resource</th>
                        <th scope="col">Result</th>
                        <th scope="col">Time</th>
                    </tr>
                </thead>
                <tbody id="securityEventsFeed" aria-live="polite">
                <?php if (empty($initialEvents['items'])): ?>
                    <tr>
                        <td colspan="6" class="events-state-cell">
                            <div class="events-state-box">
                                <?= svg_icon('activity', 'icon-md') ?>
                                <p>No security events match this filter.</p>
                            </div>
                        </td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($initialEvents['items'] as $ev):
                        $sevUpper = strtoupper((string) $ev['severity']);
                        $sevPillClass = $sevUpper === 'CRITICAL' ? 'badge-critical' : ($sevUpper === 'WARNING' ? 'badge-elevated' : 'badge-healthy');
                        $sevIcon = $sevUpper === 'CRITICAL' ? 'x_circle' : ($sevUpper === 'WARNING' ? 'alert' : 'check');
                        $resLabel = (string) $ev['result'];
                        $resPillClass = in_array($resLabel, ['Tampered', 'Failed', 'Blocked'], true)
                            ? ($resLabel === 'Tampered' ? 'badge-critical' : 'badge-elevated')
                            : ($resLabel === 'Revoked' ? 'badge-neutral' : 'badge-healthy');
                    ?>
                    <tr>
                        <td>
                            <span class="badge-pill <?= e($sevPillClass) ?>">
                                <?= svg_icon($sevIcon, 'icon-xs') ?>
                                <span><?= e($sevUpper) ?></span>
                            </span>
                        </td>
                        <td><span class="mono"><?= e($ev['action']) ?></span></td>
                        <td><span class="mono"><?= e($ev['actor']) ?></span></td>
                        <td>
                            <?php if ($ev['resource_url']): ?>
                                <a href="<?= e($ev['resource_url']) ?>" class="mono"><?= e($ev['resource']) ?></a>
                            <?php else: ?>
                                <span class="mono"><?= e($ev['resource']) ?></span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <span class="badge-pill <?= e($resPillClass) ?>"><?= e($resLabel) ?></span>
                        </td>
                        <td>
                            <span title="<?= e($ev['timestamp']) ?>"><?= e($ev['timestamp_rel']) ?></span>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</div>

<!-- Restricted Document Download Confirmation Modal -->
<div class="modal-backdrop is-hidden" id="restrictedDownloadModal" role="dialog" aria-modal="true" aria-labelledby="restrictedModalTitle">
    <div class="modal-card">
        <div class="modal-header">
            <div class="state-icon state-icon-warning">
                <?= svg_icon('lock', 'icon-md') ?>
            </div>
            <h2 id="restrictedModalTitle">Confirm Restricted Download</h2>
        </div>
        <p class="text-muted">
            You are downloading <strong id="restrictedModalDocTitle">this Restricted document</strong>.
            This action is permanently recorded in the immutable security audit log with your user ID and timestamp.
        </p>
        <div class="btn-row">
            <a href="#" class="btn btn-primary" id="confirmRestrictedDownloadBtn">Confirm &amp; Download</a>
            <button type="button" class="btn btn-secondary" id="cancelRestrictedDownloadBtn">Cancel</button>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
