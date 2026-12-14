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

    <!-- Role Scope & Action Bar -->
    <section class="scope-bar" aria-label="Dashboard Scope and Quick Actions">
        <div class="scope-bar-info">
            <span class="scope-pill">
                <?= svg_icon('shield', 'icon-xs') ?>
                <span>Scope: <strong><?= e($scope['scope_label']) ?></strong></span>
            </span>
            <span class="scope-detail"><?= e($scope['scope_detail']) ?></span>
        </div>
        <div class="scope-bar-actions">
            <?php if (in_array($currentUser['role'], ['System Administrator', 'Department Manager', 'Document Officer'], true)): ?>
                <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">
                    <?= svg_icon('check', 'icon-xs') ?>
                    <span>Verify Integrity</span>
                </a>
            <?php endif; ?>
            <?php if ($currentUser['role'] !== 'Auditor'): ?>
                <a href="<?= e(app_url('documents/upload.php')) ?>" class="btn btn-primary btn-sm">
                    <?= svg_icon('upload', 'icon-xs') ?>
                    <span>Upload Document</span>
                </a>
            <?php endif; ?>
            <a href="<?= e($scope['full_audit_url']) ?>" class="btn btn-secondary btn-sm">
                <?= svg_icon('activity', 'icon-xs') ?>
                <span><?= e($scope['full_audit_label']) ?></span>
            </a>
        </div>
    </section>

    <?php if ($compromisedCount > 0): ?>
    <div class="callout callout-danger" role="alert">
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

    <!-- A. Priority-Ordered KPI Row -->
    <section class="kpi-grid" aria-label="Key Security Indicators">
        <?php foreach ($kpis as $kpi):
            $sev = (string) $kpi['severity'];
            $prio = (string) $kpi['priority'];
            $delta = $kpi['delta'];
        ?>
        <a href="<?= e($kpi['href']) ?>"
           class="kpi-card kpi-card--<?= e($sev) ?> kpi-card--priority-<?= e($prio) ?>"
           aria-label="<?= e($kpi['label'] . ': ' . $kpi['display'] . ', ' . $kpi['status_text'] . '. ' . $kpi['cta_hint']) ?>">
            <div class="kpi-head">
                <span class="kpi-label"><?= e($kpi['label']) ?></span>
                <span class="kpi-status kpi-status--<?= e($sev) ?>">
                    <?= svg_icon((string) $kpi['status_icon'], 'icon-xs') ?>
                    <span><?= e($kpi['status_text']) ?></span>
                </span>
            </div>

            <div class="kpi-body">
                <div class="kpi-value-wrap">
                    <span class="kpi-value"><?= e($kpi['display']) ?></span>
                    <span class="kpi-scope-tag"><?= e($kpi['scope_label']) ?></span>
                </div>
                <?= render_kpi_sparkline($kpi['sparkline'], $sev) ?>
            </div>

            <div class="kpi-foot">
                <span class="kpi-delta kpi-delta--<?= e($delta['direction']) ?>">
                    <?= e($delta['text']) ?>
                </span>
                <span class="kpi-note"><?= e($kpi['sub_note']) ?></span>
            </div>
        </a>
        <?php endforeach; ?>
    </section>

    <!-- C. Admin & Department Head Governance Queues -->
    <?php if (!empty($governance['enabled'])): ?>
    <section class="governance-section" aria-label="Governance and Action Queues">
        <div class="governance-grid <?= !empty($governance['is_admin']) ? 'governance-grid--admin' : 'governance-grid--dept' ?>">
            <!-- Pending Access Requests -->
            <article class="card gov-card">
                <div class="card-header">
                    <div>
                        <h2 class="card-title">Pending Access Requests</h2>
                        <p class="card-subtitle">Approve or deny explicit document clearance requests.</p>
                    </div>
                    <span class="badge <?= count($governance['pending_access_requests']) > 0 ? 'badge-warning' : 'badge-verified' ?>">
                        <?= e(count($governance['pending_access_requests'])) ?> pending
                    </span>
                </div>
                <?php if (empty($governance['pending_access_requests'])): ?>
                    <div class="empty-panel">
                        <?= svg_icon('check', 'icon-md') ?>
                        <p>No pending access requests in your queue.</p>
                        <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">Review Vault ACLs</a>
                    </div>
                <?php else: ?>
                    <ul class="queue-list" id="accessRequestsList">
                        <?php foreach ($governance['pending_access_requests'] as $req): ?>
                        <li class="queue-item" data-request-id="<?= e($req['request_id']) ?>">
                            <div class="queue-item-main">
                                <div class="queue-item-title">
                                    <span class="mono"><?= e($req['document_code']) ?></span>
                                    <span class="badge <?= e(classification_badge_class($req['classification'])) ?>"><?= e($req['classification']) ?></span>
                                    <?php if ($req['requested_download']): ?>
                                        <span class="badge badge-info">Download</span>
                                    <?php endif; ?>
                                </div>
                                <div class="queue-item-sub">
                                    <strong><?= e($req['requester_display']) ?></strong> &middot; <?= e($req['created_rel']) ?>
                                </div>
                                <p class="queue-item-note"><?= e($req['justification']) ?></p>
                            </div>
                            <div class="queue-item-actions">
                                <button type="button"
                                        class="btn btn-primary btn-sm"
                                        data-gov-action="resolve_access_request"
                                        data-request-id="<?= e($req['request_id']) ?>"
                                        data-decision="Approved">Approve</button>
                                <button type="button"
                                        class="btn btn-secondary btn-sm"
                                        data-gov-action="resolve_access_request"
                                        data-request-id="<?= e($req['request_id']) ?>"
                                        data-decision="Denied">Deny</button>
                            </div>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </article>

            <!-- Overdue / Expiring Document Reviews -->
            <article class="card gov-card">
                <div class="card-header">
                    <div>
                        <h2 class="card-title">Expiring &amp; Overdue Reviews</h2>
                        <p class="card-subtitle">Documents due for periodic classification review within 14 days.</p>
                    </div>
                    <span class="badge <?= count($governance['overdue_reviews']) > 0 ? 'badge-warning' : 'badge-verified' ?>">
                        <?= e(count($governance['overdue_reviews'])) ?> due
                    </span>
                </div>
                <?php if (empty($governance['overdue_reviews'])): ?>
                    <div class="empty-panel">
                        <?= svg_icon('check', 'icon-md') ?>
                        <p>All active documents are within their review schedule.</p>
                        <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">Browse Vault</a>
                    </div>
                <?php else: ?>
                    <ul class="queue-list">
                        <?php foreach ($governance['overdue_reviews'] as $rev): ?>
                        <li class="queue-item">
                            <div class="queue-item-main">
                                <div class="queue-item-title">
                                    <a href="<?= e($rev['view_url']) ?>" class="doc-title-link"><?= e($rev['title']) ?></a>
                                    <span class="badge <?= $rev['is_overdue'] ? 'badge-compromised' : 'badge-warning' ?>">
                                        <?= $rev['is_overdue'] ? 'Overdue' : 'Due Soon' ?>
                                    </span>
                                </div>
                                <div class="queue-item-sub">
                                    <span class="mono"><?= e($rev['document_code']) ?></span> &middot;
                                    Owner: <?= e($rev['owner_name']) ?> &middot;
                                    Due <?= e($rev['due_rel']) ?>
                                </div>
                            </div>
                            <div class="queue-item-actions">
                                <a href="<?= e($rev['view_url']) ?>" class="btn btn-secondary btn-sm">Review</a>
                            </div>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </article>

            <?php if (!empty($governance['is_admin'])): ?>
            <!-- Locked Accounts (Admin Only) -->
            <article class="card gov-card">
                <div class="card-header">
                    <div>
                        <h2 class="card-title">Locked Accounts</h2>
                        <p class="card-subtitle">Accounts locked after repeated authentication failures.</p>
                    </div>
                    <span class="badge <?= count($governance['locked_accounts']) > 0 ? 'badge-compromised' : 'badge-verified' ?>">
                        <?= e(count($governance['locked_accounts'])) ?> locked
                    </span>
                </div>
                <?php if (empty($governance['locked_accounts'])): ?>
                    <div class="empty-panel">
                        <?= svg_icon('check', 'icon-md') ?>
                        <p>Zero locked user accounts across all departments.</p>
                        <a href="<?= e(app_url('admin/users.php')) ?>" class="btn btn-secondary btn-sm">Manage Users</a>
                    </div>
                <?php else: ?>
                    <ul class="queue-list" id="lockedAccountsList">
                        <?php foreach ($governance['locked_accounts'] as $lu): ?>
                        <li class="queue-item" data-user-id="<?= e($lu['user_id']) ?>">
                            <div class="queue-item-main">
                                <div class="queue-item-title">
                                    <strong><?= e($lu['full_name']) ?></strong>
                                    <span class="mono text-muted">@<?= e($lu['username']) ?></span>
                                    <span class="badge badge-dept"><?= e($lu['department_code']) ?></span>
                                </div>
                                <div class="queue-item-sub">
                                    <?= e($lu['failed_attempts']) ?> failed attempts &middot; Until: <?= e($lu['locked_until']) ?>
                                </div>
                            </div>
                            <div class="queue-item-actions">
                                <button type="button"
                                        class="btn btn-primary btn-sm"
                                        data-gov-action="unlock_account"
                                        data-user-id="<?= e($lu['user_id']) ?>">Unlock</button>
                            </div>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </article>

            <!-- Retention Policy Status (Admin Only) -->
            <article class="card gov-card">
                <div class="card-header">
                    <div>
                        <h2 class="card-title">Retention Policy Status</h2>
                        <p class="card-subtitle">Compliance posture across classification tiers.</p>
                    </div>
                    <a href="<?= e(app_url('admin/reports.php')) ?>" class="btn btn-secondary btn-sm">Reports</a>
                </div>
                <?php if (empty($governance['retention_policies'])): ?>
                    <div class="empty-panel">
                        <?= svg_icon('file', 'icon-md') ?>
                        <p>No retention policies configured.</p>
                    </div>
                <?php else: ?>
                    <div class="retention-grid">
                        <?php foreach ($governance['retention_policies'] as $rp):
                            $rpBadge = $rp['overdue_count'] > 0 ? 'badge-warning' : ($rp['legal_hold_count'] > 0 ? 'badge-info' : 'badge-verified');
                        ?>
                        <div class="retention-item">
                            <div class="retention-top">
                                <span class="badge <?= e(classification_badge_class($rp['classification'])) ?>"><?= e($rp['classification']) ?></span>
                                <span class="badge <?= e($rpBadge) ?>"><?= e($rp['status']) ?></span>
                            </div>
                            <div class="retention-meta">
                                <span><?= e($rp['doc_count']) ?> docs &middot; <?= e($rp['retention_years']) ?>y retention</span>
                                <span class="mono"><?= e($rp['policy_code']) ?></span>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </article>
            <?php endif; ?>
        </div>
    </section>
    <?php endif; ?>

    <!-- B. Lazy-Loaded Telemetry & Charts Section -->
    <section class="charts-section" aria-label="Security Telemetry Charts">
        <div class="section-toolbar">
            <div>
                <h2 class="section-title">Security Telemetry</h2>
                <p class="section-subtitle">Interactive trends with accessible data-table alternatives.</p>
            </div>
            <div class="range-toggle" role="group" aria-label="Chart Time Window">
                <button type="button" class="chip-btn" data-chart-range="24h" aria-pressed="false">24h</button>
                <button type="button" class="chip-btn is-active" data-chart-range="7d" aria-pressed="true">7d</button>
                <button type="button" class="chip-btn" data-chart-range="30d" aria-pressed="false">30d</button>
            </div>
        </div>

        <div class="charts-grid" id="chartsGrid">
            <!-- Chart 1: Failed Logins & Unauthorized Attempts -->
            <article class="card chart-card" data-chart-card="timeseries">
                <div class="card-header">
                    <div>
                        <h3 class="card-title">Failed Logins &amp; Unauthorized Attempts</h3>
                        <p class="card-subtitle">Stacked by security event type</p>
                    </div>
                    <button type="button" class="btn btn-secondary btn-sm" data-toggle-table="timeseries" aria-expanded="false">
                        <?= svg_icon('table', 'icon-xs') ?>
                        <span>Data Table</span>
                    </button>
                </div>
                <div class="chart-stage" id="chartTimeseriesStage">
                    <div class="skeleton-box" aria-hidden="true"></div>
                </div>
                <div class="chart-table-wrap is-hidden" id="chartTimeseriesTable"></div>
            </article>

            <!-- Chart 2: Access Activity Heatmap -->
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

            <!-- Chart 3: Classification Breakdown -->
            <article class="card chart-card" data-chart-card="classification">
                <div class="card-header">
                    <div>
                        <h3 class="card-title">Documents by Classification Tier</h3>
                        <p class="card-subtitle">Counts and share within your clearance</p>
                    </div>
                    <button type="button" class="btn btn-secondary btn-sm" data-toggle-table="classification" aria-expanded="false">
                        <?= svg_icon('table', 'icon-xs') ?>
                        <span>Data Table</span>
                    </button>
                </div>
                <div class="chart-stage" id="chartClassificationStage">
                    <div class="skeleton-box" aria-hidden="true"></div>
                </div>
                <div class="chart-table-wrap is-hidden" id="chartClassificationTable"></div>
            </article>

            <!-- Chart 4: Integrity Check History -->
            <article class="card chart-card" data-chart-card="integrity">
                <div class="card-header">
                    <div>
                        <h3 class="card-title">Integrity Check History</h3>
                        <p class="card-subtitle" id="integrityLastRunLabel">SHA-256 verification runs</p>
                    </div>
                    <button type="button" class="btn btn-secondary btn-sm" data-toggle-table="integrity" aria-expanded="false">
                        <?= svg_icon('table', 'icon-xs') ?>
                        <span>Data Table</span>
                    </button>
                </div>
                <div class="chart-stage" id="chartIntegrityStage">
                    <div class="skeleton-box" aria-hidden="true"></div>
                </div>
                <div class="chart-table-wrap is-hidden" id="chartIntegrityTable"></div>
            </article>
        </div>
    </section>

    <!-- Main Balanced Two-Column Workspace -->
    <div class="dashboard-main-grid">
        <!-- Left Column: Authorized Documents Table -->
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

        <!-- Right Column: Security Events Feed + Account Security Panel -->
        <aside class="side-stack" aria-label="Security Events and Account Security">
            <!-- Security Events Live Feed -->
            <section class="card events-card">
                <div class="card-header">
                    <div>
                        <h2 class="card-title">Security Events</h2>
                        <p class="card-subtitle">Role-scoped immutable audit stream</p>
                    </div>
                    <div class="btn-row">
                        <button type="button" class="btn btn-secondary btn-sm" id="refreshEventsBtn" aria-label="Refresh security events">
                            <?= svg_icon('refresh', 'icon-xs') ?>
                        </button>
                        <a href="<?= e($scope['full_audit_url']) ?>" class="btn btn-secondary btn-sm">Full Log</a>
                    </div>
                </div>

                <div class="filter-chips" role="group" aria-label="Filter Security Events">
                    <button type="button" class="chip-btn is-active" data-event-filter="all" aria-pressed="true">All</button>
                    <button type="button" class="chip-btn" data-event-filter="critical" aria-pressed="false">Critical</button>
                    <button type="button" class="chip-btn" data-event-filter="unauthorized" aria-pressed="false">Blocked</button>
                    <button type="button" class="chip-btn" data-event-filter="integrity" aria-pressed="false">Integrity</button>
                    <button type="button" class="chip-btn" data-event-filter="auth" aria-pressed="false">Auth</button>
                    <button type="button" class="chip-btn" data-event-filter="documents" aria-pressed="false">Docs</button>
                </div>

                <ul class="events-feed" id="securityEventsFeed" aria-live="polite">
                <?php if (empty($initialEvents['items'])): ?>
                    <li class="empty-panel">
                        <?= svg_icon('activity', 'icon-md') ?>
                        <p>No security events match this filter.</p>
                    </li>
                <?php else: ?>
                    <?php foreach ($initialEvents['items'] as $ev):
                        $sevLower = strtolower($ev['severity']);
                        $sevIcon = $ev['severity'] === 'CRITICAL' ? 'x_circle' : ($ev['severity'] === 'WARNING' ? 'alert' : 'check');
                    ?>
                    <li class="event-row event-row--<?= e($sevLower) ?>">
                        <div class="event-row-top">
                            <span class="badge <?= e(severity_badge_class($ev['severity'])) ?>">
                                <?= svg_icon($sevIcon, 'icon-xs') ?>
                                <span><?= e($ev['severity']) ?></span>
                            </span>
                            <span class="event-action mono"><?= e($ev['action']) ?></span>
                            <span class="event-time" title="<?= e($ev['timestamp']) ?>"><?= e($ev['timestamp_rel']) ?></span>
                        </div>
                        <div class="event-row-meta">
                            <span>Actor: <strong class="mono"><?= e($ev['actor']) ?></strong></span>
                            <span>Resource:
                                <?php if ($ev['resource_url']): ?>
                                    <a href="<?= e($ev['resource_url']) ?>" class="mono"><?= e($ev['resource']) ?></a>
                                <?php else: ?>
                                    <span class="mono"><?= e($ev['resource']) ?></span>
                                <?php endif; ?>
                            </span>
                            <span>Result: <strong><?= e($ev['result']) ?></strong></span>
                        </div>
                    </li>
                    <?php endforeach; ?>
                <?php endif; ?>
                </ul>
            </section>

            <!-- Account Security Panel -->
            <section class="card account-sec-card">
                <div class="card-header">
                    <div>
                        <h2 class="card-title">Account Security</h2>
                        <p class="card-subtitle"><?= e($accountSec['full_name']) ?> (<span class="mono">@<?= e($accountSec['username']) ?></span>)</p>
                    </div>
                    <a href="<?= e(app_url('profile.php')) ?>" class="btn btn-secondary btn-sm">Manage</a>
                </div>

                <dl class="meta-list">
                    <div class="meta-item">
                        <dt>Last Login</dt>
                        <dd><?= e($accountSec['last_login_rel']) ?> &middot; <span class="mono"><?= e($accountSec['last_login_ip']) ?></span></dd>
                    </div>
                    <div class="meta-item">
                        <dt>Device</dt>
                        <dd><?= e($accountSec['device_label']) ?></dd>
                    </div>
                    <div class="meta-item">
                        <dt>MFA Status</dt>
                        <dd>
                            <?php if ($accountSec['mfa_enabled']): ?>
                                <span class="badge badge-verified"><?= svg_icon('check', 'icon-xs') ?> Enabled (<?= e($accountSec['mfa_method']) ?>)</span>
                            <?php else: ?>
                                <span class="badge badge-warning"><?= svg_icon('alert', 'icon-xs') ?> Not Configured</span>
                            <?php endif; ?>
                        </dd>
                    </div>
                    <div class="meta-item">
                        <dt>Session Expiry</dt>
                        <dd>
                            <span class="mono" id="accountSessionCountdown" data-seconds="<?= e($accountSec['session']['remaining_seconds']) ?>">--:--</span>
                            <span class="text-muted">(Server-enforced)</span>
                        </dd>
                    </div>
                    <div class="meta-item meta-item-stack">
                        <dt>Session Cookie Flags</dt>
                        <dd class="cookie-badges">
                            <?php foreach ($accountSec['cookies'] as $ck): ?>
                                <span class="badge <?= $ck['active'] ? 'badge-verified' : 'badge-warning' ?>" title="<?= e($ck['detail']) ?>">
                                    <?= svg_icon($ck['active'] ? 'check' : 'alert', 'icon-xs') ?>
                                    <span><?= e($ck['label']) ?></span>
                                </span>
                            <?php endforeach; ?>
                        </dd>
                    </div>
                </dl>

                <div class="sessions-block">
                    <h3 class="sessions-heading">Active Sessions (<?= e(count($accountSec['active_sessions'])) ?>)</h3>
                    <?php if (empty($accountSec['active_sessions'])): ?>
                        <p class="text-muted">No active sessions recorded.</p>
                    <?php else: ?>
                        <ul class="sessions-list" id="activeSessionsList">
                            <?php foreach ($accountSec['active_sessions'] as $sess): ?>
                            <li class="session-item" data-session-pk="<?= e($sess['session_pk']) ?>">
                                <div>
                                    <div class="session-device">
                                        <strong><?= e($sess['device_label']) ?></strong>
                                        <?php if ($sess['is_current']): ?>
                                            <span class="badge badge-info">Current</span>
                                        <?php endif; ?>
                                    </div>
                                    <div class="session-meta mono">
                                        <?= e($sess['ip_masked']) ?> &middot; Seen <?= e($sess['last_seen_at']) ?>
                                    </div>
                                </div>
                                <button type="button"
                                        class="btn btn-secondary btn-sm"
                                        data-revoke-session="<?= e($sess['session_pk']) ?>"
                                        data-is-current="<?= $sess['is_current'] ? '1' : '0' ?>">Revoke</button>
                            </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>
            </section>
        </aside>
    </div>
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
