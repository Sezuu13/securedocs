<?php
/**
 * SecureDocs - Role-Aware Security Operations Dashboard Controller
 *
 * Server-side role scoping, KPI computation, governance queues, and initial
 * document/event/account state. Dispatches to distinct role-specific views
 * under Controls/Employee/dashboards/. Charts lazy-load via /api/dashboard/charts.php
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
$governance = dashboard_fetch_governance($pdo, $currentUser);
$kpis = dashboard_fetch_kpis($pdo, $currentUser, $authorizedDocs, $governance);
$initialDocs = dashboard_fetch_documents($pdo, $currentUser, [
    'page'     => 1,
    'per_page' => TABLE_DASHBOARD_DOCS_LIMIT,
    'sort'     => 'updated_at',
    'dir'      => 'desc',
], $authorizedDocs);
$initialEvents = dashboard_fetch_events($pdo, $currentUser, 'all', 10);
$accountSec = dashboard_fetch_account_security($pdo, $currentUser);

// Count active tamper alerts from authorized documents
$compromisedCount = 0;
foreach ($authorizedDocs as $ad) {
    if (($ad['integrity_status'] ?? '') === 'Compromised') {
        $compromisedCount++;
    }
}

$pageTitle = (string) ($scope['page_title'] ?? 'Security Operations Dashboard');
$pageSubtitle = $scope['role_label'] . ' · Scope: ' . $scope['scope_label'];
$activeNav = 'dashboard';
$loadDashboardJs = true;

require_once __DIR__ . '/dashboards/_components.php';
$pageStyles = ['assets/css/pages/dashboard.css'];
include APP_ROOT . '/includes/header.php';
?>

<div class="dashboard-root"
     id="dashboardRoot"
     data-charts-url="<?= e(app_url('api/dashboard/charts.php')) ?>"
     data-events-url="<?= e(app_url('api/dashboard/events.php')) ?>"
     data-docs-url="<?= e(app_url('api/dashboard/documents.php')) ?>"
     data-actions-url="<?= e(app_url('api/dashboard/actions.php')) ?>"
     data-role-key="<?= e($scope['role_key']) ?>">

    <?php
    $roleViewMap = [
        'admin'         => __DIR__ . '/dashboards/admin.php',
        'dept_head'     => __DIR__ . '/dashboards/dept_head.php',
        'doc_officer'   => __DIR__ . '/dashboards/doc_officer.php',
        'auditor'       => __DIR__ . '/dashboards/auditor.php',
        'standard_user' => __DIR__ . '/dashboards/standard_user.php',
    ];
    $roleView = $roleViewMap[$scope['role_key']] ?? $roleViewMap['standard_user'];
    include $roleView;
    ?>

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
