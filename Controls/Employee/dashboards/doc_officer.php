<?php
/**
 * Document Officer Dashboard View — Document Custody, SHA-256 Integrity & Versioning
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

render_dashboard_overview($scope, $currentUser, $kpis, $accountSec, $compromisedCount, [
    'heading'  => 'Document Custody & Integrity Overview',
    'subtitle' => $scope['scope_detail'],
    'actions'  => [
        ['href' => app_url('documents/verify_integrity.php'), 'label' => 'Run Integrity Check', 'icon' => 'check', 'class' => 'btn-primary btn-sm'],
        ['href' => app_url('documents/upload.php'), 'label' => 'Upload Document', 'icon' => 'upload'],
        ['href' => app_url('admin/reports.php'), 'label' => 'Reports', 'icon' => 'chart'],
        ['href' => app_url('documents/index.php'), 'label' => 'Open Vault', 'icon' => 'file'],
    ],
]);
?>

<section class="dashboard-two-col" id="chartsGrid" aria-label="Integrity Verification and Classification Posture">
    <?php
    render_dashboard_chart_integrity('SHA-256 Verification Run History', true);
    render_dashboard_chart_classification('Custody Classification Breakdown', 'Active documents across Public, Internal & Confidential tiers');
    ?>
</section>

<?php
render_dashboard_docs_panel(
    $initialDocs,
    $currentUser,
    'Custody Document Registry',
    'Manage metadata, versions, and SHA-256 verification status across documents in your custody.'
);
render_dashboard_events_panel(
    $initialEvents,
    $scope,
    'Custody & Integrity Events',
    'Uploads, version revisions, and SHA-256 verification checks',
    'Custody Audit Stream'
);
?>
