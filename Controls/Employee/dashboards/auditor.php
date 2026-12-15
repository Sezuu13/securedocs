<?php
/**
 * Auditor Dashboard View — Read-Only Enterprise Compliance & Audit Oversight
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

render_dashboard_overview($scope, $currentUser, $kpis, $accountSec, $compromisedCount, [
    'heading'  => 'Compliance & Audit Oversight',
    'subtitle' => $scope['scope_detail'],
    'actions'  => [
        ['href' => app_url('admin/audit_logs.php'), 'label' => 'Open Audit Console', 'icon' => 'activity', 'class' => 'btn-primary btn-sm'],
        ['href' => app_url('admin/reports.php'), 'label' => 'Compliance Reports', 'icon' => 'chart'],
        ['href' => app_url('documents/verify_integrity.php'), 'label' => 'Integrity Status', 'icon' => 'check'],
    ],
]);
?>

<section class="dashboard-two-col" aria-label="Enterprise Threat and Access Telemetry">
    <?php
    render_dashboard_chart_timeseries('Enterprise Security Events Trend', 'Failed logins, lockouts & unauthorized attempts across all departments');
    render_dashboard_chart_heatmap('Enterprise Access Activity by Hour', 'Detect off-hours access anomalies (22:00–05:59)');
    ?>
</section>

<section class="dashboard-two-col" id="chartsGrid" aria-label="Integrity Audit and Classification Exposure">
    <?php
    render_dashboard_chart_integrity('SHA-256 Integrity Audit Timeline', false);
    render_dashboard_chart_classification('Enterprise Classification Exposure', 'Read-only inventory across all 4 classification tiers');
    ?>
</section>

<?php
render_dashboard_events_panel(
    $initialEvents,
    $scope,
    'Immutable Enterprise Audit Stream',
    'Real-time read-only security & compliance log across all departments',
    'Read-Only Audit Stream'
);
render_dashboard_docs_panel(
    $initialDocs,
    $currentUser,
    'Document Metadata Inspection (Read-Only)',
    'Inspect metadata & integrity across all tiers; physical downloads restricted to Public documents.'
);
?>
