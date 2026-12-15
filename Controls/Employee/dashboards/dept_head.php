<?php
/**
 * Department Head Dashboard View — Department Governance, Clearances & Team Vault
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

render_dashboard_overview($scope, $currentUser, $kpis, $accountSec, $compromisedCount, [
    'heading'  => 'Department Governance Overview',
    'subtitle' => $scope['scope_detail'],
    'actions'  => [
        ['href' => app_url('documents/index.php'), 'label' => 'Manage Permissions', 'icon' => 'shield'],
        ['href' => app_url('documents/verify_integrity.php'), 'label' => 'Verify Dept Integrity', 'icon' => 'check'],
        ['href' => $scope['full_audit_url'], 'label' => $scope['full_audit_label'], 'icon' => 'activity'],
    ],
]);
?>

<section class="bento-grid" aria-label="Department Clearances and Classification Posture">
    <?php
    render_dashboard_governance_panel(
        $governance,
        $kpis,
        'Department Clearances & Reviews',
        'Approve department access requests & scheduled reviews',
        'deptGovernanceQueue'
    );
    render_dashboard_chart_classification(
        'Department Classification Breakdown',
        'Visibility distribution across ' . $scope['scope_label']
    );
    ?>
</section>

<section class="dashboard-two-col" id="chartsGrid" aria-label="Department Security Telemetry">
    <?php
    render_dashboard_chart_timeseries('Department Security Trend', 'Blocked attempts & auth failures in your department');
    render_dashboard_chart_heatmap('Department Access Activity by Hour', 'Spot off-hours department document access (22:00–05:59)');
    ?>
</section>

<?php
render_dashboard_docs_panel(
    $initialDocs,
    $currentUser,
    'Department Document Vault',
    'Documents in ' . $scope['scope_label'] . ' & cleared records; Restricted downloads are audited.'
);
render_dashboard_events_panel(
    $initialEvents,
    $scope,
    'Department Activity & Security Events',
    'Access, download, and clearance events for ' . $scope['scope_label'],
    'Department Audit Stream'
);
?>
