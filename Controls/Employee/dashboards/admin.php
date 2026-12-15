<?php
/**
 * System Administrator Dashboard View — Full Security Operations Center (SOC)
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

render_dashboard_overview($scope, $currentUser, $kpis, $accountSec, $compromisedCount, [
    'heading'  => 'Security Posture Overview',
    'subtitle' => $scope['scope_detail'],
    'actions'  => [
        ['href' => app_url('documents/verify_integrity.php'), 'label' => 'Verify Integrity', 'icon' => 'check'],
        ['href' => $scope['full_audit_url'], 'label' => $scope['full_audit_label'], 'icon' => 'activity'],
    ],
]);
?>

<section class="bento-grid" aria-label="Operational Governance and Telemetry Trend">
    <?php
    render_dashboard_governance_panel($governance, $kpis, 'Governance & Activity', 'Access requests, reviews & compliance');
    render_dashboard_chart_timeseries('Security Events Trend', 'Failed logins & unauthorized attempts');
    ?>
</section>

<section class="dashboard-activity-docs-grid" id="chartsGrid" aria-label="Access Activity and Authorized Documents">
    <?php
    render_dashboard_chart_heatmap('Access Activity by Hour', 'Spot off-hours access (22:00–05:59)');
    render_dashboard_docs_panel($initialDocs, $currentUser);
    ?>
</section>

<?php render_dashboard_events_panel($initialEvents, $scope); ?>
