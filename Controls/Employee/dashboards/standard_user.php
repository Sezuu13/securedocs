<?php
/**
 * Standard User (Employee) Dashboard View — Personal Workspace & Account Security
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

render_dashboard_overview($scope, $currentUser, $kpis, $accountSec, $compromisedCount, [
    'heading'          => 'My Workspace & Security',
    'subtitle'         => $scope['scope_detail'],
    'grid_class'       => 'kpi-grid kpi-grid--4',
    'show_scope_badge' => false,
    'actions'          => [],
]);
?>

<section class="dashboard-user-grid" aria-label="My Documents and Account Security">
    <?php
    render_dashboard_docs_panel(
        $initialDocs,
        $currentUser,
        'My Accessible Documents',
        'Public, department Internal, and explicitly cleared records available to you.'
    );
    render_dashboard_account_security_card($accountSec);
    ?>
</section>

<section class="dashboard-activity-docs-grid" id="chartsGrid" aria-label="Document Tiers and Recent Activity">
    <?php
    render_dashboard_chart_classification('My Document Tiers', 'Documents visible in your scope');
    render_dashboard_events_panel(
        $initialEvents,
        $scope,
        'My Recent Activity',
        'Your personal document access and authentication history',
        'Personal Activity Log'
    );
    ?>
</section>
