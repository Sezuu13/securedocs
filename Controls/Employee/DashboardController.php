<?php
/**
 * SecureDocs - Employee / Role-Aware Enterprise Dashboard Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$pageTitle = 'Security Dashboard';
$pageSubtitle = 'Welcome back, ' . $currentUser['full_name'] . ' — ' . $currentUser['department_name'];
$activeNav = 'dashboard';

$docsStmt = $pdo->query(
    'SELECT d.*, dept.department_code, dept.department_name,
            u.full_name AS owner_name
     FROM documents d
     INNER JOIN departments dept ON dept.department_id = d.department_id
     INNER JOIN users u ON u.user_id = d.owner_user_id
     WHERE d.is_soft_deleted = 0
     ORDER BY d.updated_at DESC'
);
$allDocs = $docsStmt->fetchAll();

$authorizedDocs = [];
$verifiedCount = 0;
$compromisedCount = 0;
$restrictedAssignedCount = 0;
$classCounts = ['Public' => 0, 'Internal' => 0, 'Confidential' => 0, 'Restricted' => 0];

foreach ($allDocs as $doc) {
    if (can_view_document($pdo, $doc, $currentUser)) {
        $authorizedDocs[] = $doc;
        if ($doc['integrity_status'] === 'Verified') {
            $verifiedCount++;
        } elseif ($doc['integrity_status'] === 'Compromised') {
            $compromisedCount++;
        }
        if ($doc['classification'] === 'Restricted') {
            $restrictedAssignedCount++;
        }
        $classCounts[$doc['classification']] = ($classCounts[$doc['classification']] ?? 0) + 1;
    }
}

$totalAuthorized = count($authorizedDocs);
$recentDocs = array_slice($authorizedDocs, 0, TABLE_DASHBOARD_DOCS_LIMIT);

$isSecurityOversight = can_view_audit_logs($currentUser);
$securityMetrics = [
    'unauthorized_attempts' => 0,
    'tamper_events'         => 0,
    'failed_logins_24h'     => 0,
    'locked_accounts'       => 0,
    'active_users'          => 0,
];

if ($isSecurityOversight) {
    $securityMetrics['unauthorized_attempts'] = (int) $pdo->query(
        "SELECT COUNT(*) FROM audit_logs WHERE action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT')"
    )->fetchColumn();

    $securityMetrics['tamper_events'] = (int) $pdo->query(
        "SELECT COUNT(*) FROM audit_logs WHERE action_type = 'INTEGRITY_TAMPER_DETECTED'"
    )->fetchColumn();

    $securityMetrics['failed_logins_24h'] = (int) $pdo->query(
        "SELECT COUNT(*) FROM login_attempts WHERE was_successful = 0 AND attempted_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
    )->fetchColumn();

    $securityMetrics['locked_accounts'] = (int) $pdo->query(
        "SELECT COUNT(*) FROM users WHERE account_status = 'Locked'"
    )->fetchColumn();

    $securityMetrics['active_users'] = (int) $pdo->query(
        "SELECT COUNT(*) FROM users WHERE account_status = 'Active'"
    )->fetchColumn();

    $logStmt = $pdo->prepare(
        'SELECT log_id, username_snapshot, action_type, description, severity, ip_address, created_at
         FROM audit_logs
         ORDER BY log_id DESC
         LIMIT :lim'
    );
    $logStmt->bindValue(':lim', TABLE_DASHBOARD_LOGS_LIMIT, PDO::PARAM_INT);
    $logStmt->execute();
    $recentLogs = $logStmt->fetchAll();
} else {
    $logStmt = $pdo->prepare(
        'SELECT log_id, username_snapshot, action_type, description, severity, ip_address, created_at
         FROM audit_logs
         WHERE user_id = :uid
         ORDER BY log_id DESC
         LIMIT :lim'
    );
    $logStmt->bindValue(':uid', (int) $currentUser['user_id'], PDO::PARAM_INT);
    $logStmt->bindValue(':lim', TABLE_DASHBOARD_LOGS_LIMIT, PDO::PARAM_INT);
    $logStmt->execute();
    $recentLogs = $logStmt->fetchAll();
}

include APP_ROOT . '/includes/header.php';
?>

<?php if ($compromisedCount > 0): ?>
<div class="callout callout-danger">
    <strong>Integrity Alert:</strong>
    <?= e($compromisedCount) ?> document(s) in your visible repository failed SHA-256 verification and are flagged as
    <strong>COMPROMISED / TAMPERED</strong>.
    <a href="<?= e(app_url('documents/verify_integrity.php')) ?>">Investigate immediately &rarr;</a>
</div>
<?php endif; ?>

<section class="grid-stats">
    <div class="stat-card">
        <div>
            <div class="stat-label">Accessible Documents</div>
            <div class="stat-value"><?= e($totalAuthorized) ?></div>
            <div class="stat-note">Filtered by your RBAC clearance</div>
        </div>
        <div class="stat-icon stat-icon-blue"><?= svg_icon('file', 'icon-md') ?></div>
    </div>

    <div class="stat-card">
        <div>
            <div class="stat-label">SHA-256 Verified</div>
            <div class="stat-value"><?= e($verifiedCount) ?></div>
            <div class="stat-note">Confirmed intact digests</div>
        </div>
        <div class="stat-icon stat-icon-green"><?= svg_icon('check', 'icon-md') ?></div>
    </div>

    <div class="stat-card">
        <div>
            <div class="stat-label">Tamper Alerts</div>
            <div class="stat-value <?= $compromisedCount > 0 ? 'text-danger' : '' ?>"><?= e($compromisedCount) ?></div>
            <div class="stat-note"><?= $compromisedCount > 0 ? 'Immediate investigation needed' : 'No active mismatches' ?></div>
        </div>
        <div class="stat-icon stat-icon-red"><?= svg_icon('alert', 'icon-md') ?></div>
    </div>

    <?php if ($isSecurityOversight): ?>
    <div class="stat-card">
        <div>
            <div class="stat-label">Unauthorized Attempts</div>
            <div class="stat-value"><?= e($securityMetrics['unauthorized_attempts']) ?></div>
            <div class="stat-note">Blocked access/download logs</div>
        </div>
        <div class="stat-icon stat-icon-amber"><?= svg_icon('lock', 'icon-md') ?></div>
    </div>

    <div class="stat-card">
        <div>
            <div class="stat-label">Failed Logins (24h)</div>
            <div class="stat-value"><?= e($securityMetrics['failed_logins_24h']) ?></div>
            <div class="stat-note"><?= e($securityMetrics['locked_accounts']) ?> locked &middot; <?= e($securityMetrics['active_users']) ?> active users</div>
        </div>
        <div class="stat-icon stat-icon-rose"><?= svg_icon('users', 'icon-md') ?></div>
    </div>
    <?php else: ?>
    <div class="stat-card">
        <div>
            <div class="stat-label">Restricted Assigned</div>
            <div class="stat-value"><?= e($restrictedAssignedCount) ?></div>
            <div class="stat-note">Explicitly granted ACL records</div>
        </div>
        <div class="stat-icon stat-icon-rose"><?= svg_icon('lock', 'icon-md') ?></div>
    </div>
    <?php endif; ?>
</section>

<div class="grid-main-side">
    <section class="card">
        <div class="card-header">
            <div>
                <h2 class="card-title">Recently Updated Authorized Documents</h2>
                <p class="card-subtitle">Only records permitted by your role, department, and explicit ACL are listed.</p>
            </div>
            <div class="btn-row">
                <?php if ($currentUser['role'] !== 'Auditor'): ?>
                    <a href="<?= e(app_url('documents/upload.php')) ?>" class="btn btn-primary btn-sm">
                        <?= svg_icon('upload', 'icon-xs') ?> Upload
                    </a>
                <?php endif; ?>
                <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">View All</a>
            </div>
        </div>

        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Document</th>
                        <th>Classification</th>
                        <th>Version</th>
                        <th>Integrity</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                <?php if (empty($recentDocs)): ?>
                    <tr><td colspan="5" class="empty-state">No authorized documents found.</td></tr>
                <?php else: ?>
                    <?php foreach ($recentDocs as $doc): ?>
                        <tr class="<?= $doc['integrity_status'] === 'Compromised' ? 'row-compromised' : '' ?>">
                            <td>
                                <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="doc-title-link">
                                    <?= e($doc['title']) ?>
                                </a>
                                <span class="cell-sub mono"><?= e($doc['document_code']) ?> &middot; <?= e($doc['department_code']) ?> &middot; <?= e($doc['category']) ?></span>
                            </td>
                            <td>
                                <span class="badge <?= e(classification_badge_class($doc['classification'])) ?>">
                                    <?= e($doc['classification']) ?>
                                </span>
                            </td>
                            <td><span class="mono"><?= e($doc['current_version_label']) ?></span></td>
                            <td>
                                <span class="badge <?= e(integrity_badge_class($doc['integrity_status'])) ?>">
                                    <?= e($doc['integrity_status'] === 'Compromised' ? 'COMPROMISED' : $doc['integrity_status']) ?>
                                </span>
                            </td>
                            <td>
                                <div class="table-actions">
                                    <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">Details</a>
                                    <?php if (can_download_document($pdo, $doc, $currentUser)): ?>
                                        <a href="<?= e(app_url('documents/download.php?doc_id=' . $doc['document_id'])) ?>" class="btn btn-primary btn-sm">Download</a>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>

    <div>
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">Accessible Breakdown by Tier</h2>
            </div>
            <div class="bar-chart">
                <?php
                $denom = max(1, $totalAuthorized);
                foreach (CLASSIFICATIONS as $cls):
                    $cnt = $classCounts[$cls] ?? 0;
                    $pct = round(($cnt / $denom) * 100);
                    $fillClass = 'bar-fill-' . strtolower($cls);
                ?>
                    <div class="bar-row">
                        <span><?= e($cls) ?></span>
                        <div class="bar-track">
                            <div class="bar-fill <?= e($fillClass) ?>" data-bar-width="<?= e($pct) ?>"></div>
                        </div>
                        <span class="mono"><?= e($cnt) ?></span>
                    </div>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="card">
            <div class="card-header">
                <h2 class="card-title">Security Posture Summary</h2>
            </div>
            <dl class="meta-list">
                <div class="meta-item">
                    <dt>Signed In As</dt>
                    <dd class="mono"><?= e($currentUser['username']) ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Last Login IP</dt>
                    <dd class="mono"><?= e($currentUser['last_login_ip'] ?: '—') ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Session Protection</dt>
                    <dd><span class="badge badge-verified">HttpOnly &middot; Strict</span></dd>
                </div>
                <div class="meta-item">
                    <dt>Role Mode</dt>
                    <dd><?= $currentUser['role'] === 'Auditor' ? 'Read-Only Oversight' : 'Standard RBAC Enforced' ?></dd>
                </div>
            </dl>
            <div class="btn-row mt-2">
                <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">Run Integrity Check</a>
                <a href="<?= e(app_url('profile.php')) ?>" class="btn btn-secondary btn-sm">Security Profile</a>
            </div>
        </section>
    </div>
</div>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title"><?= $isSecurityOversight ? 'Latest Security Audit Events' : 'My Recent Account Activity' ?></h2>
            <p class="card-subtitle">Immutable append-only records protected by database triggers.</p>
        </div>
        <?php if ($isSecurityOversight): ?>
            <a href="<?= e(app_url('admin/audit_logs.php')) ?>" class="btn btn-secondary btn-sm">Open Investigation View</a>
        <?php endif; ?>
    </div>
    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Event</th>
                    <th>Severity</th>
                    <th>Description</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($recentLogs)): ?>
                <tr><td colspan="5" class="empty-state">No recent audit events recorded yet.</td></tr>
            <?php else: ?>
                <?php foreach ($recentLogs as $log): ?>
                    <tr>
                        <td class="mono text-xs"><?= e(format_datetime($log['created_at'])) ?></td>
                        <td class="mono"><?= e($log['username_snapshot'] ?: 'system') ?></td>
                        <td><span class="mono text-xs"><?= e($log['action_type']) ?></span></td>
                        <td><span class="badge <?= e(severity_badge_class($log['severity'])) ?>"><?= e($log['severity']) ?></span></td>
                        <td class="text-sm"><?= e($log['description']) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
