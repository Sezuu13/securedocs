<?php
/**
 * SecureDocs - Auditor: Security Monitoring & Audit Trail Investigation Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_role(['System Administrator', 'Auditor']);
$pdo = get_db();

$pageTitle = 'Security Monitoring & Audit Trail';
$pageSubtitle = 'Investigate unauthorized attempts, SHA-256 tamper alerts, lockouts, and document access trails.';
$activeNav = 'audit_logs';

$allActions = TABLE_AUDIT_ACTION_TYPES;
$perPage    = TABLE_AUDIT_PER_PAGE;

$preset   = (string) ($_GET['preset'] ?? 'all');
$userId   = isset($_GET['user_id']) && ctype_digit((string) $_GET['user_id']) ? (int) $_GET['user_id'] : 0;
$action   = (string) ($_GET['action_type'] ?? '');
$severity = (string) ($_GET['severity'] ?? '');
$dateFrom = (string) ($_GET['date_from'] ?? '');
$dateTo   = (string) ($_GET['date_to'] ?? '');
$search   = trim((string) ($_GET['q'] ?? ''));
$page     = isset($_GET['page']) && ctype_digit((string) $_GET['page']) ? max(1, (int) $_GET['page']) : 1;

if (!in_array($action, $allActions, true)) {
    $action = '';
}
if (!in_array($severity, TABLE_AUDIT_SEVERITIES, true)) {
    $severity = '';
}
if (!array_key_exists($preset, TABLE_AUDIT_PRESETS)) {
    $preset = 'all';
}
if ($dateFrom !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom)) {
    $dateFrom = '';
}
if ($dateTo !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo)) {
    $dateTo = '';
}

$filterClause = build_audit_filter_clause([
    'preset'      => $preset,
    'user_id'     => $userId,
    'action_type' => $action,
    'severity'    => $severity,
    'date_from'   => $dateFrom,
    'date_to'     => $dateTo,
    'q'           => $search,
]);
$whereSql = $filterClause['whereSql'];
$params   = $filterClause['params'];

$kpis = fetch_audit_kpis($pdo);

$cntStmt = $pdo->prepare("SELECT COUNT(*) FROM audit_logs al $whereSql");
$cntStmt->execute($params);
$totalRows  = (int) $cntStmt->fetchColumn();
$totalPages = max(1, (int) ceil($totalRows / $perPage));
$page       = min($page, $totalPages);
$offset     = ($page - 1) * $perPage;

$dataSql = "SELECT al.*, d.document_code, d.title AS document_title
            FROM audit_logs al
            LEFT JOIN documents d ON d.document_id = al.target_document_id
            $whereSql
            ORDER BY al.log_id DESC
            LIMIT :limit OFFSET :offset";
$dataStmt = $pdo->prepare($dataSql);
foreach ($params as $k => $v) {
    $dataStmt->bindValue($k, $v, is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR);
}
$dataStmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$dataStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$dataStmt->execute();
$logs = $dataStmt->fetchAll();

$failedStmt = $pdo->prepare(
    'SELECT username, ip_address, failure_reason, attempted_at
     FROM login_attempts
     WHERE was_successful = 0
     ORDER BY attempt_id DESC
     LIMIT :lim'
);
$failedStmt->bindValue(':lim', TABLE_FAILED_LOGINS_LIMIT, PDO::PARAM_INT);
$failedStmt->execute();
$failedAttempts = $failedStmt->fetchAll();

$usersList = $pdo->query('SELECT user_id, username, full_name FROM users ORDER BY full_name')->fetchAll();

$baseQuery = [
    'user_id'     => $userId ?: '',
    'action_type' => $action,
    'severity'    => $severity,
    'date_from'   => $dateFrom,
    'date_to'     => $dateTo,
    'q'           => $search,
];

include APP_ROOT . '/includes/header.php';
?>

<section class="grid-stats">
    <div class="stat-card">
        <div>
            <div class="stat-label">Total Audit Events</div>
            <div class="stat-value"><?= e((int) ($kpis['total_events'] ?? 0)) ?></div>
        </div>
        <div class="stat-icon stat-icon-blue"><?= svg_icon('activity', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Unauthorized Attempts</div>
            <div class="stat-value <?= (int) ($kpis['unauth_count'] ?? 0) > 0 ? 'text-danger' : '' ?>"><?= e((int) ($kpis['unauth_count'] ?? 0)) ?></div>
        </div>
        <div class="stat-icon stat-icon-amber"><?= svg_icon('lock', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Integrity Violations</div>
            <div class="stat-value <?= (int) ($kpis['tamper_count'] ?? 0) > 0 ? 'text-danger' : '' ?>"><?= e((int) ($kpis['tamper_count'] ?? 0)) ?></div>
        </div>
        <div class="stat-icon stat-icon-red"><?= svg_icon('alert', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Account Lockouts</div>
            <div class="stat-value"><?= e((int) ($kpis['lockout_count'] ?? 0)) ?></div>
        </div>
        <div class="stat-icon stat-icon-rose"><?= svg_icon('users', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Critical Severity</div>
            <div class="stat-value <?= (int) ($kpis['critical_count'] ?? 0) > 0 ? 'text-danger' : '' ?>"><?= e((int) ($kpis['critical_count'] ?? 0)) ?></div>
        </div>
        <div class="stat-icon stat-icon-red"><?= svg_icon('shield', 'icon-md') ?></div>
    </div>
</section>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Immutable Security Investigation Console</h2>
            <p class="card-subtitle">Audit records are protected by MariaDB BEFORE UPDATE / BEFORE DELETE triggers and cannot be altered.</p>
        </div>
        <a href="<?= e(app_url('admin/reports.php')) ?>" class="btn btn-primary btn-sm">
            <?= svg_icon('chart', 'icon-xs') ?> Open Printable Reports
        </a>
    </div>

    <div class="filter-pills">
        <?php foreach (TABLE_AUDIT_PRESETS as $key => $label): ?>
            <?php $pillUrl = app_url('admin/audit_logs.php?' . http_build_query(['preset' => $key])); ?>
            <a href="<?= e($pillUrl) ?>" class="pill-link <?= $preset === $key ? 'is-active' : '' ?>"><?= e($label) ?></a>
        <?php endforeach; ?>
    </div>

    <form method="get" action="<?= e(app_url('admin/audit_logs.php')) ?>" class="filter-bar">
        <input type="hidden" name="preset" value="<?= e($preset) ?>">

        <div class="filter-field filter-field-lg">
            <label for="audit_q">Keyword / Username / IP</label>
            <input type="text" id="audit_q" name="q" class="form-control" value="<?= e($search) ?>" placeholder="Search descriptions, usernames, IPs...">
        </div>

        <div class="filter-field">
            <label for="audit_user">User</label>
            <select id="audit_user" name="user_id" class="form-control">
                <option value="0">All Users</option>
                <?php foreach ($usersList as $u): ?>
                    <option value="<?= e($u['user_id']) ?>" <?= $userId === (int) $u['user_id'] ? 'selected' : '' ?>>
                        <?= e($u['username'] . ' (' . $u['full_name'] . ')') ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="audit_action">Action Type</label>
            <select id="audit_action" name="action_type" class="form-control">
                <option value="">All Actions</option>
                <?php foreach ($allActions as $act): ?>
                    <option value="<?= e($act) ?>" <?= $action === $act ? 'selected' : '' ?>><?= e($act) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="audit_severity">Severity</label>
            <select id="audit_severity" name="severity" class="form-control">
                <option value="">All Severities</option>
                <?php foreach (TABLE_AUDIT_SEVERITIES as $sev): ?>
                    <option value="<?= e($sev) ?>" <?= $severity === $sev ? 'selected' : '' ?>><?= e($sev) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="audit_from">Date From</label>
            <input type="date" id="audit_from" name="date_from" class="form-control" value="<?= e($dateFrom) ?>">
        </div>

        <div class="filter-field">
            <label for="audit_to">Date To</label>
            <input type="date" id="audit_to" name="date_to" class="form-control" value="<?= e($dateTo) ?>">
        </div>

        <div class="btn-row">
            <button type="submit" class="btn btn-primary btn-sm">Filter</button>
            <a href="<?= e(app_url('admin/audit_logs.php')) ?>" class="btn btn-secondary btn-sm">Reset</a>
        </div>
    </form>

    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Action Type</th>
                    <th>Document</th>
                    <th>Severity</th>
                    <th>IP Address</th>
                    <th>Description</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($logs)): ?>
                <tr><td colspan="8" class="empty-state">No audit records matched the current filters.</td></tr>
            <?php else: ?>
                <?php foreach ($logs as $log): ?>
                    <tr class="<?= $log['severity'] === 'CRITICAL' ? 'row-compromised' : '' ?>">
                        <td class="mono text-xs">#<?= e($log['log_id']) ?></td>
                        <td class="mono text-xs"><?= e(format_datetime($log['created_at'])) ?></td>
                        <td class="mono"><?= e($log['username_snapshot'] ?: 'anonymous') ?></td>
                        <td class="mono text-xs"><?= e($log['action_type']) ?></td>
                        <td>
                            <?php if ($log['document_code']): ?>
                                <a href="<?= e(app_url('documents/view.php?id=' . $log['target_document_id'])) ?>" class="mono text-xs">
                                    <?= e($log['document_code']) ?>
                                </a>
                            <?php else: ?>
                                <span class="text-muted">—</span>
                            <?php endif; ?>
                        </td>
                        <td><span class="badge <?= e(severity_badge_class($log['severity'])) ?>"><?= e($log['severity']) ?></span></td>
                        <td class="mono text-xs"><?= e($log['ip_address']) ?></td>
                        <td class="text-sm"><?= e($log['description']) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>

    <div class="pagination">
        <span>Showing <?= e(count($logs)) ?> of <?= e($totalRows) ?> event(s) — Page <?= e($page) ?> of <?= e($totalPages) ?></span>
        <div class="btn-row">
            <?php if ($page > 1): ?>
                <a href="<?= e(app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'page' => $page - 1])))) ?>" class="btn btn-secondary btn-sm">&larr; Previous</a>
            <?php endif; ?>
            <?php if ($page < $totalPages): ?>
                <a href="<?= e(app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'page' => $page + 1])))) ?>" class="btn btn-secondary btn-sm">Next &rarr;</a>
            <?php endif; ?>
        </div>
    </div>
</section>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Recent Failed Login Attempts (<code>login_attempts</code>)</h2>
            <p class="card-subtitle">Tracks failed sign-in events per username and IP address for brute-force analysis.</p>
        </div>
    </div>
    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Attempted Username</th>
                    <th>IP Address</th>
                    <th>Failure Reason</th>
                    <th>Timestamp</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($failedAttempts)): ?>
                <tr><td colspan="4" class="empty-state">No failed login attempts recorded.</td></tr>
            <?php else: ?>
                <?php foreach ($failedAttempts as $att): ?>
                    <tr>
                        <td class="mono"><?= e($att['username']) ?></td>
                        <td class="mono text-xs"><?= e($att['ip_address']) ?></td>
                        <td><span class="badge badge-confidential"><?= e($att['failure_reason'] ?: 'Authentication failed') ?></span></td>
                        <td class="mono text-xs"><?= e(format_datetime($att['attempted_at'])) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
