<?php
/**
 * SecureDocs - Department Manager: Department-Scoped Document Activity Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_role(['Department Manager', 'System Administrator']);
$pdo = get_db();

$deptId = (int) $currentUser['department_id'];
if ($currentUser['role'] === 'System Administrator' && isset($_GET['department_id']) && ctype_digit((string) $_GET['department_id'])) {
    $deptId = (int) $_GET['department_id'];
}

$filterMode = (string) ($_GET['filter'] ?? 'all');
if (!in_array($filterMode, ['all', 'unauthorized', 'integrity'], true)) {
    $filterMode = 'all';
}

$departments = fetch_departments($pdo);
$logs = fetch_department_activity($pdo, $deptId, TABLE_DEPT_ACTIVITY_LIMIT);
if ($filterMode === 'unauthorized') {
    $logs = array_values(array_filter($logs, static fn(array $r): bool => in_array($r['action_type'], ['UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED'], true)));
} elseif ($filterMode === 'integrity') {
    $logs = array_values(array_filter($logs, static fn(array $r): bool => in_array($r['action_type'], ['INTEGRITY_CHECK_PASS', 'INTEGRITY_TAMPER_DETECTED'], true)));
}

$deptName = $currentUser['department_name'];
foreach ($departments as $dp) {
    if ((int) $dp['department_id'] === $deptId) {
        $deptName = $dp['department_name'] . ' (' . $dp['department_code'] . ')';
        break;
    }
}

$pageTitle = 'Department Document Activity';
$pageSubtitle = 'Activity trail scoped to ' . $deptName;
$activeNav = 'dept_activity';

include APP_ROOT . '/includes/header.php';
?>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Recent Document Events — <?= e($deptName) ?></h2>
            <p class="card-subtitle">Shows uploads, downloads, updates, integrity checks, and unauthorized attempts targeting this department's documents.</p>
        </div>

        <?php if ($currentUser['role'] === 'System Administrator'): ?>
            <form method="get" action="<?= e(app_url('documents/activity.php')) ?>" class="btn-row">
                <input type="hidden" name="filter" value="<?= e($filterMode) ?>">
                <select name="department_id" class="form-control form-control-auto" aria-label="Select department">
                    <?php foreach ($departments as $dp): ?>
                        <option value="<?= e($dp['department_id']) ?>" <?= $deptId === (int) $dp['department_id'] ? 'selected' : '' ?>>
                            <?= e($dp['department_code'] . ' — ' . $dp['department_name']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
                <button type="submit" class="btn btn-primary btn-sm">Switch</button>
            </form>
        <?php endif; ?>
    </div>

    <div class="filter-pills">
        <a href="<?= e(app_url('documents/activity.php?' . http_build_query(['department_id' => $deptId, 'filter' => 'all']))) ?>" class="pill-link <?= $filterMode === 'all' ? 'is-active' : '' ?>">All Events</a>
        <a href="<?= e(app_url('documents/activity.php?' . http_build_query(['department_id' => $deptId, 'filter' => 'unauthorized']))) ?>" class="pill-link <?= $filterMode === 'unauthorized' ? 'is-active' : '' ?>">Unauthorized Attempts</a>
        <a href="<?= e(app_url('documents/activity.php?' . http_build_query(['department_id' => $deptId, 'filter' => 'integrity']))) ?>" class="pill-link <?= $filterMode === 'integrity' ? 'is-active' : '' ?>">Integrity Checks</a>
    </div>

    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Document</th>
                    <th>Event Type</th>
                    <th>Severity</th>
                    <th>IP</th>
                    <th>Description</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($logs)): ?>
                <tr><td colspan="7" class="empty-state">No document activity recorded for this department yet.</td></tr>
            <?php else: ?>
                <?php foreach ($logs as $log): ?>
                    <tr>
                        <td class="mono text-xs"><?= e(format_datetime($log['created_at'])) ?></td>
                        <td class="mono"><?= e($log['username_snapshot'] ?: 'system') ?></td>
                        <td>
                            <span class="mono text-xs"><?= e($log['document_code']) ?></span>
                            <span class="cell-sub"><?= e($log['classification']) ?></span>
                        </td>
                        <td class="mono text-xs"><?= e($log['action_type']) ?></td>
                        <td><span class="badge <?= e(severity_badge_class($log['severity'])) ?>"><?= e($log['severity']) ?></span></td>
                        <td class="mono text-xs"><?= e($log['ip_address']) ?></td>
                        <td class="text-sm"><?= e($log['description']) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
