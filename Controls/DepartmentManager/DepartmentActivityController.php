<?php
/**
 * SecureDocs - System Logs Controller (formerly Department Activity)
 * Operational activity trail with server-side RBAC scoping.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$allowedRoles = ['System Administrator', 'Department Manager', 'Document Officer', 'Auditor'];
if (!in_array($currentUser['role'], $allowedRoles, true)) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        sprintf('Blocked direct access to System Logs by %s (%s).', $currentUser['username'], $currentUser['role']),
        'WARNING'
    );
    render_access_denied('Access Denied', 'System Logs are restricted to Administrators, Auditors, Department Managers, and Document Officers.');
}

$isSystemWideRole = in_array($currentUser['role'], ['System Administrator', 'Auditor'], true);
$canTrackAuth = can_track_login_attempts($currentUser);
$canExport = can_download_reports($currentUser);
$departments = fetch_departments($pdo);

// Server-side department scoping (never trust client-sent department_id for non-system-wide roles)
$deptId = $isSystemWideRole ? 0 : (int) $currentUser['department_id'];
if ($isSystemWideRole && isset($_GET['department_id']) && ctype_digit((string) $_GET['department_id'])) {
    $deptId = (int) $_GET['department_id'];
}

$tab      = (string) ($_GET['tab'] ?? 'all');
$search   = trim((string) ($_GET['q'] ?? ''));
$actor    = trim((string) ($_GET['actor'] ?? ''));
$severity = (string) ($_GET['severity'] ?? '');
$dateFrom = (string) ($_GET['date_from'] ?? '');
$dateTo   = (string) ($_GET['date_to'] ?? '');
$perPage  = 25;
$page     = isset($_GET['page']) && ctype_digit((string) $_GET['page']) ? max(1, (int) $_GET['page']) : 1;

$accessActions = $canTrackAuth
    ? ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED', 'LOGOUT', 'SESSION_TIMEOUT', 'SESSION_REVOKED', 'PERMISSION_GRANTED', 'PERMISSION_REVOKED', 'ACCESS_REQUEST_SUBMITTED', 'ACCESS_REQUEST_APPROVED', 'ACCESS_REQUEST_DENIED']
    : ['LOGOUT', 'SESSION_TIMEOUT', 'SESSION_REVOKED', 'PERMISSION_GRANTED', 'PERMISSION_REVOKED', 'ACCESS_REQUEST_SUBMITTED', 'ACCESS_REQUEST_APPROVED', 'ACCESS_REQUEST_DENIED'];

$tabActions = [
    'documents' => ['DOC_UPLOAD', 'DOC_VIEW', 'DOC_DOWNLOAD', 'DOC_UPDATE', 'DOC_VERSION_UPLOAD', 'DOC_ARCHIVE', 'DOC_RESTORE', 'DOC_DELETE', 'DOC_REVIEWED', 'DOCUMENT_QUARANTINED'],
    'integrity' => ['INTEGRITY_CHECK_PASS', 'INTEGRITY_TAMPER_DETECTED', 'DOCUMENT_QUARANTINED'],
    'access'    => $accessActions,
    'admin'     => $canTrackAuth
        ? ['USER_CREATED', 'USER_UPDATED', 'USER_STATUS_CHANGED', 'ROLE_CHANGED', 'ACCOUNT_UNLOCKED', 'PASSWORD_CHANGE', 'PROFILE_PHOTO_UPDATED', 'REPORT_EXPORTED']
        : ['USER_CREATED', 'USER_UPDATED', 'USER_STATUS_CHANGED', 'ROLE_CHANGED', 'PASSWORD_CHANGE', 'PROFILE_PHOTO_UPDATED', 'REPORT_EXPORTED'],
];
if (!array_key_exists($tab, $tabActions) && $tab !== 'all') {
    $tab = 'all';
}
if (!in_array($severity, TABLE_AUDIT_SEVERITIES, true)) {
    $severity = '';
}
if ($dateFrom !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom) !== 1) {
    $dateFrom = '';
}
if ($dateTo !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo) !== 1) {
    $dateTo = '';
}

$where = [];
$params = [];

if ($deptId > 0) {
    $where[] = '(d.department_id = :dept_doc OR u.department_id = :dept_actor)';
    $params[':dept_doc'] = $deptId;
    $params[':dept_actor'] = $deptId;
}

if (!$canTrackAuth) {
    $where[] = "al.action_type NOT IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED')";
}

if ($tab !== 'all') {
    $acts = $tabActions[$tab];
    $ph = [];
    foreach ($acts as $idx => $act) {
        $key = ':tab_act_' . $idx;
        $ph[] = $key;
        $params[$key] = $act;
    }
    $where[] = 'al.action_type IN (' . implode(',', $ph) . ')';
}

if ($severity !== '') {
    $where[] = 'al.severity = :severity';
    $params[':severity'] = $severity;
}
if ($actor !== '') {
    $where[] = '(al.username_snapshot LIKE :actor1 OR u.full_name LIKE :actor2)';
    $params[':actor1'] = '%' . $actor . '%';
    $params[':actor2'] = '%' . $actor . '%';
}
if ($search !== '') {
    $where[] = '(al.description LIKE :q1 OR d.document_code LIKE :q2 OR al.action_type LIKE :q3)';
    $params[':q1'] = '%' . $search . '%';
    $params[':q2'] = '%' . $search . '%';
    $params[':q3'] = '%' . $search . '%';
}
if ($dateFrom !== '') {
    $where[] = 'al.created_at >= :date_from';
    $params[':date_from'] = $dateFrom . ' 00:00:00';
}
if ($dateTo !== '') {
    $where[] = 'al.created_at <= :date_to';
    $params[':date_to'] = $dateTo . ' 23:59:59';
}

$whereSql = !empty($where) ? (' WHERE ' . implode(' AND ', $where)) : '';

$fromSql = 'FROM audit_logs al
            LEFT JOIN documents d ON d.document_id = al.target_document_id
            LEFT JOIN users u ON u.user_id = al.user_id';

// Audited, rate-limited CSV / XLSX / PDF export
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'export_system_logs') {
    csrf_require_valid();
    if (!$canExport) {
        audit_log($pdo, 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Blocked unauthorized System Logs export.', 'WARNING');
        render_access_denied('Export Denied', 'Your role is not permitted to export system logs.');
    }
    $rate = rate_limit_check($pdo, 'export_syslogs:' . (int) $currentUser['user_id'], 10, 60);
    if (!$rate['allowed']) {
        flash_set('error', 'Export rate limit reached. Please wait a moment.');
        redirect_to('documents/system_logs.php');
    }

    $exportFormat = normalize_export_format((string) ($_POST['export_format'] ?? 'csv'));

    $expStmt = $pdo->prepare(
        "SELECT al.*, d.document_code, d.classification, u.full_name AS actor_name
         {$fromSql} {$whereSql}
         ORDER BY al.log_id DESC
         LIMIT 2000"
    );
    $expStmt->execute($params);
    $expRows = $expStmt->fetchAll();

    audit_log(
        $pdo,
        'REPORT_EXPORTED',
        sprintf('Exported System Logs %s (%d rows, scope=%s).', strtoupper($exportFormat), count($expRows), $deptId > 0 ? 'dept #' . $deptId : 'all'),
        'INFO'
    );

    $exportData = [];
    foreach ($expRows as $r) {
        $exportData[] = [
            format_datetime($r['created_at']),
            $r['username_snapshot'] ?: 'system',
            $r['document_code'] ?? '',
            $r['classification'] ?? '',
            $r['action_type'],
            $r['severity'],
            mask_ip_address($r['ip_address'] ?? null, (string) $currentUser['role']),
            $r['description'],
        ];
    }

    stream_tabular_export(
        $exportFormat,
        'securedocs_system_logs_' . date('Ymd_His'),
        'SecureDocs — System & Department Activity Logs',
        sprintf('Scope: %s | Rows: %d', $scopeLabel, count($exportData)),
        ['Timestamp', 'Actor', 'Document ID', 'Classification', 'Event Type', 'Severity', 'IP', 'Description'],
        $exportData,
        [1.4, 1.1, 1.1, 1.0, 1.6, 0.8, 1.1, 2.9]
    );
}

$cntStmt = $pdo->prepare("SELECT COUNT(*) {$fromSql} {$whereSql}");
$cntStmt->execute($params);
$totalRows = (int) $cntStmt->fetchColumn();
$totalPages = max(1, (int) ceil($totalRows / $perPage));
if ($page > $totalPages) {
    $page = $totalPages;
}
$offset = ($page - 1) * $perPage;

$dataStmt = $pdo->prepare(
    "SELECT al.*, d.document_id, d.document_code, d.classification,
            u.user_id AS actor_uid, u.full_name AS actor_full_name, u.avatar_path AS actor_avatar_path, u.avatar_updated_at AS actor_avatar_updated_at
     {$fromSql} {$whereSql}
     ORDER BY al.log_id DESC
     LIMIT :lim OFFSET :off"
);
foreach ($params as $k => $v) {
    $dataStmt->bindValue($k, $v);
}
$dataStmt->bindValue(':lim', $perPage, PDO::PARAM_INT);
$dataStmt->bindValue(':off', $offset, PDO::PARAM_INT);
$dataStmt->execute();
$logs = $dataStmt->fetchAll();

$scopeLabel = 'All departments';
if ($deptId > 0) {
    $scopeLabel = (string) $currentUser['department_name'];
    foreach ($departments as $dp) {
        if ((int) $dp['department_id'] === $deptId) {
            $scopeLabel = (string) $dp['department_name'];
            break;
        }
    }
}

$eventMetaMap = [
    'DOC_UPLOAD'               => ['Document Uploaded', 'upload'],
    'DOC_VIEW'                 => ['Document Viewed', 'eye'],
    'DOC_DOWNLOAD'             => ['Document Downloaded', 'download'],
    'DOC_UPDATE'               => ['Metadata Updated', 'edit'],
    'DOC_VERSION_UPLOAD'       => ['New Version Uploaded', 'upload'],
    'DOC_ARCHIVE'              => ['Document Archived', 'archive'],
    'DOC_RESTORE'              => ['Document Restored', 'refresh'],
    'DOC_DELETE'               => ['Document Deleted', 'trash'],
    'DOC_REVIEWED'             => ['Document Reviewed', 'check'],
    'DOCUMENT_QUARANTINED'     => ['Document Quarantined', 'alert'],
    'INTEGRITY_CHECK_PASS'     => ['Integrity Verified', 'check'],
    'INTEGRITY_TAMPER_DETECTED'=> ['Tamper Detected', 'alert'],
    'LOGIN_SUCCESS'            => ['Signed In', 'check'],
    'LOGIN_FAILED'             => ['Failed Login', 'alert'],
    'ACCOUNT_LOCKED'           => ['Account Locked', 'lock'],
    'LOGOUT'                   => ['Signed Out', 'logout'],
    'SESSION_TIMEOUT'          => ['Session Timed Out', 'clock'],
    'SESSION_REVOKED'          => ['Session Revoked', 'lock'],
    'PERMISSION_GRANTED'       => ['ACL Granted', 'key'],
    'PERMISSION_REVOKED'       => ['ACL Revoked', 'lock'],
    'ACCESS_REQUEST_SUBMITTED' => ['Access Requested', 'key'],
    'ACCESS_REQUEST_APPROVED'  => ['Access Approved', 'check'],
    'ACCESS_REQUEST_DENIED'    => ['Access Denied', 'x_circle'],
    'USER_CREATED'             => ['Account Created', 'users'],
    'USER_UPDATED'             => ['Account Updated', 'edit'],
    'USER_STATUS_CHANGED'      => ['Account Status Changed', 'user'],
    'ROLE_CHANGED'             => ['Role Changed', 'shield'],
    'ACCOUNT_UNLOCKED'         => ['Account Unlocked', 'unlock'],
    'PASSWORD_CHANGE'          => ['Password Changed', 'key'],
    'PROFILE_PHOTO_UPDATED'    => ['Profile Photo Updated', 'user'],
    'REPORT_EXPORTED'          => ['Report Exported', 'download'],
];

$baseQuery = [
    'department_id' => $isSystemWideRole ? $deptId : '',
    'tab'           => $tab,
    'q'             => $search,
    'actor'         => $actor,
    'severity'      => $severity,
    'date_from'     => $dateFrom,
    'date_to'       => $dateTo,
];

$pageTitle = 'System Logs';
$pageSubtitle = 'Operational activity across document lifecycle, integrity checks, access, and administration.';
$activeNav = 'system_logs';

include APP_ROOT . '/includes/header.php';
?>

<div class="callout" role="status">
    <strong>Showing: <?= e($scopeLabel) ?></strong>
    <?php if (!$isSystemWideRole): ?>
        <span class="text-xs text-muted"> &mdash; Scoped to your department by server-side policy.</span>
    <?php endif; ?>
</div>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Operational Activity Trail</h2>
            <p class="card-subtitle">Tracks uploads, downloads, views, version changes, integrity runs, and administrative actions.</p>
        </div>
        <div class="btn-row">
            <?php if ($canExport): ?>
                <form method="post" action="<?= e(app_url('documents/system_logs.php?' . http_build_query($baseQuery))) ?>" class="inline-form">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="export_system_logs">
                    <div class="btn-row" style="gap:6px;flex-wrap:nowrap;">
                        <select name="export_format" class="form-control" aria-label="Export format" style="width:auto;min-width:110px;height:32px;padding:4px 8px;font-size:12px;">
                            <option value="csv">CSV (.csv)</option>
                            <option value="xlsx">Excel (.xlsx)</option>
                            <option value="pdf">PDF (.pdf)</option>
                        </select>
                        <button type="submit" class="btn btn-secondary btn-sm">
                            <?= svg_icon('download', 'icon-xs') ?> Export
                        </button>
                    </div>
                </form>
            <?php endif; ?>
        </div>
    </div>

    <nav class="tabs" aria-label="System Log Categories">
        <?php foreach (['all' => 'All', 'documents' => 'Documents', 'integrity' => 'Integrity', 'access' => 'Access', 'admin' => 'Administration'] as $tKey => $tLabel): ?>
            <a href="<?= e(app_url('documents/system_logs.php?' . http_build_query(array_merge($baseQuery, ['tab' => $tKey, 'page' => 1])))) ?>"
               class="tab-link <?= $tab === $tKey ? 'is-active' : '' ?>">
                <?= e($tLabel) ?>
            </a>
        <?php endforeach; ?>
    </nav>

    <form method="get" action="<?= e(app_url('documents/system_logs.php')) ?>" class="filter-bar">
        <input type="hidden" name="tab" value="<?= e($tab) ?>">

        <?php if ($isSystemWideRole): ?>
            <div class="filter-field">
                <label for="syslog_dept">Department</label>
                <select id="syslog_dept" name="department_id" class="form-control" data-auto-submit>
                    <option value="0">All departments</option>
                    <?php foreach ($departments as $dp): ?>
                        <option value="<?= e($dp['department_id']) ?>" <?= $deptId === (int) $dp['department_id'] ? 'selected' : '' ?>>
                            <?= e($dp['department_code'] . ' — ' . $dp['department_name']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
        <?php endif; ?>

        <div class="filter-field filter-field-lg">
            <label for="syslog_q">Search Description or Document ID</label>
            <input type="text" id="syslog_q" name="q" class="form-control" value="<?= e($search) ?>" placeholder="e.g., DOC-2026-0025, downloaded" data-debounced-search>
        </div>

        <div class="filter-field">
            <label for="syslog_actor">Actor</label>
            <input type="text" id="syslog_actor" name="actor" class="form-control" value="<?= e($actor) ?>" placeholder="username or name">
        </div>

        <div class="filter-field">
            <label for="syslog_sev">Severity</label>
            <select id="syslog_sev" name="severity" class="form-control" data-auto-submit>
                <option value="">All Severities</option>
                <?php foreach (TABLE_AUDIT_SEVERITIES as $sev): ?>
                    <option value="<?= e($sev) ?>" <?= $severity === $sev ? 'selected' : '' ?>><?= e($sev) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="syslog_from">From</label>
            <input type="date" id="syslog_from" name="date_from" class="form-control" value="<?= e($dateFrom) ?>">
        </div>

        <div class="filter-field">
            <label for="syslog_to">To</label>
            <input type="date" id="syslog_to" name="date_to" class="form-control" value="<?= e($dateTo) ?>">
        </div>

        <div class="btn-row">
            <button type="submit" class="btn btn-primary btn-sm">Filter</button>
            <a href="<?= e(app_url('documents/system_logs.php')) ?>" class="btn btn-secondary btn-sm">Reset</a>
        </div>
    </form>

    <div class="text-xs text-muted mb-2" aria-live="polite">
        Showing <strong class="mono"><?= e($totalRows > 0 ? ($offset + 1) : 0) ?>–<?= e(min($offset + $perPage, $totalRows)) ?></strong> of <strong class="mono"><?= e($totalRows) ?></strong> events
    </div>

    <div class="table-wrap table-wrap--sticky-first">
        <table class="data-table data-table--responsive data-table--sticky">
            <thead>
                <tr>
                    <th scope="col">Timestamp</th>
                    <th scope="col">Actor</th>
                    <th scope="col">Document ID</th>
                    <th scope="col">Classification</th>
                    <th scope="col">Event Type</th>
                    <th scope="col">Severity</th>
                    <th scope="col">IP</th>
                    <th scope="col">Description</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($logs)): ?>
                <tr><td colspan="8" class="empty-state">No operational activity matched your filters.</td></tr>
            <?php else: ?>
                <?php foreach ($logs as $log): ?>
                    <?php
                    $meta = $eventMetaMap[$log['action_type']] ?? [ucwords(strtolower(str_replace('_', ' ', $log['action_type']))), 'activity'];
                    $rowClass = $log['severity'] === 'CRITICAL' ? 'row-critical' : ($log['severity'] === 'WARNING' ? 'row-warning' : '');
                    ?>
                    <tr class="<?= e($rowClass) ?>">
                        <td data-label="Timestamp"><?= format_timestamp_html($log['created_at']) ?></td>
                        <td data-label="Actor">
                            <div class="btn-row" style="gap:6px;flex-wrap:nowrap;">
                                <?= render_user_avatar([
                                    'user_id'           => $log['actor_uid'] ?? 0,
                                    'full_name'         => $log['actor_full_name'] ?: ($log['username_snapshot'] ?: 'System'),
                                    'avatar_path'       => $log['actor_avatar_path'] ?? null,
                                    'avatar_updated_at' => $log['actor_avatar_updated_at'] ?? null,
                                ], 'avatar-xs') ?>
                                <span class="mono text-xs"><?= e($log['username_snapshot'] ?: 'system') ?></span>
                            </div>
                        </td>
                        <td data-label="Document ID">
                            <?php if (!empty($log['document_code']) && !empty($log['document_id'])): ?>
                                <a href="<?= e(app_url('documents/view.php?id=' . $log['document_id'])) ?>" class="doc-code-nowrap">
                                    <?= e($log['document_code']) ?>
                                </a>
                            <?php else: ?>
                                <span class="text-muted">—</span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Classification">
                            <?php if (!empty($log['classification'])): ?>
                                <?= render_badge('classification', (string) $log['classification']) ?>
                            <?php else: ?>
                                <span class="text-muted">—</span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Event Type">
                            <span class="btn-row" style="gap:5px;flex-wrap:nowrap;" title="<?= e($log['action_type']) ?>">
                                <?= svg_icon($meta[1], 'icon-xs') ?>
                                <span class="text-xs"><?= e($meta[0]) ?></span>
                            </span>
                        </td>
                        <td data-label="Severity"><?= render_badge('severity', (string) $log['severity']) ?></td>
                        <td data-label="IP" class="ts-mono text-xs"><?= e(mask_ip_address($log['ip_address'] ?? null, (string) $currentUser['role'])) ?></td>
                        <td data-label="Description" class="text-sm"><?= e($log['description']) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>

    <?php if ($totalPages > 1): ?>
        <div class="table-footer">
            <span class="table-meta">Page <?= e($page) ?> of <?= e($totalPages) ?></span>
            <div class="pagination-controls">
                <?php if ($page > 1): ?>
                    <a href="<?= e(app_url('documents/system_logs.php?' . http_build_query(array_merge($baseQuery, ['page' => $page - 1])))) ?>" class="btn btn-secondary btn-sm">Previous</a>
                <?php endif; ?>
                <?php if ($page < $totalPages): ?>
                    <a href="<?= e(app_url('documents/system_logs.php?' . http_build_query(array_merge($baseQuery, ['page' => $page + 1])))) ?>" class="btn btn-secondary btn-sm">Next</a>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
