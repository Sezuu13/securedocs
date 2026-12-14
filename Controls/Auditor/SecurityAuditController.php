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
$pageSubtitle = 'Investigate unauthorized attempts, tamper alerts, lockouts, and correlated security incidents.';
$activeNav = 'audit_logs';

$isAdmin = ($currentUser['role'] === 'System Administrator');

// Handle POST actions (session banner dismiss, incident acknowledge/assign)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();
    $postAction = (string) ($_POST['post_action'] ?? '');

    if ($postAction === 'dismiss_integrity_banner') {
        $_SESSION['dismissed_integrity_alert'] = true;
        flash_set('info', 'Integrity alert banner dismissed for this session. The underlying alert remains active.');
        redirect_to('admin/audit_logs.php');
    } elseif ($postAction === 'acknowledge_event' || $postAction === 'assign_event') {
        $logId = isset($_POST['log_id']) && ctype_digit((string) $_POST['log_id']) ? (int) $_POST['log_id'] : 0;
        $assignedTo = isset($_POST['assigned_to']) && ctype_digit((string) $_POST['assigned_to']) ? (int) $_POST['assigned_to'] : 0;
        $notes = trim((string) ($_POST['notes'] ?? ''));

        if ($logId > 0) {
            $status = $postAction === 'assign_event' && $assignedTo > 0 ? 'Assigned' : 'Acknowledged';
            try {
                $ackStmt = $pdo->prepare(
                    'INSERT INTO audit_acknowledgements (log_id, status, assigned_to, acknowledged_by, notes)
                     VALUES (:log_id, :status, :assigned_to, :ack_by, :notes)'
                );
                $ackStmt->execute([
                    ':log_id'      => $logId,
                    ':status'      => $status,
                    ':assigned_to' => $assignedTo > 0 ? $assignedTo : null,
                    ':ack_by'      => (int) $currentUser['user_id'],
                    ':notes'       => $notes,
                ]);
                audit_log(
                    $pdo,
                    $status === 'Assigned' ? 'INCIDENT_ASSIGNED' : 'INCIDENT_ACKNOWLEDGED',
                    sprintf('Security event #%d marked as %s%s.', $logId, $status, $notes !== '' ? ': ' . $notes : ''),
                    'INFO',
                    null,
                    (int) $currentUser['user_id'],
                    (string) $currentUser['username'],
                    $assignedTo > 0 ? $assignedTo : null
                );
                flash_set('success', sprintf('Event #%d %s.', $logId, strtolower($status)));
            } catch (Throwable $e) {
                flash_set('error', 'Could not record acknowledgement (ensure DB migration is applied).');
            }
        }
        redirect_to('admin/audit_logs.php');
    }
}

$allActions = TABLE_AUDIT_ACTION_TYPES;
$perPage    = TABLE_AUDIT_PER_PAGE;

$preset   = (string) ($_GET['preset'] ?? 'all');
$userId   = isset($_GET['user_id']) && ctype_digit((string) $_GET['user_id']) ? (int) $_GET['user_id'] : 0;
$action   = (string) ($_GET['action_type'] ?? '');
$severity = (string) ($_GET['severity'] ?? '');
$dateFrom = (string) ($_GET['date_from'] ?? '');
$dateTo   = (string) ($_GET['date_to'] ?? '');
$search   = trim((string) ($_GET['q'] ?? ''));
$range    = (string) ($_GET['range'] ?? '7d');
$page     = isset($_GET['page']) && ctype_digit((string) $_GET['page']) ? max(1, (int) $_GET['page']) : 1;

if (!in_array($action, $allActions, true)) $action = '';
if (!in_array($severity, TABLE_AUDIT_SEVERITIES, true)) $severity = '';
if (!array_key_exists($preset, TABLE_AUDIT_PRESETS)) $preset = 'all';
if (!in_array($range, ['24h', '7d', '30d'], true)) $range = '7d';
if ($dateFrom !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom)) $dateFrom = '';
if ($dateTo !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo)) $dateTo = '';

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

// Active integrity alert (Compromised documents)
$compromisedAlerts = $pdo->query(
    'SELECT d.document_id, d.document_code, d.title, d.last_verified_at, u.full_name AS verifier_name
     FROM documents d
     LEFT JOIN users u ON u.user_id = d.last_verified_by
     WHERE d.is_soft_deleted = 0 AND d.integrity_status = "Compromised"
     ORDER BY d.last_verified_at DESC'
)->fetchAll();

// Incident correlation: group recent brute-force / lockout bursts per username + IP
$correlatedIncidents = [];
$bfRows = $pdo->query(
    'SELECT al.log_id, al.username_snapshot, al.action_type, al.ip_address, al.description, al.severity, al.created_at,
            u.user_id AS target_uid, u.account_status AS target_status
     FROM audit_logs al
     LEFT JOIN users u ON u.username = al.username_snapshot
     WHERE al.action_type IN ("LOGIN_FAILED", "ACCOUNT_LOCKED")
       AND al.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
     ORDER BY al.created_at ASC'
)->fetchAll();

$bfGroups = [];
foreach ($bfRows as $r) {
    $key = ($r['username_snapshot'] ?: 'unknown') . '|' . $r['ip_address'];
    $bfGroups[$key][] = $r;
}
foreach ($bfGroups as $key => $events) {
    if (count($events) >= 3) {
        $firstTs = strtotime((string) $events[0]['created_at']);
        $lastTs = strtotime((string) $events[count($events) - 1]['created_at']);
        $mins = max(1, (int) round(($lastTs - $firstTs) / 60));
        $hasLock = false;
        foreach ($events as $ev) {
            if ($ev['action_type'] === 'ACCOUNT_LOCKED') $hasLock = true;
        }
        $correlatedIncidents[] = [
            'username'      => $events[0]['username_snapshot'] ?: 'unknown',
            'ip'            => $events[0]['ip_address'],
            'count'         => count($events),
            'minutes'       => $mins,
            'locked'        => $hasLock || ($events[0]['target_status'] === 'Locked'),
            'target_uid'    => (int) ($events[0]['target_uid'] ?? 0),
            'target_status' => (string) ($events[0]['target_status'] ?? ''),
            'events'        => $events,
        ];
    }
}

// Time-series chart (24h / 7d / 30d) of failed logins + unauthorized attempts
$rangeHours = $range === '24h' ? 24 : ($range === '30d' ? 720 : 168);
$bucketExpr = $range === '24h' ? "DATE_FORMAT(created_at, '%H:00')" : "DATE_FORMAT(created_at, '%m-%d')";
$tsStmt = $pdo->prepare(
    "SELECT {$bucketExpr} AS bucket,
            SUM(action_type IN ('LOGIN_FAILED', 'ACCOUNT_LOCKED')) AS auth_fail,
            SUM(action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT')) AS unauth_cnt
     FROM audit_logs
     WHERE created_at >= DATE_SUB(NOW(), INTERVAL :hrs HOUR)
       AND action_type IN ('LOGIN_FAILED', 'ACCOUNT_LOCKED', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT')
     GROUP BY bucket
     ORDER BY MIN(created_at) ASC
     LIMIT 14"
);
$tsStmt->bindValue(':hrs', $rangeHours, PDO::PARAM_INT);
$tsStmt->execute();
$timeSeries = $tsStmt->fetchAll();

// Hour-of-day heatmap (0..23) for off-hours access monitoring
$hmRows = $pdo->query(
    'SELECT HOUR(created_at) AS hr, COUNT(*) AS cnt
     FROM audit_logs
     WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
     GROUP BY hr'
)->fetchAll();
$hourCounts = array_fill(0, 24, 0);
foreach ($hmRows as $hm) {
    $hourCounts[(int) $hm['hr']] = (int) $hm['cnt'];
}
$maxHourCount = max(1, max($hourCounts));

$cntStmt = $pdo->prepare("SELECT COUNT(*) FROM audit_logs al $whereSql");
$cntStmt->execute($params);
$totalRows  = (int) $cntStmt->fetchColumn();
$totalPages = max(1, (int) ceil($totalRows / $perPage));
$page       = min($page, $totalPages);
$offset     = ($page - 1) * $perPage;

$dataSql = "SELECT al.*, d.document_code, d.title AS document_title,
                   u.user_id AS actor_uid, u.full_name AS actor_full_name, u.avatar_path AS actor_avatar_path, u.avatar_updated_at AS actor_avatar_updated_at
            FROM audit_logs al
            LEFT JOIN documents d ON d.document_id = al.target_document_id
            LEFT JOIN users u ON u.user_id = al.user_id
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

// Latest acknowledgement status per displayed log_id (graceful if migration not yet run)
$ackMap = [];
if (!empty($logs)) {
    try {
        $ids = array_map(static fn(array $r): int => (int) $r['log_id'], $logs);
        $ph = implode(',', array_fill(0, count($ids), '?'));
        $aStmt = $pdo->prepare(
            "SELECT aa.log_id, aa.status, aa.created_at,
                    acku.full_name AS ack_by_name, asgu.full_name AS assigned_to_name
             FROM audit_acknowledgements aa
             INNER JOIN users acku ON acku.user_id = aa.acknowledged_by
             LEFT JOIN users asgu ON asgu.user_id = aa.assigned_to
             WHERE aa.log_id IN ({$ph})
             ORDER BY aa.ack_id ASC"
        );
        $aStmt->execute($ids);
        foreach ($aStmt->fetchAll() as $ar) {
            $ackMap[(int) $ar['log_id']] = $ar;
        }
    } catch (Throwable $e) {
        $ackMap = [];
    }
}

$usersList = $pdo->query('SELECT user_id, username, full_name FROM users ORDER BY full_name')->fetchAll();

$baseQuery = [
    'user_id'     => $userId ?: '',
    'action_type' => $action,
    'severity'    => $severity,
    'date_from'   => $dateFrom,
    'date_to'     => $dateTo,
    'q'           => $search,
    'range'       => $range,
];

// Active filter chips
$activeChips = [];
if ($search !== '') $activeChips[] = ['label' => 'Keyword: "' . $search . '"', 'url' => app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'q' => ''])))];
if ($userId > 0) $activeChips[] = ['label' => 'User #' . $userId, 'url' => app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'user_id' => 0])))];
if ($action !== '') $activeChips[] = ['label' => 'Action: ' . $action, 'url' => app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'action_type' => ''])))];
if ($severity !== '') $activeChips[] = ['label' => 'Severity: ' . $severity, 'url' => app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'severity' => ''])))];
if ($dateFrom !== '' || $dateTo !== '') $activeChips[] = ['label' => 'Dates: ' . ($dateFrom ?: '…') . ' to ' . ($dateTo ?: '…'), 'url' => app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'date_from' => '', 'date_to' => ''])))];

include APP_ROOT . '/includes/header.php';
?>

<?php if (!empty($compromisedAlerts) && empty($_SESSION['dismissed_integrity_alert'])): ?>
    <?php $topAlert = $compromisedAlerts[0]; ?>
    <div class="callout callout-danger" role="alert">
        <div class="card-header mb-0">
            <div>
                <strong>Active Integrity Alert:</strong>
                <span class="doc-code-nowrap"><?= e($topAlert['document_code']) ?></span> (<?= e($topAlert['title']) ?>)
                &mdash; detected <?= format_timestamp_html($topAlert['last_verified_at']) ?>
                <?= $topAlert['verifier_name'] ? ' by ' . e($topAlert['verifier_name']) : '' ?>.
            </div>
            <div class="btn-row">
                <a href="<?= e(app_url('documents/verify_integrity.php?id=' . $topAlert['document_id'])) ?>" class="btn btn-danger btn-sm">Investigate</a>
                <form method="post" action="<?= e(app_url('admin/audit_logs.php')) ?>" class="inline-form">
                    <?= csrf_field() ?>
                    <input type="hidden" name="post_action" value="dismiss_integrity_banner">
                    <button type="submit" class="btn btn-secondary btn-sm">Dismiss for session</button>
                </form>
            </div>
        </div>
    </div>
<?php endif; ?>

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

<!-- Correlated Security Incidents -->
<?php if (!empty($correlatedIncidents)): ?>
<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Correlated Security Incidents</h2>
            <p class="card-subtitle">Related failed authentication and lockout bursts grouped automatically.</p>
        </div>
    </div>
    <?php foreach ($correlatedIncidents as $inc): ?>
        <div class="incident-card">
            <div class="incident-header">
                <div>
                    <?= render_badge('severity', $inc['locked'] ? 'CRITICAL' : 'WARNING') ?>
                    <strong class="ml-1">
                        Brute-force suspected: <span class="mono"><?= e($inc['username']) ?></span>,
                        <?= e($inc['count']) ?> failed attempts from <span class="mono"><?= e($inc['ip']) ?></span>
                        in <?= e($inc['minutes']) ?> min <?= $inc['locked'] ? '→ account locked' : '' ?>
                    </strong>
                </div>
                <div class="btn-row">
                    <?php if ($isAdmin && $inc['target_uid'] > 0): ?>
                        <a href="<?= e(app_url('admin/users.php?q=' . urlencode($inc['username']))) ?>" class="btn btn-secondary btn-sm">View User</a>
                        <?php if ($inc['target_status'] === 'Locked'): ?>
                            <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="inline-form"
                                  data-confirm="Unlock <?= e($inc['username']) ?>?">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="unlock_user">
                                <input type="hidden" name="user_id" value="<?= e($inc['target_uid']) ?>">
                                <button type="submit" class="btn btn-success btn-sm">Unlock</button>
                            </form>
                        <?php endif; ?>
                    <?php endif; ?>
                    <button type="button"
                            class="btn btn-secondary btn-sm"
                            data-copy-text="iptables -A INPUT -s <?= e($inc['ip']) ?> -j DROP">
                        Block IP Rule
                    </button>
                </div>
            </div>
            <details class="mt-2">
                <summary class="text-xs text-muted" style="cursor:pointer;">Show correlated timeline (<?= e($inc['count']) ?> events)</summary>
                <ul class="incident-timeline">
                    <?php foreach ($inc['events'] as $ev): ?>
                        <li>
                            <?= format_timestamp_html($ev['created_at']) ?> &middot;
                            <span class="mono"><?= e($ev['action_type']) ?></span> &mdash;
                            <?= e($ev['description']) ?>
                        </li>
                    <?php endforeach; ?>
                </ul>
            </details>
        </div>
    <?php endforeach; ?>
</section>
<?php endif; ?>

<!-- Threat Analytics: Time-Series + Off-Hours Heatmap -->
<div class="grid-two">
    <section class="card">
        <div class="card-header">
            <div>
                <h2 class="card-title">Threat Activity Trend</h2>
                <p class="card-subtitle">Failed logins and unauthorized access attempts stacked by type.</p>
            </div>
            <div class="filter-pills mb-0">
                <?php foreach (['24h', '7d', '30d'] as $rOpt): ?>
                    <a href="<?= e(app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'range' => $rOpt])))) ?>"
                       class="pill-link <?= $range === $rOpt ? 'is-active' : '' ?>"><?= e($rOpt) ?></a>
                <?php endforeach; ?>
            </div>
        </div>
        <?php if (empty($timeSeries)): ?>
            <p class="empty-state">No threat events recorded in the selected <?= e($range) ?> window.</p>
        <?php else: ?>
            <?php
            $maxBucket = 1;
            foreach ($timeSeries as $tsRow) {
                $sum = (int) $tsRow['auth_fail'] + (int) $tsRow['unauth_cnt'];
                if ($sum > $maxBucket) $maxBucket = $sum;
            }
            ?>
            <div class="bar-list">
                <?php foreach ($timeSeries as $tsRow): ?>
                    <?php
                    $af = (int) $tsRow['auth_fail'];
                    $ua = (int) $tsRow['unauth_cnt'];
                    $tot = $af + $ua;
                    $afPct = round(($af / $maxBucket) * 100, 1);
                    $uaPct = round(($ua / $maxBucket) * 100, 1);
                    ?>
                    <div class="bar-row">
                        <div class="bar-label">
                            <span class="mono text-xs"><?= e($tsRow['bucket']) ?></span>
                            <span class="mono text-xs"><?= e($af) ?> auth / <?= e($ua) ?> unauth (<?= e($tot) ?>)</span>
                        </div>
                        <div class="stacked-bar">
                            <span class="stacked-bar-seg--compromised" data-bar-width="<?= e($afPct) ?>" title="Auth failures: <?= e($af) ?>"></span>
                            <span class="bar-fill-confidential" data-bar-width="<?= e($uaPct) ?>" title="Unauthorized attempts: <?= e($ua) ?>"></span>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </section>

    <section class="card">
        <div class="card-header">
            <div>
                <h2 class="card-title">Hour-of-Day Access Heatmap (30d)</h2>
                <p class="card-subtitle">Dashed cells indicate off-hours access (00:00–06:00 and 20:00–23:00).</p>
            </div>
        </div>
        <div class="heatmap-row" style="grid-template-columns: repeat(12, minmax(18px, 1fr)); gap: 6px;">
            <?php for ($h = 0; $h < 24; $h++): ?>
                <?php
                $cnt = $hourCounts[$h];
                $isOff = ($h < 6 || $h >= 20);
                $lvl = $cnt === 0 ? '' : ($cnt >= $maxHourCount * 0.66 ? 'bar-fill-danger' : ($cnt >= $maxHourCount * 0.33 ? 'bar-fill-confidential' : 'bar-fill-internal'));
                ?>
                <div class="heatmap-cell <?= $isOff ? 'heatmap-cell--offhours' : '' ?> <?= e($lvl) ?>"
                     style="height:28px;display:flex;align-items:center;justify-content:center;font-size:10px;"
                     title="<?= sprintf('%02d:00 — %d events%s', $h, $cnt, $isOff ? ' (off-hours)' : '') ?>">
                    <?= sprintf('%02d', $h) ?>
                </div>
            <?php endfor; ?>
        </div>
    </section>
</div>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Security Investigation Console</h2>
            <p class="card-subtitle">Audit records are tamper-evident and cannot be edited or deleted.</p>
        </div>
        <a href="<?= e(app_url('admin/reports.php')) ?>" class="btn btn-primary btn-sm">
            <?= svg_icon('chart', 'icon-xs') ?> Open Printable Reports
        </a>
    </div>

    <div class="filter-pills">
        <?php foreach (TABLE_AUDIT_PRESETS as $key => $label): ?>
            <?php $pillUrl = app_url('admin/audit_logs.php?' . http_build_query(['preset' => $key, 'range' => $range])); ?>
            <a href="<?= e($pillUrl) ?>" class="pill-link <?= $preset === $key ? 'is-active' : '' ?>"><?= e($label) ?></a>
        <?php endforeach; ?>
    </div>

    <form method="get" action="<?= e(app_url('admin/audit_logs.php')) ?>" class="filter-bar">
        <input type="hidden" name="preset" value="<?= e($preset) ?>">
        <input type="hidden" name="range" value="<?= e($range) ?>">

        <div class="filter-field filter-field-lg">
            <label for="audit_q">Keyword / Username / IP</label>
            <input type="text" id="audit_q" name="q" class="form-control" value="<?= e($search) ?>" placeholder="Search descriptions, usernames, IPs..." data-debounced-search>
        </div>

        <div class="filter-field">
            <label for="audit_user">User</label>
            <select id="audit_user" name="user_id" class="form-control" data-auto-submit>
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
            <select id="audit_action" name="action_type" class="form-control" data-auto-submit>
                <option value="">All Actions</option>
                <?php foreach ($allActions as $act): ?>
                    <option value="<?= e($act) ?>" <?= $action === $act ? 'selected' : '' ?>><?= e($act) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="audit_severity">Severity</label>
            <select id="audit_severity" name="severity" class="form-control" data-auto-submit>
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

    <?php if (!empty($activeChips)): ?>
        <div class="filter-chips" aria-label="Active Filters" aria-live="polite">
            <span class="text-xs text-muted">Active filters:</span>
            <?php foreach ($activeChips as $chip): ?>
                <span class="filter-chip">
                    <span><?= e($chip['label']) ?></span>
                    <a href="<?= e($chip['url']) ?>" class="filter-chip-remove" aria-label="Remove <?= e($chip['label']) ?>">&times;</a>
                </span>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <div class="text-xs text-muted mb-2" aria-live="polite">
        Showing <strong class="mono"><?= e($totalRows > 0 ? ($offset + 1) : 0) ?>–<?= e(min($offset + $perPage, $totalRows)) ?></strong> of <strong class="mono"><?= e($totalRows) ?></strong> events
    </div>

    <div class="table-wrap table-wrap--sticky-first">
        <table class="data-table data-table--responsive data-table--sticky">
            <thead>
                <tr>
                    <th scope="col" style="width:76px;">ID</th>
                    <th scope="col" style="width:185px;">Timestamp</th>
                    <th scope="col">Actor</th>
                    <th scope="col">Action Type</th>
                    <th scope="col">Document</th>
                    <th scope="col">Severity</th>
                    <th scope="col" style="width:130px;">IP Address</th>
                    <th scope="col">Description &amp; Review</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($logs)): ?>
                <tr><td colspan="8" class="empty-state">No audit records matched the current filters.</td></tr>
            <?php else: ?>
                <?php foreach ($logs as $log): ?>
                    <?php
                    $lid = (int) $log['log_id'];
                    $ack = $ackMap[$lid] ?? null;
                    $needsReview = in_array($log['severity'], ['CRITICAL', 'WARNING'], true) && $ack === null;
                    $rowClass = $log['severity'] === 'CRITICAL' ? 'row-critical' : ($log['severity'] === 'WARNING' ? 'row-warning' : '');
                    $desc = (string) $log['description'];
                    $isLong = mb_strlen($desc) > 110;
                    ?>
                    <tr class="<?= e($rowClass) ?>">
                        <td data-label="ID" class="ts-mono text-xs">#<?= e($lid) ?></td>
                        <td data-label="Timestamp"><?= format_timestamp_html($log['created_at']) ?></td>
                        <td data-label="Actor">
                            <div class="btn-row" style="gap:6px;flex-wrap:nowrap;">
                                <?= render_user_avatar([
                                    'user_id'           => $log['actor_uid'] ?? 0,
                                    'full_name'         => $log['actor_full_name'] ?: ($log['username_snapshot'] ?: 'Anonymous'),
                                    'avatar_path'       => $log['actor_avatar_path'] ?? null,
                                    'avatar_updated_at' => $log['actor_avatar_updated_at'] ?? null,
                                ], 'avatar-xs') ?>
                                <span class="mono text-xs"><?= e($log['username_snapshot'] ?: 'anonymous') ?></span>
                            </div>
                        </td>
                        <td data-label="Action Type" class="mono text-xs"><?= e($log['action_type']) ?></td>
                        <td data-label="Document">
                            <?php if ($log['document_code']): ?>
                                <a href="<?= e(app_url('documents/view.php?id=' . $log['target_document_id'])) ?>" class="doc-code-nowrap text-xs">
                                    <?= e($log['document_code']) ?>
                                </a>
                            <?php else: ?>
                                <span class="text-muted">—</span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Severity"><?= render_badge('severity', (string) $log['severity']) ?></td>
                        <td data-label="IP Address" class="ts-mono text-xs"><?= e($log['ip_address']) ?></td>
                        <td data-label="Description" class="text-sm">
                            <?php if ($isLong): ?>
                                <details>
                                    <summary style="cursor:pointer;"><?= e(mb_substr($desc, 0, 105)) ?>&hellip;</summary>
                                    <div class="mt-1"><?= e($desc) ?></div>
                                </details>
                            <?php else: ?>
                                <?= e($desc) ?>
                            <?php endif; ?>

                            <div class="btn-row mt-1">
                                <?php if ($ack !== null): ?>
                                    <?= render_badge('status', 'Active', $ack['status'] . ($ack['assigned_to_name'] ? ' → ' . $ack['assigned_to_name'] : '')) ?>
                                <?php elseif ($needsReview): ?>
                                    <?= render_badge('status', 'Quarantined', 'Needs review') ?>
                                    <form method="post" action="<?= e(app_url('admin/audit_logs.php')) ?>" class="inline-form">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="post_action" value="acknowledge_event">
                                        <input type="hidden" name="log_id" value="<?= e($lid) ?>">
                                        <button type="submit" class="btn btn-secondary btn-sm">Acknowledge</button>
                                    </form>
                                    <form method="post" action="<?= e(app_url('admin/audit_logs.php')) ?>" class="inline-form btn-row" style="gap:4px;">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="post_action" value="assign_event">
                                        <input type="hidden" name="log_id" value="<?= e($lid) ?>">
                                        <select name="assigned_to" class="form-select form-select-sm" aria-label="Assign event #<?= e($lid) ?>">
                                            <?php foreach ($usersList as $u): ?>
                                                <option value="<?= e($u['user_id']) ?>"><?= e($u['username']) ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                        <button type="submit" class="btn btn-secondary btn-sm">Assign</button>
                                    </form>
                                <?php endif; ?>
                            </div>
                        </td>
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

<?php include APP_ROOT . '/includes/footer.php'; ?>
