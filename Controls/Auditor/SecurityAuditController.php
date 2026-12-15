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
$canTrackAuth = can_track_login_attempts($currentUser);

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
if (!$canTrackAuth) {
    $allActions = array_values(array_diff($allActions, ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED']));
}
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
if (!array_key_exists($preset, TABLE_AUDIT_PRESETS) || (!$canTrackAuth && $preset === 'auth')) $preset = 'all';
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
if (!$canTrackAuth) {
    $authExclude = "al.action_type NOT IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED')";
    $whereSql = $whereSql !== '' ? ($whereSql . ' AND ' . $authExclude) : ('WHERE ' . $authExclude);
}

$kpis = fetch_audit_kpis($pdo, !$canTrackAuth);

// Active integrity alert (Compromised documents)
$compromisedAlerts = $pdo->query(
    'SELECT d.document_id, d.document_code, d.title, d.last_verified_at, u.full_name AS verifier_name
     FROM documents d
     LEFT JOIN users u ON u.user_id = d.last_verified_by
     WHERE d.is_soft_deleted = 0 AND d.integrity_status = "Compromised"
     ORDER BY d.last_verified_at DESC'
)->fetchAll();

// Incident correlation: group recent brute-force / lockout bursts per username + IP (only for roles tracking login attempts)
$correlatedIncidents = [];
if ($canTrackAuth) {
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
}

// Time-series chart (24h / 7d / 30d) of failed logins (when permitted) + unauthorized attempts
$rangeHours = $range === '24h' ? 24 : ($range === '30d' ? 720 : 168);
$bucketExpr = $range === '24h' ? "DATE_FORMAT(created_at, '%H:00')" : "DATE_FORMAT(created_at, '%m-%d')";
$tsActionList = $canTrackAuth
    ? "'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT'"
    : "'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT'";
$tsAuthExpr = $canTrackAuth
    ? "SUM(action_type IN ('LOGIN_FAILED', 'ACCOUNT_LOCKED'))"
    : "0";
$tsStmt = $pdo->prepare(
    "SELECT {$bucketExpr} AS bucket,
            {$tsAuthExpr} AS auth_fail,
            SUM(action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT')) AS unauth_cnt
     FROM audit_logs
     WHERE created_at >= DATE_SUB(NOW(), INTERVAL :hrs HOUR)
       AND action_type IN ({$tsActionList})
     GROUP BY bucket
     ORDER BY MIN(created_at) ASC
     LIMIT 14"
);
$tsStmt->bindValue(':hrs', $rangeHours, PDO::PARAM_INT);
$tsStmt->execute();
$timeSeries = $tsStmt->fetchAll();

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

$pageStyles = ['assets/css/pages/security-audit.css'];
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

<?php
$totalEventsCnt  = (int) ($kpis['total_events'] ?? 0);
$unauthCnt       = (int) ($kpis['unauth_count'] ?? 0);
$tamperCnt       = (int) ($kpis['tamper_count'] ?? 0);
$lockoutCnt      = (int) ($kpis['lockout_count'] ?? 0);
$criticalCnt     = (int) ($kpis['critical_count'] ?? 0);

$kpiCards = [
    [
        'label'     => 'Total Audit Events',
        'value'     => $totalEventsCnt,
        'caption'   => 'Tamper-evident trail',
        'icon'      => 'activity',
        'iconTone'  => 'blue',
        'alertTone' => '',
        'active'    => ($preset === 'all' && $severity === '' && $action === '' && $userId === 0 && $search === '' && $dateFrom === '' && $dateTo === ''),
        'url'       => app_url('admin/audit_logs.php?preset=all&range=' . urlencode($range)),
    ],
    [
        'label'     => 'Unauthorized Attempts',
        'value'     => $unauthCnt,
        'caption'   => $unauthCnt > 0 ? 'Blocked access / downloads' : 'No blocked attempts',
        'icon'      => 'lock',
        'iconTone'  => 'amber',
        'alertTone' => $unauthCnt > 0 ? 'is-alert-amber' : '',
        'active'    => ($preset === 'unauthorized'),
        'url'       => app_url('admin/audit_logs.php?preset=unauthorized&range=' . urlencode($range)),
    ],
    [
        'label'     => 'Integrity Violations',
        'value'     => $tamperCnt,
        'caption'   => $tamperCnt > 0 ? 'SHA-256 mismatch detected' : 'All hashes verified',
        'icon'      => 'alert',
        'iconTone'  => 'red',
        'alertTone' => $tamperCnt > 0 ? 'is-alert-danger' : '',
        'active'    => ($preset === 'integrity'),
        'url'       => app_url('admin/audit_logs.php?preset=integrity&range=' . urlencode($range)),
    ],
    [
        'label'     => 'Critical Severity',
        'value'     => $criticalCnt,
        'caption'   => $criticalCnt > 0 ? 'Requires immediate review' : 'Zero critical events',
        'icon'      => 'shield',
        'iconTone'  => 'red',
        'alertTone' => $criticalCnt > 0 ? 'is-alert-danger' : '',
        'active'    => ($severity === 'CRITICAL'),
        'url'       => app_url('admin/audit_logs.php?preset=all&severity=CRITICAL&range=' . urlencode($range)),
    ],
];
if ($canTrackAuth) {
    array_splice($kpiCards, 3, 0, [[
        'label'     => 'Account Lockouts',
        'value'     => $lockoutCnt,
        'caption'   => $lockoutCnt > 0 ? 'Brute-force threshold hit' : 'No locked accounts',
        'icon'      => 'users',
        'iconTone'  => 'rose',
        'alertTone' => $lockoutCnt > 0 ? 'is-alert-rose' : '',
        'active'    => ($preset === 'auth'),
        'url'       => app_url('admin/audit_logs.php?preset=auth&range=' . urlencode($range)),
    ]]);
}
?>
<section class="sec-kpi-grid" aria-label="Security Monitoring Key Metrics">
    <?php foreach ($kpiCards as $card): ?>
        <?php $hasAlert = $card['alertTone'] !== ''; ?>
        <a href="<?= e($card['url']) ?>"
           class="sec-kpi-card <?= e($card['alertTone']) ?> <?= $card['active'] ? 'is-active' : '' ?>"
           aria-current="<?= $card['active'] ? 'true' : 'false' ?>">
            <div class="sec-kpi-top">
                <span class="sec-kpi-label"><?= e($card['label']) ?></span>
                <span class="sec-kpi-icon stat-icon-<?= e($card['iconTone']) ?>">
                    <?= svg_icon($card['icon'], 'icon') ?>
                </span>
            </div>
            <div class="sec-kpi-value"><?= e(number_format($card['value'])) ?></div>
            <div class="sec-kpi-footer">
                <span class="sec-kpi-caption">
                    <span class="sec-kpi-dot <?= $hasAlert ? 'is-alert' : ($card['active'] ? 'is-active' : '') ?>" aria-hidden="true"></span>
                    <span><?= e($card['caption']) ?></span>
                </span>
                <span class="sec-kpi-arrow" aria-hidden="true">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
                </span>
            </div>
        </a>
    <?php endforeach; ?>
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

<!-- Threat Analytics: Time-Series Trend -->
<section class="card sec-trend-card">
    <div class="card-header sec-trend-header">
        <div>
            <h2 class="card-title">Threat Activity Trend</h2>
            <p class="card-subtitle">Failed logins and unauthorized access attempts stacked by period.</p>
        </div>
        <div class="sec-trend-controls">
            <div class="sec-trend-legend" aria-label="Chart legend">
                <span class="sec-legend-item">
                    <span class="sec-legend-dot sec-legend-dot--auth"></span>
                    Auth Failures
                </span>
                <span class="sec-legend-item">
                    <span class="sec-legend-dot sec-legend-dot--unauth"></span>
                    Unauthorized Attempts
                </span>
            </div>
            <div class="filter-pills mb-0">
                <?php foreach (['24h', '7d', '30d'] as $rOpt): ?>
                    <a href="<?= e(app_url('admin/audit_logs.php?' . http_build_query(array_merge($baseQuery, ['preset' => $preset, 'range' => $rOpt])))) ?>"
                       class="pill-link <?= $range === $rOpt ? 'is-active' : '' ?>"><?= e($rOpt) ?></a>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
    <?php if (empty($timeSeries)): ?>
        <div class="empty-state sec-trend-empty">
            <?= svg_icon('shield', 'icon-md') ?>
            <span>No threat events recorded in the selected <?= e($range) ?> window.</span>
        </div>
    <?php else: ?>
        <?php
        $maxBucket = 1;
        foreach ($timeSeries as $tsRow) {
            $sum = (int) $tsRow['auth_fail'] + (int) $tsRow['unauth_cnt'];
            if ($sum > $maxBucket) $maxBucket = $sum;
        }
        ?>
        <div class="sec-trend-list">
            <?php foreach ($timeSeries as $tsRow): ?>
                <?php
                $af = (int) $tsRow['auth_fail'];
                $ua = (int) $tsRow['unauth_cnt'];
                $tot = $af + $ua;
                $afPct = round(($af / $maxBucket) * 100, 1);
                $uaPct = round(($ua / $maxBucket) * 100, 1);
                ?>
                <div class="sec-trend-row">
                    <span class="sec-trend-bucket mono"><?= e($tsRow['bucket']) ?></span>
                    <div class="stacked-bar sec-trend-bar" title="<?= e($tsRow['bucket']) ?>: <?= e($af) ?> auth failures, <?= e($ua) ?> unauthorized attempts">
                        <span class="stacked-bar-seg--compromised" data-bar-width="<?= e($afPct) ?>"></span>
                        <span class="bar-fill-confidential" data-bar-width="<?= e($uaPct) ?>"></span>
                    </div>
                    <span class="sec-trend-counts mono">
                        <span class="text-muted"><?= e($af) ?> auth</span>
                        <span class="sec-dot-sep">&middot;</span>
                        <span class="text-muted"><?= e($ua) ?> unauth</span>
                        <strong class="sec-trend-total"><?= e($tot) ?></strong>
                    </span>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>
</section>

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
            <?php if (!$canTrackAuth && $key === 'auth') continue; ?>
            <?php $pillUrl = app_url('admin/audit_logs.php?' . http_build_query(['preset' => $key, 'range' => $range])); ?>
            <a href="<?= e($pillUrl) ?>" class="pill-link <?= $preset === $key ? 'is-active' : '' ?>"><?= e($label) ?></a>
        <?php endforeach; ?>
    </div>

    <form method="get" action="<?= e(app_url('admin/audit_logs.php')) ?>" class="filter-bar vault-filter-bar sec-filter-bar">
        <input type="hidden" name="preset" value="<?= e($preset) ?>">
        <input type="hidden" name="range" value="<?= e($range) ?>">

        <div class="vault-filter-search-row">
            <div class="filter-field vault-search-field">
                <label for="audit_q">Keyword / Username / IP</label>
                <div class="vault-search-input-wrap">
                    <?= svg_icon('search', 'icon') ?>
                    <input type="text" id="audit_q" name="q" class="form-control" value="<?= e($search) ?>" placeholder="Search descriptions, usernames, IPs..." data-debounced-search>
                </div>
            </div>

            <div class="btn-row vault-filter-actions">
                <button type="submit" class="btn btn-primary btn-sm">Filter</button>
                <a href="<?= e(app_url('admin/audit_logs.php')) ?>" class="btn btn-secondary btn-sm">Reset</a>
            </div>
        </div>

        <div class="vault-filter-grid sec-filter-grid">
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

    <div class="sec-table-toolbar">
        <div class="text-xs text-muted" aria-live="polite">
            Showing <strong class="mono"><?= e($totalRows > 0 ? ($offset + 1) : 0) ?>–<?= e(min($offset + $perPage, $totalRows)) ?></strong> of <strong class="mono"><?= e($totalRows) ?></strong> events
        </div>
    </div>

    <div class="table-wrap table-wrap--sticky-first sec-table-wrap">
        <table class="data-table data-table--responsive data-table--sticky sec-audit-table">
            <thead>
                <tr>
                    <th scope="col" style="width:74px;">ID</th>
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
                    $actType = (string) $log['action_type'];
                    $actionTone = 'sec-action-chip--neutral';
                    if (in_array($actType, ['INTEGRITY_TAMPER_DETECTED', 'ACCOUNT_LOCKED', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT'], true)) {
                        $actionTone = 'sec-action-chip--danger';
                    } elseif (in_array($actType, ['LOGIN_FAILED', 'PASSWORD_RESET_REQUESTED'], true)) {
                        $actionTone = 'sec-action-chip--warning';
                    } elseif (in_array($actType, ['LOGIN_SUCCESS', 'INTEGRITY_VERIFIED', 'ACCOUNT_UNLOCKED'], true)) {
                        $actionTone = 'sec-action-chip--success';
                    }
                    ?>
                    <tr class="<?= e($rowClass) ?>">
                        <td data-label="ID"><span class="sec-id-pill">#<?= e($lid) ?></span></td>
                        <td data-label="Timestamp" class="sec-ts-cell"><?= format_timestamp_html($log['created_at']) ?></td>
                        <td data-label="Actor">
                            <div class="sec-actor-cell">
                                <?= render_user_avatar([
                                    'user_id'           => $log['actor_uid'] ?? 0,
                                    'full_name'         => $log['actor_full_name'] ?: ($log['username_snapshot'] ?: 'Anonymous'),
                                    'avatar_path'       => $log['actor_avatar_path'] ?? null,
                                    'avatar_updated_at' => $log['actor_avatar_updated_at'] ?? null,
                                ], 'avatar-xs') ?>
                                <div class="sec-actor-meta">
                                    <span class="sec-actor-name"><?= e($log['username_snapshot'] ?: 'anonymous') ?></span>
                                    <?php if (!empty($log['actor_full_name'])): ?>
                                        <span class="sec-actor-sub"><?= e($log['actor_full_name']) ?></span>
                                    <?php endif; ?>
                                </div>
                            </div>
                        </td>
                        <td data-label="Action Type">
                            <span class="sec-action-chip <?= e($actionTone) ?>"><?= e($actType) ?></span>
                        </td>
                        <td data-label="Document">
                            <?php if ($log['document_code']): ?>
                                <a href="<?= e(app_url('documents/view.php?id=' . $log['target_document_id'])) ?>" class="sec-doc-pill doc-code-nowrap">
                                    <?= e($log['document_code']) ?>
                                </a>
                            <?php else: ?>
                                <span class="text-muted">&mdash;</span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Severity"><?= render_badge('severity', (string) $log['severity']) ?></td>
                        <td data-label="IP Address"><span class="sec-ip-chip"><?= e($log['ip_address']) ?></span></td>
                        <td data-label="Description" class="sec-desc-cell">
                            <?php if ($isLong): ?>
                                <details>
                                    <summary class="sec-desc-summary"><?= e(mb_substr($desc, 0, 105)) ?>&hellip;</summary>
                                    <div class="mt-1"><?= e($desc) ?></div>
                                </details>
                            <?php else: ?>
                                <span class="sec-desc-text"><?= e($desc) ?></span>
                            <?php endif; ?>

                            <?php if ($ack !== null || $needsReview): ?>
                                <div class="sec-review-actions">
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
                            <?php endif; ?>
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
