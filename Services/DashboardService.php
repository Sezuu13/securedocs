<?php
/**
 * SecureDocs - Role-Aware Security Operations Dashboard Service
 *
 * All KPIs, deltas, sparklines, chart series, document scoping, field masking,
 * and governance queues are computed strictly server-side from database records.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Resolves the authoritative role scope and widget visibility configuration for the signed-in user.
 * Never accepts client-supplied scope or role overrides.
 *
 * @return array<string, mixed>
 */
function dashboard_role_scope(array $user): array
{
    $role = (string) ($user['role'] ?? 'Employee');
    $deptName = (string) ($user['department_name'] ?? 'Department');
    $deptCode = (string) ($user['department_code'] ?? 'DEPT');

    return match ($role) {
        'System Administrator' => [
            'role_key'        => 'admin',
            'role_label'      => 'System Administrator',
            'page_title'      => 'Security Operations Dashboard',
            'scope_key'       => 'system',
            'scope_label'     => 'All departments',
            'scope_detail'    => 'System-wide visibility across all 5 departments',
            'is_admin'        => true,
            'is_oversight'    => true,
            'is_dept_head'    => false,
            'full_audit_url'  => app_url('admin/audit_logs.php'),
            'full_audit_label'=> 'Open Audit Console',
        ],
        'Department Manager' => [
            'role_key'        => 'dept_head',
            'role_label'      => 'Department Head',
            'page_title'      => 'Department Governance Dashboard',
            'scope_key'       => 'department',
            'scope_label'     => $deptCode . ' Department',
            'scope_detail'    => 'Scoped to ' . $deptName . ' & cleared records',
            'is_admin'        => false,
            'is_oversight'    => false,
            'is_dept_head'    => true,
            'full_audit_url'  => app_url('documents/system_logs.php'),
            'full_audit_label'=> 'Open Dept Activity',
        ],
        'Document Officer' => [
            'role_key'        => 'doc_officer',
            'role_label'      => 'Document Officer',
            'page_title'      => 'Document Custody & Integrity Dashboard',
            'scope_key'       => 'custody',
            'scope_label'     => 'Vault Custody',
            'scope_detail'    => 'Custody & SHA-256 verification across non-locked tiers',
            'is_admin'        => false,
            'is_oversight'    => false,
            'is_dept_head'    => false,
            'full_audit_url'  => app_url('documents/verify_integrity.php'),
            'full_audit_label'=> 'Open Integrity Console',
        ],
        'Auditor' => [
            'role_key'        => 'auditor',
            'role_label'      => 'Auditor',
            'page_title'      => 'Compliance & Audit Oversight Dashboard',
            'scope_key'       => 'audit',
            'scope_label'     => 'All departments · Read-only',
            'scope_detail'    => 'Enterprise read-only compliance & audit oversight',
            'is_admin'        => false,
            'is_oversight'    => true,
            'is_dept_head'    => false,
            'full_audit_url'  => app_url('admin/audit_logs.php'),
            'full_audit_label'=> 'Open Audit Console',
        ],
        default => [
            'role_key'        => 'standard_user',
            'role_label'      => 'Standard User',
            'page_title'      => 'My Workspace & Security Dashboard',
            'scope_key'       => 'personal',
            'scope_label'     => 'Personal + ' . $deptCode,
            'scope_detail'    => 'Filtered by your role, department, and explicit ACL',
            'is_admin'        => false,
            'is_oversight'    => false,
            'is_dept_head'    => false,
            'full_audit_url'  => app_url('profile.php'),
            'full_audit_label'=> 'View Account Security',
        ],
    };
}

/**
 * Resolves all active documents visible to the user in two indexed queries (zero N+1 lookups).
 *
 * @return array<int, array<string, mixed>>
 */
function dashboard_fetch_authorized_docs(PDO $pdo, array $user): array
{
    $role     = (string) $user['role'];
    $userId   = (int) $user['user_id'];
    $userDept = (int) $user['department_id'];

    $aclMap = [];
    if (!in_array($role, ['System Administrator', 'Auditor'], true)) {
        $aclStmt = $pdo->prepare(
            'SELECT document_id, can_view, can_download
             FROM document_permissions
             WHERE user_id = :uid
               AND (expires_at IS NULL OR expires_at > NOW())'
        );
        $aclStmt->execute([':uid' => $userId]);
        foreach ($aclStmt->fetchAll() as $perm) {
            $aclMap[(int) $perm['document_id']] = [
                'can_view'     => (int) $perm['can_view'] === 1,
                'can_download' => (int) $perm['can_download'] === 1,
            ];
        }
    }

    $stmt = $pdo->query(
        'SELECT d.document_id, d.document_code, d.title, d.category, d.department_id,
                d.owner_user_id, d.uploaded_by, d.classification, d.status,
                d.integrity_status, d.last_verified_at, d.current_version_label,
                d.file_extension, d.file_size_bytes, d.is_soft_deleted,
                d.updated_at, d.review_due_at, d.legal_hold,
                dept.department_code, dept.department_name,
                owner.full_name AS owner_name,
                verifier.full_name AS verifier_name
         FROM documents d
         INNER JOIN departments dept ON dept.department_id = d.department_id
         INNER JOIN users owner ON owner.user_id = d.owner_user_id
         LEFT JOIN users verifier ON verifier.user_id = d.last_verified_by
         WHERE d.is_soft_deleted = 0
         ORDER BY d.updated_at DESC, d.document_id DESC'
    );
    $allRows = $stmt->fetchAll();

    $authorized = [];
    foreach ($allRows as $doc) {
        $docId   = (int) $doc['document_id'];
        $docDept = (int) $doc['department_id'];
        $class   = (string) $doc['classification'];
        $acl     = $aclMap[$docId] ?? null;

        if ($role === 'System Administrator' || $role === 'Document Officer') {
            $canView = true;
            $canDownload = true;
        } elseif ($role === 'Auditor') {
            $canView = true;
            $canDownload = ($class === 'Public');
        } else {
            $canView = match ($class) {
                'Public'       => true,
                'Internal'     => ($userDept === $docDept) || ($acl !== null && $acl['can_view']),
                'Confidential' => ($role === 'Department Manager' && $userDept === $docDept)
                    || ($role === 'Document Officer' && ($userDept === $docDept || (int) $doc['owner_user_id'] === $userId || (int) $doc['uploaded_by'] === $userId))
                    || ($acl !== null && $acl['can_view']),
                'Restricted'   => ($acl !== null && $acl['can_view']),
                default        => false,
            };
            $canDownload = match ($class) {
                'Public'       => true,
                'Internal'     => ($userDept === $docDept) || ($acl !== null && $acl['can_download']),
                'Confidential' => ($role === 'Department Manager' && $userDept === $docDept)
                    || ($role === 'Document Officer' && ($userDept === $docDept || (int) $doc['owner_user_id'] === $userId || (int) $doc['uploaded_by'] === $userId))
                    || ($acl !== null && $acl['can_download']),
                'Restricted'   => ($acl !== null && $acl['can_download']),
                default        => false,
            };
        }

        if ($canView) {
            $doc['can_download'] = $canDownload;
            $authorized[] = $doc;
        }
    }

    return $authorized;
}

/**
 * Helper returning 24 hourly bucket labels and zero-initialized map for the past 24h.
 *
 * @return array{keys: string[], map: array<string, int>}
 */
function dashboard_hourly_buckets_24h(): array
{
    $now = time();
    $keys = [];
    $map = [];
    for ($i = 23; $i >= 0; $i--) {
        $k = date('Y-m-d H:00', $now - ($i * 3600));
        $keys[] = $k;
        $map[$k] = 0;
    }
    return ['keys' => $keys, 'map' => $map];
}

/**
 * Builds role-scoped SQL WHERE clauses for `audit_logs` queries.
 *
 * @return array{where: string, params: array<string, mixed>}
 */
function dashboard_audit_scope_sql(array $user, string $alias = 'al'): array
{
    $role   = (string) $user['role'];
    $uid    = (int) $user['user_id'];
    $deptId = (int) $user['department_id'];

    if ($role === 'System Administrator') {
        return ['where' => '1=1', 'params' => []];
    }
    if ($role === 'Auditor') {
        return [
            'where'  => "{$alias}.action_type NOT IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED')",
            'params' => [],
        ];
    }
    if ($role === 'Department Manager') {
        return [
            'where'  => "(EXISTS (SELECT 1 FROM documents sd WHERE sd.document_id = {$alias}.target_document_id AND sd.department_id = :scope_dept_doc) OR EXISTS (SELECT 1 FROM users su WHERE su.user_id = {$alias}.user_id AND su.department_id = :scope_dept_usr))",
            'params' => [':scope_dept_doc' => $deptId, ':scope_dept_usr' => $deptId],
        ];
    }
    if ($role === 'Document Officer') {
        return [
            'where'  => "({$alias}.user_id = :scope_uid OR {$alias}.action_type IN ('INTEGRITY_CHECK_PASS', 'INTEGRITY_TAMPER_DETECTED', 'DOC_UPLOAD', 'DOC_VERSION_UPLOAD'))",
            'params' => [':scope_uid' => $uid],
        ];
    }

    return [
        'where'  => "{$alias}.user_id = :scope_uid",
        'params' => [':scope_uid' => $uid],
    ];
}

/**
 * Formats a compact period-over-period delta descriptor.
 *
 * @return array{delta: int, label: string, direction: string}
 */
function dashboard_format_delta(int $current, int $previous, string $unitLabel = 'vs prior 24h'): array
{
    $diff = $current - $previous;
    if ($diff === 0) {
        $text = 'No change ' . $unitLabel;
        return ['delta' => 0, 'label' => $text, 'text' => $text, 'direction' => 'flat'];
    }
    $prefix = $diff > 0 ? '+' : '';
    $text = $prefix . $diff . ' ' . $unitLabel;
    return [
        'delta'     => $diff,
        'label'     => $text,
        'text'      => $text,
        'direction' => $diff > 0 ? 'up' : 'down',
    ];
}

/**
 * Computes the 5 ordered KPI cards (Tamper Alerts -> Unauthorized -> Failed Logins -> Integrity -> Accessible).
 *
 * @return array<int, array<string, mixed>>
 */
function dashboard_fetch_kpis(PDO $pdo, array $user, ?array $authorizedDocs = null, array $governance = []): array
{
    $scope = dashboard_role_scope($user);
    $docs  = $authorizedDocs ?? dashboard_fetch_authorized_docs($pdo, $user);
    $role  = (string) $user['role'];
    $uid   = (int) $user['user_id'];
    $deptId = (int) $user['department_id'];

    $totalDocs       = count($docs);
    $verifiedDocs    = 0;
    $compromisedDocs = 0;
    $unverifiedDocs  = 0;
    $myUploadsCount  = 0;
    $deptDocsCount   = 0;
    $deptConfCount   = 0;
    $recentDocs7d    = 0;
    $prevDocs7d      = 0;
    $cut7d           = time() - (7 * 86400);
    $cut14d          = time() - (14 * 86400);

    foreach ($docs as $doc) {
        if ($doc['integrity_status'] === 'Verified') {
            $verifiedDocs++;
        } elseif ($doc['integrity_status'] === 'Compromised') {
            $compromisedDocs++;
        } else {
            $unverifiedDocs++;
        }
        if ((int) ($doc['uploaded_by'] ?? 0) === $uid || (int) ($doc['owner_user_id'] ?? 0) === $uid) {
            $myUploadsCount++;
        }
        if ((int) ($doc['department_id'] ?? 0) === $deptId) {
            $deptDocsCount++;
            if (($doc['classification'] ?? '') === 'Confidential') {
                $deptConfCount++;
            }
        }
        $updTs = strtotime((string) $doc['updated_at']) ?: 0;
        if ($updTs >= $cut7d) {
            $recentDocs7d++;
        } elseif ($updTs >= $cut14d) {
            $prevDocs7d++;
        }
    }

    // For Department Head, scope doc counts strictly to dept + explicit ACL when computing Tamper Alerts
    $auditScope = dashboard_audit_scope_sql($user, 'al');
    $scopeWhere = $auditScope['where'];
    $scopeParams = $auditScope['params'];

    // 24h sparklines from audit_logs
    $buckets = dashboard_hourly_buckets_24h();
    $sparkTamper = $buckets['map'];
    $sparkUnauth = $buckets['map'];
    $sparkFailed = $buckets['map'];
    $sparkVerify = $buckets['map'];
    $sparkAccess = $buckets['map'];

    $sparkStmt = $pdo->prepare(
        "SELECT DATE_FORMAT(al.created_at, '%Y-%m-%d %H:00') AS hr, al.action_type, COUNT(*) AS cnt
         FROM audit_logs al
         WHERE al.created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
           AND {$scopeWhere}
         GROUP BY hr, al.action_type"
    );
    $sparkStmt->execute($scopeParams);
    foreach ($sparkStmt->fetchAll() as $row) {
        $hr = (string) $row['hr'];
        if (!isset($buckets['map'][$hr])) {
            continue;
        }
        $cnt = (int) $row['cnt'];
        $act = (string) $row['action_type'];
        if ($act === 'INTEGRITY_TAMPER_DETECTED') {
            $sparkTamper[$hr] += $cnt;
        } elseif (in_array($act, ['UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED'], true)) {
            $sparkUnauth[$hr] += $cnt;
        } elseif (in_array($act, ['LOGIN_FAILED', 'ACCOUNT_LOCKED'], true)) {
            $sparkFailed[$hr] += $cnt;
        } elseif ($act === 'INTEGRITY_CHECK_PASS') {
            $sparkVerify[$hr] += $cnt;
        } elseif (in_array($act, ['DOC_VIEW', 'DOC_DOWNLOAD', 'DOC_UPLOAD'], true)) {
            $sparkAccess[$hr] += $cnt;
        }
    }

    // Current 24h vs Previous 24h counts in scope
    $aggStmt = $pdo->prepare(
        "SELECT
            SUM(al.created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) AND al.action_type = 'INTEGRITY_TAMPER_DETECTED') AS tamper_24h,
            SUM(al.created_at < DATE_SUB(NOW(), INTERVAL 24 HOUR) AND al.created_at >= DATE_SUB(NOW(), INTERVAL 48 HOUR) AND al.action_type = 'INTEGRITY_TAMPER_DETECTED') AS tamper_prev,
            SUM(al.created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) AND al.action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED')) AS unauth_24h,
            SUM(al.created_at < DATE_SUB(NOW(), INTERVAL 24 HOUR) AND al.created_at >= DATE_SUB(NOW(), INTERVAL 48 HOUR) AND al.action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED')) AS unauth_prev,
            SUM(al.created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) AND al.action_type = 'INTEGRITY_CHECK_PASS') AS verify_24h,
            SUM(al.created_at < DATE_SUB(NOW(), INTERVAL 24 HOUR) AND al.created_at >= DATE_SUB(NOW(), INTERVAL 48 HOUR) AND al.action_type = 'INTEGRITY_CHECK_PASS') AS verify_prev
         FROM audit_logs al
         WHERE al.created_at >= DATE_SUB(NOW(), INTERVAL 48 HOUR)
           AND {$scopeWhere}"
    );
    $aggStmt->execute($scopeParams);
    $agg = $aggStmt->fetch() ?: [];

    // Failed logins from login_attempts (scoped by role)
    if ($scope['is_oversight']) {
        $loginWhere = '1=1';
        $loginParams = [];
        $lockedCount = (int) $pdo->query("SELECT COUNT(*) FROM users WHERE account_status = 'Locked'")->fetchColumn();
    } elseif ($role === 'Department Manager') {
        $loginWhere = 'EXISTS (SELECT 1 FROM users u WHERE u.user_id = la.user_id AND u.department_id = :ldept)';
        $loginParams = [':ldept' => $deptId];
        $lStmt = $pdo->prepare("SELECT COUNT(*) FROM users WHERE account_status = 'Locked' AND department_id = :d");
        $lStmt->execute([':d' => $deptId]);
        $lockedCount = (int) $lStmt->fetchColumn();
    } else {
        $loginWhere = 'la.user_id = :luid';
        $loginParams = [':luid' => $uid];
        $lockedCount = 0;
    }

    $failStmt = $pdo->prepare(
        "SELECT
            SUM(la.attempted_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) AND la.was_successful = 0) AS fail_24h,
            SUM(la.attempted_at < DATE_SUB(NOW(), INTERVAL 24 HOUR) AND la.attempted_at >= DATE_SUB(NOW(), INTERVAL 48 HOUR) AND la.was_successful = 0) AS fail_prev
         FROM login_attempts la
         WHERE la.attempted_at >= DATE_SUB(NOW(), INTERVAL 48 HOUR)
           AND {$loginWhere}"
    );
    $failStmt->execute($loginParams);
    $failRow = $failStmt->fetch() ?: [];

    $fail24h    = (int) ($failRow['fail_24h'] ?? 0);
    $failPrev   = (int) ($failRow['fail_prev'] ?? 0);
    $tamper24h  = (int) ($agg['tamper_24h'] ?? 0);
    $tamperPrev = (int) ($agg['tamper_prev'] ?? 0);
    $unauth24h  = (int) ($agg['unauth_24h'] ?? 0);
    $unauthPrev = (int) ($agg['unauth_prev'] ?? 0);
    $verify24h  = (int) ($agg['verify_24h'] ?? 0);
    $verifyPrev = (int) ($agg['verify_prev'] ?? 0);

    // Locked docs count for Employee card context when unauth_24h is 0
    $unauthHref = match ($role) {
        'System Administrator', 'Auditor' => app_url('admin/audit_logs.php?preset=unauthorized'),
        'Department Manager'              => app_url('documents/system_logs.php?tab=access'),
        default                           => app_url('documents/index.php?tab=locked'),
    };
    $failedHref = match ($role) {
        'System Administrator' => app_url('admin/audit_logs.php?preset=auth'),
        'Department Manager'   => app_url('documents/system_logs.php?tab=access'),
        default                => app_url('profile.php'),
    };

    $verifiedPct = $totalDocs > 0 ? round(($verifiedDocs / $totalDocs) * 100, 1) : 100.0;

    // 1. Tamper Alerts (CRITICAL priority)
    $tamperSeverity = $compromisedDocs > 0 ? 'critical' : 'healthy';
    $tamperDelta    = dashboard_format_delta($tamper24h, $tamperPrev, 'alerts vs prior 24h');

    // 2. Unauthorized Attempts (HIGH priority)
    $unauthSeverity = $unauth24h >= 5 ? 'critical' : ($unauth24h > 0 ? 'warning' : 'healthy');
    $unauthDelta    = dashboard_format_delta($unauth24h, $unauthPrev, 'vs prior 24h');

    // 3. Failed Logins (24h)
    $failSeverity = ($fail24h >= 5 || $lockedCount > 0) ? 'critical' : ($fail24h > 0 ? 'warning' : 'healthy');
    $failDelta    = dashboard_format_delta($fail24h, $failPrev, 'vs prior 24h');

    // 4. Integrity Verified
    $verifySeverity = $compromisedDocs > 0 ? 'warning' : ($totalDocs > 0 && $verifiedDocs === $totalDocs ? 'healthy' : 'warning');
    $verifyDelta    = dashboard_format_delta($verify24h, $verifyPrev, 'checks vs prior 24h');

    // 5. Accessible Documents
    $accessSeverity = $totalDocs > 0 ? 'healthy' : 'warning';
    $accessDelta    = dashboard_format_delta($recentDocs7d, $prevDocs7d, 'updated vs prior 7d');

    $tamperCard = [
        'key'         => 'tamper_alerts',
        'label'       => 'Tamper Alerts',
        'value'       => $compromisedDocs,
        'display'     => (string) $compromisedDocs,
        'sub_note'    => $compromisedDocs > 0
            ? 'Active SHA-256 mismatch — downloads halted'
            : 'Zero active hash mismatches',
        'severity'    => $tamperSeverity,
        'status_text' => $compromisedDocs > 0 ? 'Critical' : 'Healthy',
        'status_icon' => $compromisedDocs > 0 ? 'alert' : 'check',
        'priority'    => 'critical',
        'scope_label' => $scope['scope_label'],
        'delta'       => $tamperDelta,
        'sparkline'   => array_values($sparkTamper),
        'href'        => app_url('documents/verify_integrity.php?status=' . ($compromisedDocs > 0 ? 'Compromised' : 'Verified')),
        'cta_hint'    => $compromisedDocs > 0 ? 'Investigate tampered file' : 'Inspect verification status',
    ];
    $unauthCard = [
        'key'         => 'unauthorized_attempts',
        'label'       => 'Unauthorized Attempts (24h)',
        'value'       => $unauth24h,
        'display'     => (string) $unauth24h,
        'sub_note'    => $unauth24h > 0
            ? 'Blocked access, download, or upload rejections'
            : 'No unauthorized attempts in last 24h',
        'severity'    => $unauthSeverity,
        'status_text' => $unauthSeverity === 'critical' ? 'Critical' : ($unauthSeverity === 'warning' ? 'Elevated' : 'Healthy'),
        'status_icon' => $unauthSeverity === 'healthy' ? 'check' : 'lock',
        'priority'    => 'critical',
        'scope_label' => $scope['scope_label'],
        'delta'       => $unauthDelta,
        'sparkline'   => array_values($sparkUnauth),
        'href'        => $unauthHref,
        'cta_hint'    => 'Review blocked attempts',
    ];
    $failedCard = [
        'key'         => 'failed_logins',
        'label'       => 'Failed Logins (24h)',
        'value'       => $fail24h,
        'display'     => (string) $fail24h,
        'sub_note'    => $lockedCount > 0
            ? sprintf('%d locked account(s) requiring review', $lockedCount)
            : ($fail24h > 0 ? 'Authentication failures monitored' : 'No failed logins in last 24h'),
        'severity'    => $failSeverity,
        'status_text' => $failSeverity === 'critical' ? 'Action Needed' : ($failSeverity === 'warning' ? 'Monitor' : 'Healthy'),
        'status_icon' => $failSeverity === 'healthy' ? 'check' : 'alert',
        'priority'    => 'high',
        'scope_label' => $scope['scope_label'],
        'delta'       => $failDelta,
        'sparkline'   => array_values($sparkFailed),
        'href'        => $failedHref,
        'cta_hint'    => 'Inspect auth events',
    ];
    $verifyCard = [
        'key'         => 'integrity_verified',
        'label'       => 'Integrity Verified',
        'value'       => $verifiedDocs,
        'display'     => $verifiedDocs . ' / ' . $totalDocs,
        'sub_note'    => $totalDocs > 0
            ? sprintf('%.1f%% SHA-256 intact in scope', $verifiedPct)
            : 'No documents in scope',
        'severity'    => $verifySeverity,
        'status_text' => $verifySeverity === 'healthy' ? 'Verified' : 'Attention',
        'status_icon' => $verifySeverity === 'healthy' ? 'check' : 'alert',
        'priority'    => 'standard',
        'scope_label' => $scope['scope_label'],
        'delta'       => $verifyDelta,
        'sparkline'   => array_values($sparkVerify),
        'href'        => app_url('documents/verify_integrity.php?status=Verified'),
        'cta_hint'    => 'Run SHA-256 verification',
    ];
    $accessCard = [
        'key'         => 'accessible_documents',
        'label'       => 'Accessible Documents',
        'value'       => $totalDocs,
        'display'     => (string) $totalDocs,
        'sub_note'    => $scope['scope_detail'],
        'severity'    => $accessSeverity,
        'status_text' => $totalDocs > 0 ? 'Active' : 'Empty',
        'status_icon' => 'file',
        'priority'    => 'standard',
        'scope_label' => $scope['scope_label'],
        'delta'       => $accessDelta,
        'sparkline'   => array_values($sparkAccess),
        'href'        => app_url('documents/index.php?tab=authorized'),
        'cta_hint'    => 'Open Document Vault',
    ];

    if ($role === 'Department Manager') {
        $reqCount = !empty($governance['enabled']) ? count($governance['pending_access_requests'] ?? []) : 0;
        $revCount = !empty($governance['enabled']) ? count($governance['overdue_reviews'] ?? []) : 0;
        $overdueCount = 0;
        foreach (($governance['overdue_reviews'] ?? []) as $rv) {
            if (!empty($rv['is_overdue'])) {
                $overdueCount++;
            }
        }
        return [
            [
                'key'         => 'pending_requests',
                'label'       => 'Pending Access Requests',
                'value'       => $reqCount,
                'display'     => (string) $reqCount,
                'sub_note'    => $reqCount > 0 ? 'Clearance approvals awaiting your decision' : 'No pending clearance requests',
                'severity'    => $reqCount > 0 ? 'warning' : 'healthy',
                'status_text' => $reqCount > 0 ? 'Action Needed' : 'Clear',
                'status_icon' => 'shield',
                'priority'    => 'high',
                'scope_label' => $scope['scope_label'],
                'delta'       => ['delta' => 0, 'label' => 'Department ACL queue', 'text' => 'Department ACL queue', 'direction' => 'flat'],
                'sparkline'   => [],
                'href'        => '#deptGovernanceQueue',
                'cta_hint'    => 'Review clearance requests',
            ],
            [
                'key'         => 'dept_reviews',
                'label'       => 'Reviews Due / Overdue',
                'value'       => $revCount,
                'display'     => (string) $revCount,
                'sub_note'    => $overdueCount > 0 ? sprintf('%d overdue document review(s)', $overdueCount) : 'Reviews due within 14 days',
                'severity'    => $overdueCount > 0 ? 'critical' : ($revCount > 0 ? 'warning' : 'healthy'),
                'status_text' => $overdueCount > 0 ? 'Overdue' : ($revCount > 0 ? 'Due Soon' : 'On Track'),
                'status_icon' => 'check',
                'priority'    => 'high',
                'scope_label' => $scope['scope_label'],
                'delta'       => ['delta' => 0, 'label' => '14-day review window', 'text' => '14-day review window', 'direction' => 'flat'],
                'sparkline'   => [],
                'href'        => '#deptGovernanceQueue',
                'cta_hint'    => 'Inspect scheduled reviews',
            ],
            [
                'key'         => 'dept_documents',
                'label'       => 'Department Documents',
                'value'       => $deptDocsCount,
                'display'     => (string) $deptDocsCount,
                'sub_note'    => sprintf('%d Confidential · %d total in scope', $deptConfCount, $totalDocs),
                'severity'    => $deptDocsCount > 0 ? 'healthy' : 'warning',
                'status_text' => $deptDocsCount > 0 ? 'Active' : 'Empty',
                'status_icon' => 'file',
                'priority'    => 'standard',
                'scope_label' => $scope['scope_label'],
                'delta'       => $accessDelta,
                'sparkline'   => [],
                'href'        => app_url('documents/index.php'),
                'cta_hint'    => 'Open Department Vault',
            ],
            $verifyCard,
            $unauthCard,
        ];
    }

    if ($role === 'Document Officer') {
        $custodyStmt = $pdo->prepare(
            "SELECT COUNT(*) FROM audit_logs
             WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
               AND action_type IN ('DOC_UPLOAD', 'DOC_VERSION_UPLOAD')"
        );
        $custodyStmt->execute();
        $custodyOps7d = (int) $custodyStmt->fetchColumn();

        return [
            $tamperCard,
            [
                'key'         => 'unverified_docs',
                'label'       => 'Unverified Documents',
                'value'       => $unverifiedDocs,
                'display'     => (string) $unverifiedDocs,
                'sub_note'    => $unverifiedDocs > 0 ? 'Awaiting SHA-256 baseline verification' : 'All custody files verified',
                'severity'    => $unverifiedDocs > 0 ? 'warning' : 'healthy',
                'status_text' => $unverifiedDocs > 0 ? 'Pending Check' : 'Up to Date',
                'status_icon' => 'check',
                'priority'    => 'high',
                'scope_label' => $scope['scope_label'],
                'delta'       => ['delta' => 0, 'label' => 'Custody queue', 'text' => 'Custody queue', 'direction' => 'flat'],
                'sparkline'   => [],
                'href'        => app_url('documents/verify_integrity.php?status=Unverified'),
                'cta_hint'    => 'Verify unverified files',
            ],
            $verifyCard,
            [
                'key'         => 'accessible_documents',
                'label'       => 'Documents in Custody',
                'value'       => $totalDocs,
                'display'     => (string) $totalDocs,
                'sub_note'    => 'Public, Internal, Confidential & cleared records',
                'severity'    => $accessSeverity,
                'status_text' => $totalDocs > 0 ? 'Custody Active' : 'Empty',
                'status_icon' => 'file',
                'priority'    => 'standard',
                'scope_label' => $scope['scope_label'],
                'delta'       => $accessDelta,
                'sparkline'   => [],
                'href'        => app_url('documents/index.php'),
                'cta_hint'    => 'Open Document Registry',
            ],
            [
                'key'         => 'custody_uploads_7d',
                'label'       => 'Uploads & Versions (7d)',
                'value'       => $custodyOps7d,
                'display'     => (string) $custodyOps7d,
                'sub_note'    => 'New uploads & version revisions in last 7d',
                'severity'    => 'healthy',
                'status_text' => 'Active',
                'status_icon' => 'upload',
                'priority'    => 'standard',
                'scope_label' => $scope['scope_label'],
                'delta'       => ['delta' => 0, 'label' => '7-day throughput', 'text' => '7-day throughput', 'direction' => 'flat'],
                'sparkline'   => [],
                'href'        => app_url('documents/upload.php'),
                'cta_hint'    => 'Upload or version document',
            ],
        ];
    }

    if ($role === 'Auditor') {
        $critStmt = $pdo->query(
            "SELECT COUNT(*) FROM audit_logs
             WHERE created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
               AND severity = 'CRITICAL'"
        );
        $critical24h = (int) $critStmt->fetchColumn();

        return [
            [
                'key'         => 'critical_events_24h',
                'label'       => 'Critical Audit Events (24h)',
                'value'       => $critical24h,
                'display'     => (string) $critical24h,
                'sub_note'    => $critical24h > 0 ? 'High-severity events logged across enterprise' : 'Zero critical events in last 24h',
                'severity'    => $critical24h > 0 ? 'critical' : 'healthy',
                'status_text' => $critical24h > 0 ? 'Review' : 'Healthy',
                'status_icon' => 'alert',
                'priority'    => 'critical',
                'scope_label' => $scope['scope_label'],
                'delta'       => ['delta' => 0, 'label' => 'Enterprise audit log', 'text' => 'Enterprise audit log', 'direction' => 'flat'],
                'sparkline'   => [],
                'href'        => app_url('admin/audit_logs.php?preset=critical'),
                'cta_hint'    => 'Inspect critical audit events',
            ],
            $unauthCard,
            $tamperCard,
            $accessCard,
            $verifyCard,
        ];
    }

    if ($role === 'Employee') {
        return [
            $accessCard,
            [
                'key'         => 'my_uploads',
                'label'       => 'My Uploaded Documents',
                'value'       => $myUploadsCount,
                'display'     => (string) $myUploadsCount,
                'sub_note'    => 'Documents you own or uploaded',
                'severity'    => 'healthy',
                'status_text' => $myUploadsCount > 0 ? 'Owned' : 'None yet',
                'status_icon' => 'upload',
                'priority'    => 'standard',
                'scope_label' => $scope['scope_label'],
                'delta'       => ['delta' => 0, 'label' => 'Personal contributions', 'text' => 'Personal contributions', 'direction' => 'flat'],
                'sparkline'   => [],
                'href'        => app_url('documents/index.php'),
                'cta_hint'    => 'View your documents',
            ],
            $verifyCard,
        ];
    }

    return [
        $tamperCard,
        $unauthCard,
        $failedCard,
        $verifyCard,
        $accessCard,
    ];
}

/**
 * Fetches all 4 accessible chart datasets for the requested window (`24h`, `7d`, `30d`).
 *
 * @return array<string, mixed>
 */
function dashboard_fetch_charts(PDO $pdo, array $user, string $range = '7d', ?array $authorizedDocs = null): array
{
    $range = in_array($range, ['24h', '7d', '30d'], true) ? $range : '7d';
    $docs  = $authorizedDocs ?? dashboard_fetch_authorized_docs($pdo, $user);
    $auditScope = dashboard_audit_scope_sql($user, 'al');
    $scopeWhere = $auditScope['where'];
    $scopeParams = $auditScope['params'];

    // -------------------------------------------------------------------------
    // 1. Failed Logins & Unauthorized Attempts Time Series (Stacked by Type)
    // -------------------------------------------------------------------------
    $now = time();
    $bucketKeys = [];
    $bucketLabels = [];
    if ($range === '24h') {
        $sqlFormat = '%Y-%m-%d %H:00';
        $intervalSql = 'INTERVAL 24 HOUR';
        for ($i = 23; $i >= 0; $i--) {
            $t = $now - ($i * 3600);
            $k = date('Y-m-d H:00', $t);
            $bucketKeys[] = $k;
            $bucketLabels[$k] = date('H:00', $t);
        }
    } else {
        $days = ($range === '30d') ? 30 : 7;
        $sqlFormat = '%Y-%m-%d';
        $intervalSql = "INTERVAL {$days} DAY";
        for ($i = $days - 1; $i >= 0; $i--) {
            $t = $now - ($i * 86400);
            $k = date('Y-m-d', $t);
            $bucketKeys[] = $k;
            $bucketLabels[$k] = date('M d', $t);
        }
    }

    if (!can_track_login_attempts($user)) {
        $seriesKeys = [
            'UNAUTHORIZED_ACCESS_ATTEMPT'   => 'Unauth. Views',
            'UNAUTHORIZED_DOWNLOAD_ATTEMPT' => 'Unauth. Downloads',
            'DOC_UPLOAD_REJECTED'           => 'Rejected Uploads',
        ];
    } else {
        $seriesKeys = [
            'LOGIN_FAILED'                  => 'Failed Logins',
            'ACCOUNT_LOCKED'                => 'Account Lockouts',
            'UNAUTHORIZED_ACCESS_ATTEMPT'   => 'Unauth. Views',
            'UNAUTHORIZED_DOWNLOAD_ATTEMPT' => 'Unauth. Downloads',
            'DOC_UPLOAD_REJECTED'           => 'Rejected Uploads',
        ];
    }
    $matrix = [];
    foreach ($bucketKeys as $bk) {
        $matrix[$bk] = array_fill_keys(array_keys($seriesKeys), 0);
    }

    $tsStmt = $pdo->prepare(
        "SELECT DATE_FORMAT(al.created_at, '{$sqlFormat}') AS bucket, al.action_type, COUNT(*) AS cnt
         FROM audit_logs al
         WHERE al.created_at >= DATE_SUB(NOW(), {$intervalSql})
           AND al.action_type IN ('LOGIN_FAILED', 'ACCOUNT_LOCKED', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED')
           AND {$scopeWhere}
         GROUP BY bucket, al.action_type"
    );
    $tsStmt->execute($scopeParams);
    $tsTotal = 0;
    foreach ($tsStmt->fetchAll() as $row) {
        $bk  = (string) $row['bucket'];
        $act = (string) $row['action_type'];
        if (isset($matrix[$bk][$act])) {
            $cnt = (int) $row['cnt'];
            $matrix[$bk][$act] += $cnt;
            $tsTotal += $cnt;
        }
    }

    $tsDatasets = [];
    foreach ($seriesKeys as $actKey => $label) {
        $vals = [];
        foreach ($bucketKeys as $bk) {
            $vals[] = $matrix[$bk][$actKey];
        }
        $tsDatasets[] = [
            'key'    => $actKey,
            'label'  => $label,
            'values' => $vals,
        ];
    }

    // -------------------------------------------------------------------------
    // 2. Access Activity by Hour Heatmap (Last 7 Days x 24 Hours)
    // -------------------------------------------------------------------------
    $heatDates = [];
    $heatDayLabels = [];
    for ($d = 6; $d >= 0; $d--) {
        $t = $now - ($d * 86400);
        $dKey = date('Y-m-d', $t);
        $heatDates[] = $dKey;
        $heatDayLabels[] = date('D M d', $t);
    }
    $heatGrid = [];
    foreach ($heatDates as $dKey) {
        $heatGrid[$dKey] = array_fill(0, 24, 0);
    }

    $heatStmt = $pdo->prepare(
        "SELECT DATE(al.created_at) AS d_key, HOUR(al.created_at) AS hr_num, COUNT(*) AS cnt
         FROM audit_logs al
         WHERE al.created_at >= DATE_SUB(CURDATE(), INTERVAL 6 DAY)
           AND al.action_type IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'DOC_VIEW', 'DOC_DOWNLOAD', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT')
           AND {$scopeWhere}
         GROUP BY d_key, hr_num"
    );
    $heatStmt->execute($scopeParams);
    $heatMax = 0;
    $offHoursCount = 0;
    $heatTotal = 0;
    foreach ($heatStmt->fetchAll() as $row) {
        $dk = (string) $row['d_key'];
        $hr = (int) $row['hr_num'];
        $cnt = (int) $row['cnt'];
        if (isset($heatGrid[$dk][$hr])) {
            $heatGrid[$dk][$hr] = $cnt;
            $heatTotal += $cnt;
            if ($cnt > $heatMax) {
                $heatMax = $cnt;
            }
            if ($hr < 6 || $hr >= 22) {
                $offHoursCount += $cnt;
            }
        }
    }

    $heatMatrix = [];
    foreach ($heatDates as $idx => $dk) {
        $heatMatrix[] = [
            'date'   => $dk,
            'label'  => $heatDayLabels[$idx],
            'hours'  => $heatGrid[$dk],
        ];
    }

    // -------------------------------------------------------------------------
    // 3. Documents by Classification Tier (Counts + Percentages + No-Data vs Zero)
    // -------------------------------------------------------------------------
    $tierCounts = array_fill_keys(CLASSIFICATIONS, 0);
    foreach ($docs as $doc) {
        $cls = (string) $doc['classification'];
        if (isset($tierCounts[$cls])) {
            $tierCounts[$cls]++;
        }
    }
    $totalVisibleDocs = count($docs);
    $hasDocData = $totalVisibleDocs > 0;
    $tierItems = [];
    foreach (CLASSIFICATIONS as $cls) {
        $c = $tierCounts[$cls];
        $pct = $hasDocData ? round(($c / $totalVisibleDocs) * 100, 1) : 0.0;
        $tierItems[] = [
            'tier'    => $cls,
            'count'   => $c,
            'percent' => $pct,
            'is_zero' => ($hasDocData && $c === 0),
        ];
    }

    // -------------------------------------------------------------------------
    // 4. Integrity Check History Timeline
    // -------------------------------------------------------------------------
    $scopeInfo = dashboard_role_scope($user);
    if ($scopeInfo['is_oversight'] || $user['role'] === 'Document Officer') {
        $runsStmt = $pdo->query(
            'SELECT ir.run_id, ir.run_type, ir.total_checked, ir.passed_count, ir.failed_count,
                    ir.notes, ir.ran_at, u.username AS actor_username, u.user_id AS actor_uid
             FROM integrity_runs ir
             LEFT JOIN users u ON u.user_id = ir.initiated_by
             ORDER BY ir.ran_at DESC, ir.run_id DESC
             LIMIT 14'
        );
        $rawRuns = array_reverse($runsStmt->fetchAll());
        $timeline = [];
        foreach ($rawRuns as $r) {
            $timeline[] = [
                'label'    => date('M d H:i', strtotime((string) $r['ran_at']) ?: time()),
                'passed'   => (int) $r['passed_count'],
                'failed'   => (int) $r['failed_count'],
                'total'    => (int) $r['total_checked'],
                'run_type' => (string) $r['run_type'],
                'ran_at'   => format_datetime((string) $r['ran_at']),
                'actor'    => $r['actor_username']
                    ? mask_actor_for_role((string) $r['actor_username'], (int) $r['actor_uid'], $user)
                    : 'Automated Policy',
            ];
        }
        $lastRun = !empty($timeline) ? $timeline[count($timeline) - 1] : null;
    } else {
        // Scoped to integrity audit logs visible to the Dept Manager or Employee
        $intStmt = $pdo->prepare(
            "SELECT DATE_FORMAT(al.created_at, '%Y-%m-%d') AS d_key,
                    MAX(al.created_at) AS latest_at,
                    SUM(al.action_type = 'INTEGRITY_CHECK_PASS') AS passed,
                    SUM(al.action_type = 'INTEGRITY_TAMPER_DETECTED') AS failed
             FROM audit_logs al
             WHERE al.action_type IN ('INTEGRITY_CHECK_PASS', 'INTEGRITY_TAMPER_DETECTED')
               AND {$scopeWhere}
             GROUP BY d_key
             ORDER BY d_key DESC
             LIMIT 14"
        );
        $intStmt->execute($scopeParams);
        $rawInt = array_reverse($intStmt->fetchAll());
        $timeline = [];
        foreach ($rawInt as $r) {
            $p = (int) $r['passed'];
            $f = (int) $r['failed'];
            $timeline[] = [
                'label'    => date('M d', strtotime((string) $r['d_key']) ?: time()),
                'passed'   => $p,
                'failed'   => $f,
                'total'    => $p + $f,
                'run_type' => 'Scoped Verification',
                'ran_at'   => format_datetime((string) $r['latest_at']),
                'actor'    => 'Scoped Checks',
            ];
        }
        $lastRun = !empty($timeline) ? $timeline[count($timeline) - 1] : null;
    }

    return [
        'range' => $range,
        'security_timeseries' => [
            'labels'   => array_values($bucketLabels),
            'datasets' => $tsDatasets,
            'has_data' => $tsTotal > 0,
            'total'    => $tsTotal,
        ],
        'access_heatmap' => [
            'rows'            => $heatMatrix,
            'max_value'       => $heatMax,
            'off_hours_total' => $offHoursCount,
            'has_data'        => $heatTotal > 0,
            'total'           => $heatTotal,
        ],
        'classification_breakdown' => [
            'items'    => $tierItems,
            'total'    => $totalVisibleDocs,
            'has_data' => $hasDocData,
        ],
        'integrity_history' => [
            'timeline' => $timeline,
            'last_run' => $lastRun,
            'has_data' => !empty($timeline),
        ],
    ];
}

/**
 * Fetches role-scoped Security Events live feed with filter chips & actor/IP masking.
 *
 * @return array<string, mixed>
 */
function dashboard_fetch_events(PDO $pdo, array $user, string $filter = 'all', int $limit = 12): array
{
    $filter = in_array($filter, ['all', 'critical', 'unauthorized', 'integrity', 'auth', 'documents'], true) ? $filter : 'all';
    $limit  = max(5, min(30, $limit));

    $auditScope  = dashboard_audit_scope_sql($user, 'al');
    $whereParts  = [$auditScope['where']];
    $params      = $auditScope['params'];

    if ($filter === 'critical') {
        $whereParts[] = "al.severity = 'CRITICAL'";
    } elseif ($filter === 'unauthorized') {
        $whereParts[] = "al.action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED')";
    } elseif ($filter === 'integrity') {
        $whereParts[] = "al.action_type IN ('INTEGRITY_CHECK_PASS', 'INTEGRITY_TAMPER_DETECTED')";
    } elseif ($filter === 'auth') {
        $whereParts[] = "al.action_type IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED', 'LOGOUT', 'SESSION_TIMEOUT', 'SESSION_REVOKED', 'PASSWORD_CHANGE')";
    } elseif ($filter === 'documents') {
        $whereParts[] = "al.action_type IN ('DOC_UPLOAD', 'DOC_VIEW', 'DOC_DOWNLOAD', 'DOC_UPDATE', 'DOC_VERSION_UPLOAD', 'DOC_ARCHIVE', 'DOC_RESTORE', 'DOC_DELETE', 'DOC_REVIEWED')";
    }

    $whereSql = implode(' AND ', $whereParts);
    $sql = "SELECT al.log_id, al.user_id, al.username_snapshot, al.action_type,
                   al.target_document_id, al.description, al.ip_address,
                   al.severity, al.created_at,
                   d.document_code, d.classification, d.department_id AS doc_dept_id,
                   d.owner_user_id AS doc_owner_id, d.uploaded_by AS doc_uploader_id,
                   d.is_soft_deleted AS doc_deleted
            FROM audit_logs al
            LEFT JOIN documents d ON d.document_id = al.target_document_id
            WHERE {$whereSql}
            ORDER BY al.log_id DESC
            LIMIT :lim";

    $stmt = $pdo->prepare($sql);
    foreach ($params as $k => $v) {
        $stmt->bindValue($k, $v, is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR);
    }
    $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
    $stmt->execute();
    $rows = $stmt->fetchAll();

    $visibleDocsMap = [];
    foreach (dashboard_fetch_authorized_docs($pdo, $user) as $ad) {
        $visibleDocsMap[(int) $ad['document_id']] = true;
    }

    $isAdmin = ($user['role'] === 'System Administrator');
    $items = [];
    foreach ($rows as $r) {
        $act = (string) $r['action_type'];
        $docId = $r['target_document_id'] !== null ? (int) $r['target_document_id'] : null;
        $canLinkDoc = $docId !== null && isset($visibleDocsMap[$docId]);

        $resultLabel = match ($act) {
            'INTEGRITY_TAMPER_DETECTED' => 'Tampered',
            'INTEGRITY_CHECK_PASS'      => 'Verified',
            'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED', 'ACCESS_REQUEST_DENIED' => 'Blocked',
            'LOGIN_FAILED', 'ACCOUNT_LOCKED' => 'Failed',
            'SESSION_REVOKED', 'PERMISSION_REVOKED' => 'Revoked',
            default => 'Allowed',
        };

        $resourceText = 'System / Auth';
        if ($r['document_code']) {
            $resourceText = (string) $r['document_code'];
        } elseif (str_starts_with($act, 'USER_') || str_starts_with($act, 'ACCOUNT_') || $act === 'ROLE_CHANGED') {
            $resourceText = 'Account Policy';
        } elseif (str_starts_with($act, 'SESSION_')) {
            $resourceText = 'Session Control';
        }

        // Redact raw IPs inside description for non-administrators
        $summary = (string) $r['description'];
        if (!$isAdmin) {
            $summary = preg_replace('/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/', '***.***.***', $summary) ?? $summary;
        }

        $items[] = [
            'log_id'        => (int) $r['log_id'],
            'timestamp'     => format_datetime((string) $r['created_at']),
            'timestamp_rel' => format_relative_time((string) $r['created_at']),
            'actor'         => mask_actor_for_role($r['username_snapshot'] ? (string) $r['username_snapshot'] : null, $r['user_id'] !== null ? (int) $r['user_id'] : null, $user),
            'action'        => $act,
            'resource'      => $resourceText,
            'resource_url'  => $canLinkDoc ? app_url('documents/view.php?id=' . $docId) : null,
            'result'        => $resultLabel,
            'severity'      => (string) $r['severity'],
            'ip_masked'     => mask_ip_address((string) $r['ip_address'], (string) $user['role']),
            'summary'       => mb_strimwidth($summary, 0, 120, '…'),
        ];
    }

    return [
        'filter' => $filter,
        'items'  => $items,
    ];
}

/**
 * Queries, searches, sorts, and paginates the user's authorized documents table server-side.
 *
 * @param array{q?: string, classification?: string, integrity?: string, sort?: string, dir?: string, page?: int, per_page?: int} $query
 * @return array<string, mixed>
 */
function dashboard_fetch_documents(PDO $pdo, array $user, array $query = [], ?array $authorizedDocs = null): array
{
    $docs = $authorizedDocs ?? dashboard_fetch_authorized_docs($pdo, $user);

    $search = strtolower(trim((string) ($query['q'] ?? '')));
    $cls    = (string) ($query['classification'] ?? '');
    $intSt  = (string) ($query['integrity'] ?? '');
    $sort   = (string) ($query['sort'] ?? 'updated_at');
    $dir    = strtolower((string) ($query['dir'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';
    $page   = max(1, (int) ($query['page'] ?? 1));
    $perPage = max(5, min(20, (int) ($query['per_page'] ?? 6)));

    if (!in_array($cls, CLASSIFICATIONS, true)) {
        $cls = '';
    }
    if (!in_array($intSt, ['Verified', 'Compromised', 'Unverified'], true)) {
        $intSt = '';
    }
    $allowedSorts = ['title', 'classification', 'owner_name', 'updated_at', 'last_verified_at', 'integrity_status'];
    if (!in_array($sort, $allowedSorts, true)) {
        $sort = 'updated_at';
    }

    $filtered = array_values(array_filter($docs, static function (array $d) use ($search, $cls, $intSt): bool {
        if ($cls !== '' && $d['classification'] !== $cls) {
            return false;
        }
        if ($intSt !== '' && $d['integrity_status'] !== $intSt) {
            return false;
        }
        if ($search !== '') {
            $haystack = strtolower(
                $d['title'] . ' ' . $d['document_code'] . ' ' . $d['owner_name'] . ' ' . $d['department_code'] . ' ' . $d['category']
            );
            if (!str_contains($haystack, $search)) {
                return false;
            }
        }
        return true;
    }));

    $tierOrder = ['Public' => 1, 'Internal' => 2, 'Confidential' => 3, 'Restricted' => 4];
    usort($filtered, static function (array $a, array $b) use ($sort, $dir, $tierOrder): int {
        if ($sort === 'classification') {
            $cmp = ($tierOrder[$a['classification']] ?? 0) <=> ($tierOrder[$b['classification']] ?? 0);
        } elseif ($sort === 'updated_at' || $sort === 'last_verified_at') {
            $ta = $a[$sort] ? strtotime((string) $a[$sort]) : 0;
            $tb = $b[$sort] ? strtotime((string) $b[$sort]) : 0;
            $cmp = $ta <=> $tb;
        } else {
            $cmp = strcasecmp((string) ($a[$sort] ?? ''), (string) ($b[$sort] ?? ''));
        }
        return $dir === 'asc' ? $cmp : -$cmp;
    });

    $total      = count($filtered);
    $totalPages = max(1, (int) ceil($total / $perPage));
    $page       = min($page, $totalPages);
    $offset     = ($page - 1) * $perPage;
    $slice      = array_slice($filtered, $offset, $perPage);

    $items = [];
    foreach ($slice as $doc) {
        $items[] = [
            'document_id'           => (int) $doc['document_id'],
            'document_code'         => (string) $doc['document_code'],
            'title'                 => (string) $doc['title'],
            'category'              => (string) $doc['category'],
            'department_code'       => (string) $doc['department_code'],
            'classification'        => (string) $doc['classification'],
            'owner_name'            => (string) $doc['owner_name'],
            'current_version_label' => (string) $doc['current_version_label'],
            'updated_at'            => format_datetime((string) $doc['updated_at']),
            'updated_rel'           => format_relative_time((string) $doc['updated_at']),
            'last_verified_at'      => format_datetime($doc['last_verified_at'] ? (string) $doc['last_verified_at'] : null),
            'last_verified_rel'     => format_relative_time($doc['last_verified_at'] ? (string) $doc['last_verified_at'] : null),
            'integrity_status'      => (string) $doc['integrity_status'],
            'can_download'          => (bool) $doc['can_download'],
            'requires_confirm'      => ($doc['classification'] === 'Restricted'),
            'view_url'              => app_url('documents/view.php?id=' . (int) $doc['document_id']),
            'download_url'          => app_url('documents/download.php?doc_id=' . (int) $doc['document_id']),
        ];
    }

    return [
        'items'       => $items,
        'total'       => $total,
        'page'        => $page,
        'per_page'    => $perPage,
        'total_pages' => $totalPages,
        'sort'        => $sort,
        'dir'         => $dir,
        'q'           => (string) ($query['q'] ?? ''),
    ];
}

/**
 * Fetches Account Security summary, individual cookie security flags, MFA state,
 * server-synced session countdown, and active revocable sessions.
 *
 * @return array<string, mixed>
 */
function dashboard_fetch_account_security(PDO $pdo, array $user): array
{
    $uid = (int) $user['user_id'];
    $lastActivity = isset($_SESSION['last_activity']) ? (int) $_SESSION['last_activity'] : time();
    $remaining = max(0, SESSION_TIMEOUT_SECONDS - (time() - $lastActivity));

    // Fetch last login User-Agent for device display
    $uaStmt = $pdo->prepare(
        'SELECT user_agent, ip_address, attempted_at
         FROM login_attempts
         WHERE user_id = :uid AND was_successful = 1
         ORDER BY attempt_id DESC
         LIMIT 1'
    );
    $uaStmt->execute([':uid' => $uid]);
    $lastLoginRow = $uaStmt->fetch();
    $device = parse_user_agent_device($lastLoginRow ? (string) $lastLoginRow['user_agent'] : get_user_agent());

    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $params  = session_get_cookie_params();

    return [
        'full_name'      => (string) $user['full_name'],
        'username'       => (string) $user['username'],
        'employee_code'  => (string) $user['employee_code'],
        'role'           => (string) $user['role'],
        'department'     => (string) $user['department_name'] . ' (' . (string) $user['department_code'] . ')',
        'last_login_at'  => format_datetime($user['last_login_at'] ? (string) $user['last_login_at'] : ($lastLoginRow['attempted_at'] ?? null)),
        'last_login_rel' => format_relative_time($user['last_login_at'] ? (string) $user['last_login_at'] : ($lastLoginRow['attempted_at'] ?? null)),
        'last_login_ip'  => mask_ip_address($user['last_login_ip'] ?: ($lastLoginRow['ip_address'] ?? ''), (string) $user['role'], true),
        'device_label'   => $device['device_label'],
        'mfa_enabled'    => (int) ($user['mfa_enabled'] ?? 0) === 1,
        'mfa_method'     => (string) ($user['mfa_method'] ?? 'None'),
        'session'        => [
            'remaining_seconds' => $remaining,
            'timeout_seconds'   => SESSION_TIMEOUT_SECONDS,
            'expires_at'        => date('M d, Y h:i:s A', time() + $remaining),
        ],
        'cookies' => [
            [
                'name'   => 'HttpOnly',
                'active' => (bool) ($params['httponly'] ?? true),
                'label'  => 'HttpOnly',
                'detail' => 'Blocks client-side JavaScript cookie access',
            ],
            [
                'name'   => 'Secure',
                'active' => (bool) ($params['secure'] ?? $isHttps),
                'label'  => $isHttps ? 'Secure' : 'Secure (HTTPS)',
                'detail' => $isHttps ? 'Cookie transmitted over TLS only' : 'Local HTTP dev; TLS Secure flag auto-enables on HTTPS',
            ],
            [
                'name'   => 'SameSite=Strict',
                'active' => strcasecmp((string) ($params['samesite'] ?? 'Strict'), 'Strict') === 0,
                'label'  => 'SameSite=Strict',
                'detail' => 'Prevents cross-site cookie transmission',
            ],
        ],
        'active_sessions' => fetch_user_active_sessions($pdo, $uid, (string) $user['role']),
    ];
}

/**
 * Fetches Admin-only & Department-Head governance queues (pending access requests,
 * locked accounts, overdue/expiring document reviews, and retention policy compliance).
 *
 * @return array<string, mixed>
 */
function dashboard_fetch_governance(PDO $pdo, array $user): array
{
    $role   = (string) $user['role'];
    $deptId = (int) $user['department_id'];

    if (!in_array($role, ['System Administrator', 'Department Manager'], true)) {
        return ['enabled' => false];
    }

    $isAdmin = ($role === 'System Administrator');

    // 1. Pending Access Requests
    $arSql = 'SELECT ar.request_id, ar.document_id, ar.requester_user_id, ar.requested_download,
                     ar.justification, ar.created_at,
                     d.document_code, d.title AS doc_title, d.classification, dept.department_code,
                     u.full_name AS requester_name, u.username AS requester_username
              FROM access_requests ar
              INNER JOIN documents d ON d.document_id = ar.document_id
              INNER JOIN departments dept ON dept.department_id = d.department_id
              INNER JOIN users u ON u.user_id = ar.requester_user_id
              WHERE ar.status = "Pending"';
    $arParams = [];
    if (!$isAdmin) {
        $arSql .= ' AND d.department_id = :dept_id';
        $arParams[':dept_id'] = $deptId;
    }
    $arSql .= ' ORDER BY ar.created_at DESC LIMIT 10';
    $arStmt = $pdo->prepare($arSql);
    $arStmt->execute($arParams);
    $pendingRequests = [];
    foreach ($arStmt->fetchAll() as $r) {
        $pendingRequests[] = [
            'request_id'         => (int) $r['request_id'],
            'document_id'        => (int) $r['document_id'],
            'document_code'      => (string) $r['document_code'],
            'doc_title'          => (string) $r['doc_title'],
            'classification'     => (string) $r['classification'],
            'department_code'    => (string) $r['department_code'],
            'requester_display'  => $isAdmin
                ? ($r['requester_name'] . ' (@' . $r['requester_username'] . ')')
                : ($r['requester_name'] . ' (' . mask_actor_for_role((string) $r['requester_username'], (int) $r['requester_user_id'], $user) . ')'),
            'requested_download' => (int) $r['requested_download'] === 1,
            'justification'      => (string) $r['justification'],
            'created_rel'        => format_relative_time((string) $r['created_at']),
        ];
    }

    // 2. Locked Accounts (Admin: all; Department Manager: own department)
    $lockedAccounts = [];
    if ($isAdmin || $role === 'Department Manager') {
        $lkSql = 'SELECT u.user_id, u.username, u.full_name, u.role, u.failed_login_count,
                         u.locked_until, u.last_login_ip, d.department_code
                  FROM users u
                  INNER JOIN departments d ON d.department_id = u.department_id
                  WHERE u.account_status = "Locked"';
        $lkParams = [];
        if (!$isAdmin) {
            $lkSql .= ' AND u.department_id = :dept_id';
            $lkParams[':dept_id'] = $deptId;
        }
        $lkSql .= ' ORDER BY u.locked_until DESC, u.user_id ASC';
        $lkStmt = $pdo->prepare($lkSql);
        $lkStmt->execute($lkParams);
        foreach ($lkStmt->fetchAll() as $lu) {
            $lockedAccounts[] = [
                'user_id'         => (int) $lu['user_id'],
                'username'        => (string) $lu['username'],
                'full_name'       => (string) $lu['full_name'],
                'role'            => (string) $lu['role'],
                'department_code' => (string) $lu['department_code'],
                'failed_attempts' => (int) $lu['failed_login_count'],
                'locked_until'    => $lu['locked_until'] ? format_datetime((string) $lu['locked_until']) : 'Manual Admin Lock',
                'ip_masked'       => mask_ip_address((string) ($lu['last_login_ip'] ?? ''), $role, true),
            ];
        }
    }

    // 3. Expiring / Overdue-Review Documents (+ expiring ACL grants for Admin)
    $revSql = 'SELECT d.document_id, d.document_code, d.title, d.classification, d.review_due_at,
                      dept.department_code, owner.full_name AS owner_name
               FROM documents d
               INNER JOIN departments dept ON dept.department_id = d.department_id
               INNER JOIN users owner ON owner.user_id = d.owner_user_id
               WHERE d.is_soft_deleted = 0
                 AND d.status = "Active"
                 AND d.review_due_at IS NOT NULL
                 AND d.review_due_at <= DATE_ADD(NOW(), INTERVAL 14 DAY)';
    $revParams = [];
    if (!$isAdmin) {
        $revSql .= ' AND d.department_id = :dept_id';
        $revParams[':dept_id'] = $deptId;
    }
    $revSql .= ' ORDER BY d.review_due_at ASC LIMIT 8';
    $revStmt = $pdo->prepare($revSql);
    $revStmt->execute($revParams);
    $overdueDocs = [];
    $nowTs = time();
    foreach ($revStmt->fetchAll() as $rd) {
        $dueTs = strtotime((string) $rd['review_due_at']) ?: $nowTs;
        $isOverdue = $dueTs < $nowTs;
        $overdueDocs[] = [
            'document_id'     => (int) $rd['document_id'],
            'document_code'   => (string) $rd['document_code'],
            'title'           => (string) $rd['title'],
            'classification'  => (string) $rd['classification'],
            'department_code' => (string) $rd['department_code'],
            'owner_name'      => (string) $rd['owner_name'],
            'due_at'          => format_datetime((string) $rd['review_due_at']),
            'due_rel'         => format_relative_time((string) $rd['review_due_at']),
            'is_overdue'      => $isOverdue,
            'view_url'        => app_url('documents/view.php?id=' . (int) $rd['document_id']),
        ];
    }

    // 4. Retention Policy Status (Admin only)
    $retentionSummary = [];
    if ($isAdmin) {
        $retRows = $pdo->query(
            'SELECT rp.policy_code, rp.classification, rp.retention_years, rp.review_cadence_days,
                    rp.compliance_status,
                    COUNT(d.document_id) AS doc_count,
                    SUM(d.legal_hold = 1) AS legal_hold_count,
                    SUM(d.review_due_at IS NOT NULL AND d.review_due_at < NOW()) AS overdue_count
             FROM retention_policies rp
             LEFT JOIN documents d ON d.classification = rp.classification AND d.is_soft_deleted = 0
             GROUP BY rp.policy_id
             ORDER BY FIELD(rp.classification, "Public", "Internal", "Confidential", "Restricted")'
        )->fetchAll();

        foreach ($retRows as $rr) {
            $overdue = (int) ($rr['overdue_count'] ?? 0);
            $legalHold = (int) ($rr['legal_hold_count'] ?? 0);
            $status = $overdue > 0 ? 'Review Required' : ($legalHold > 0 ? 'Legal Hold Active' : (string) $rr['compliance_status']);
            $retentionSummary[] = [
                'policy_code'      => (string) $rr['policy_code'],
                'classification'   => (string) $rr['classification'],
                'retention_years'  => (int) $rr['retention_years'],
                'cadence_days'     => (int) $rr['review_cadence_days'],
                'doc_count'        => (int) $rr['doc_count'],
                'legal_hold_count' => $legalHold,
                'overdue_count'    => $overdue,
                'status'           => $status,
            ];
        }
    }

    return [
        'enabled'                 => true,
        'is_admin'                => $isAdmin,
        'is_dept_head'            => ($role === 'Department Manager'),
        'pending_access_requests' => $pendingRequests,
        'locked_accounts'         => $lockedAccounts,
        'overdue_reviews'         => $overdueDocs,
        'retention_policies'      => $retentionSummary,
    ];
}
