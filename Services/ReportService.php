<?php
/**
 * SecureDocs - Audit Trail, Security Monitoring & CSV Reporting Service
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Builds the WHERE SQL fragment and bound parameters for audit log investigation queries.
 *
 * @param array{
 *     preset: string,
 *     user_id: int,
 *     action_type: string,
 *     severity: string,
 *     date_from: string,
 *     date_to: string,
 *     q: string
 * } $filters
 * @return array{whereSql: string, params: array<string, mixed>}
 */
function build_audit_filter_clause(array $filters): array
{
    $where = [];
    $params = [];

    if ($filters['preset'] === 'unauthorized') {
        $where[] = "al.action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 'DOC_UPLOAD_REJECTED')";
    } elseif ($filters['preset'] === 'integrity') {
        $where[] = "al.action_type IN ('INTEGRITY_TAMPER_DETECTED', 'INTEGRITY_CHECK_PASS')";
    } elseif ($filters['preset'] === 'auth') {
        $where[] = "al.action_type IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED', 'LOGOUT', 'SESSION_TIMEOUT', 'PASSWORD_CHANGE')";
    } elseif ($filters['preset'] === 'documents') {
        $where[] = "al.action_type IN ('DOC_UPLOAD', 'DOC_VIEW', 'DOC_DOWNLOAD', 'DOC_UPDATE', 'DOC_VERSION_UPLOAD', 'DOC_ARCHIVE', 'DOC_RESTORE', 'DOC_DELETE')";
    }

    if ($filters['user_id'] > 0) {
        $where[] = 'al.user_id = :uid';
        $params[':uid'] = $filters['user_id'];
    }
    if ($filters['action_type'] !== '') {
        $where[] = 'al.action_type = :action';
        $params[':action'] = $filters['action_type'];
    }
    if ($filters['severity'] !== '') {
        $where[] = 'al.severity = :severity';
        $params[':severity'] = $filters['severity'];
    }
    if ($filters['date_from'] !== '') {
        $where[] = 'al.created_at >= :date_from';
        $params[':date_from'] = $filters['date_from'] . ' 00:00:00';
    }
    if ($filters['date_to'] !== '') {
        $where[] = 'al.created_at <= :date_to';
        $params[':date_to'] = $filters['date_to'] . ' 23:59:59';
    }
    if ($filters['q'] !== '') {
        $where[] = '(al.description LIKE :q OR al.username_snapshot LIKE :q2 OR al.ip_address LIKE :q3)';
        $like = '%' . $filters['q'] . '%';
        $params[':q']  = $like;
        $params[':q2'] = $like;
        $params[':q3'] = $like;
    }

    return [
        'whereSql' => !empty($where) ? 'WHERE ' . implode(' AND ', $where) : '',
        'params'   => $params,
    ];
}

/**
 * Fetches summary KPIs across the immutable audit_logs table.
 *
 * @return array<string, mixed>
 */
function fetch_audit_kpis(PDO $pdo, bool $excludeAuthTracking = false): array
{
    $authExcludeSql = $excludeAuthTracking
        ? " WHERE action_type NOT IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED')"
        : '';
    return $pdo->query(
        "SELECT
            COUNT(*) AS total_events,
            SUM(action_type IN ('UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT')) AS unauth_count,
            SUM(action_type = 'INTEGRITY_TAMPER_DETECTED') AS tamper_count,
            SUM(action_type = 'ACCOUNT_LOCKED') AS lockout_count,
            SUM(severity = 'CRITICAL') AS critical_count
         FROM audit_logs{$authExcludeSql}"
    )->fetch() ?: [];
}

/**
 * Streams a formula-injection-safe CSV export of audit logs within the selected window.
 */
function stream_audit_csv_export(PDO $pdo, string $dateFrom, string $dateTo, string $severity, bool $excludeAuthTracking = false): never
{
    $params = [
        ':from' => $dateFrom . ' 00:00:00',
        ':to'   => $dateTo . ' 23:59:59',
    ];
    $sevSql = '';
    if ($severity !== '') {
        $sevSql = ' AND al.severity = :sev';
        $params[':sev'] = $severity;
    }
    $authSql = $excludeAuthTracking
        ? " AND al.action_type NOT IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED')"
        : '';

    $expStmt = $pdo->prepare(
        "SELECT al.log_id, al.created_at, al.username_snapshot, al.action_type,
                COALESCE(d.document_code, '') AS document_code,
                al.severity, al.ip_address, al.description
         FROM audit_logs al
         LEFT JOIN documents d ON d.document_id = al.target_document_id
         WHERE al.created_at BETWEEN :from AND :to $sevSql $authSql
         ORDER BY al.log_id DESC"
    );
    $expStmt->execute($params);
    $rows = $expStmt->fetchAll();

    audit_log(
        $pdo,
        'REPORT_EXPORTED',
        sprintf('Exported CSV Security Incident Report (%s to %s, %d rows).', $dateFrom, $dateTo, count($rows)),
        'INFO'
    );

    while (ob_get_level() > 0) {
        ob_end_clean();
    }

    $filename = 'securedocs_security_report_' . $dateFrom . '_to_' . $dateTo . '.csv';
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, no-cache, must-revalidate');

    $out = fopen('php://output', 'wb');
    if ($out !== false) {
        fwrite($out, "\xEF\xBB\xBF");
        fputcsv($out, ['Log ID', 'Timestamp', 'Actor Username', 'Action Type', 'Document Code', 'Severity', 'IP Address', 'Description']);
        foreach ($rows as $row) {
            fputcsv($out, [
                csv_safe_cell($row['log_id']),
                csv_safe_cell($row['created_at']),
                csv_safe_cell($row['username_snapshot'] ?: 'anonymous'),
                csv_safe_cell($row['action_type']),
                csv_safe_cell($row['document_code']),
                csv_safe_cell($row['severity']),
                csv_safe_cell($row['ip_address']),
                csv_safe_cell($row['description']),
            ]);
        }
        fclose($out);
    }
    exit;
}
