<?php
/**
 * SecureDocs - Table Display, Pagination, Filter Presets & Cell Formatting Settings
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

// Pagination and table row limits
define('TABLE_AUDIT_PER_PAGE', 25);
define('TABLE_DASHBOARD_LOGS_LIMIT', 7);
define('TABLE_DASHBOARD_DOCS_LIMIT', 6);
define('TABLE_DEPT_ACTIVITY_LIMIT', 100);
define('TABLE_REPORT_INCIDENTS_LIMIT', 50);
define('TABLE_FAILED_LOGINS_LIMIT', 12);

// Standardized filter options for audit & incident tables
define('TABLE_AUDIT_SEVERITIES', ['INFO', 'WARNING', 'CRITICAL']);

define('TABLE_AUDIT_ACTION_TYPES', [
    'LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED',
    'LOGOUT', 'SESSION_TIMEOUT', 'SESSION_REVOKED', 'PASSWORD_CHANGE',
    'PROFILE_PHOTO_UPDATED',
    'USER_CREATED', 'USER_UPDATED', 'USER_STATUS_CHANGED', 'ROLE_CHANGED',
    'DOC_UPLOAD', 'DOC_UPLOAD_REJECTED', 'DOC_VIEW', 'DOC_DOWNLOAD',
    'DOC_UPDATE', 'DOC_VERSION_UPLOAD', 'DOC_ARCHIVE', 'DOC_RESTORE', 'DOC_DELETE',
    'DOC_REVIEWED', 'DOCUMENT_QUARANTINED',
    'PERMISSION_GRANTED', 'PERMISSION_REVOKED',
    'ACCESS_REQUEST_SUBMITTED', 'ACCESS_REQUEST_APPROVED', 'ACCESS_REQUEST_DENIED',
    'INTEGRITY_CHECK_PASS', 'INTEGRITY_TAMPER_DETECTED',
    'INCIDENT_ACKNOWLEDGED', 'INCIDENT_ASSIGNED',
    'UNAUTHORIZED_ACCESS_ATTEMPT', 'UNAUTHORIZED_DOWNLOAD_ATTEMPT',
    'REPORT_EXPORTED',
]);

define('TABLE_AUDIT_PRESETS', [
    'all'          => 'All Events',
    'unauthorized' => 'Unauthorized & Rejected',
    'integrity'    => 'SHA-256 Integrity',
    'auth'         => 'Auth & Lockouts',
    'documents'    => 'Document Activity',
]);

/**
 * Returns document vault status filter options available to the current role.
 *
 * @return string[]
 */
function table_vault_allowed_statuses(string $role): array
{
    return in_array($role, ['System Administrator', 'Auditor'], true)
        ? ['Active', 'Archived', 'Deleted', 'All']
        : ['Active', 'Archived', 'All'];
}

/**
 * Prevents CSV / Spreadsheet formula injection when exporting reports.
 */
function csv_safe_cell(mixed $value): string
{
    $str = (string) ($value ?? '');
    if ($str !== '' && preg_match('/^[=+\-@\t\r]/', $str) === 1) {
        return "'" . $str;
    }
    return $str;
}

/**
 * Formats byte count into a human-readable table cell string.
 */
function format_bytes(int $bytes): string
{
    if ($bytes < 1024) {
        return $bytes . ' B';
    }
    if ($bytes < 1048576) {
        return number_format($bytes / 1024, 1) . ' KB';
    }
    return number_format($bytes / 1048576, 2) . ' MB';
}

/**
 * Formats a MySQL DATETIME string in standardized 24h UTC+8 format (e.g. "2026-12-14 20:14 UTC+8").
 */
function format_datetime(?string $dt): string
{
    if ($dt === null || $dt === '') {
        return '—';
    }
    $ts = strtotime($dt);
    if ($ts === false) {
        return $dt;
    }
    $offset = date('P', $ts); // e.g. +08:00
    $tzLabel = 'UTC' . preg_replace('/^([+-])0?(\d+):00$/', '$1$2', $offset);
    return date('Y-m-d H:i', $ts) . ' ' . $tzLabel;
}

/**
 * Renders a standardized timestamp span (monospace, nowrap).
 */
function format_timestamp_html(?string $dt): string
{
    if ($dt === null || $dt === '') {
        return '<span class="ts-mono text-muted">—</span>';
    }
    return '<span class="ts-mono">' . e(format_datetime($dt)) . '</span>';
}

/**
 * Returns CSS badge class for document classification.
 */
function classification_badge_class(string $classification): string
{
    return match ($classification) {
        'Public'       => 'badge-public',
        'Internal'     => 'badge-internal',
        'Confidential' => 'badge-confidential',
        'Restricted'   => 'badge-restricted',
        default        => 'badge-neutral',
    };
}

/**
 * Returns CSS badge class for SHA-256 integrity status.
 */
function integrity_badge_class(string $status): string
{
    return match ($status) {
        'Verified'    => 'badge-verified',
        'Compromised' => 'badge-compromised',
        default       => 'badge-neutral',
    };
}

/**
 * Returns CSS badge class for audit severity.
 */
function severity_badge_class(string $severity): string
{
    return match ($severity) {
        'INFO'     => 'badge-internal',
        'WARNING'  => 'badge-confidential',
        'CRITICAL' => 'badge-compromised',
        default    => 'badge-neutral',
    };
}

/**
 * Returns CSS badge class for account/document status.
 */
function status_badge_class(string $status): string
{
    return match ($status) {
        'Active'   => 'badge-public',
        'Archived' => 'badge-neutral',
        'Inactive' => 'badge-neutral',
        'Locked'   => 'badge-compromised',
        'Deleted'  => 'badge-restricted',
        default    => 'badge-neutral',
    };
}
