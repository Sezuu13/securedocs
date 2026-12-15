<?php
/**
 * SecureDocs - Centralized RBAC & 4-Tier Document Classification Authorization Matrix
 *
 * Governs capabilities across all 5 organizational roles:
 * - System Administrator
 * - Department Manager
 * - Document Officer
 * - Employee
 * - Auditor
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Checks whether a user has an active (non-expired) explicit ACL entry for a document.
 */
function has_explicit_doc_permission(PDO $pdo, int $documentId, int $userId, bool $requireDownload = false): bool
{
    $sql = 'SELECT can_view, can_download
            FROM document_permissions
            WHERE document_id = :doc_id
              AND user_id = :user_id
              AND (expires_at IS NULL OR expires_at > NOW())
            LIMIT 1';
    $stmt = $pdo->prepare($sql);
    $stmt->execute([
        ':doc_id'  => $documentId,
        ':user_id' => $userId,
    ]);
    $row = $stmt->fetch();
    if (!$row) {
        return false;
    }

    return $requireDownload ? ((int) $row['can_download'] === 1) : ((int) $row['can_view'] === 1);
}

/**
 * Determines whether the user may view a document's detail page/metadata.
 *
 * @param array<string, mixed> $doc
 * @param array<string, mixed> $user
 */
function can_view_document(PDO $pdo, array $doc, array $user): bool
{
    $role      = (string) $user['role'];
    $userId    = (int) $user['user_id'];
    $userDept  = (int) $user['department_id'];
    $docDept   = (int) $doc['department_id'];
    $docId     = (int) $doc['document_id'];
    $class     = (string) $doc['classification'];
    $isDeleted = (int) ($doc['is_soft_deleted'] ?? 0) === 1 || ($doc['status'] ?? '') === 'Deleted';

    if ($isDeleted && !in_array($role, ['System Administrator', 'Auditor'], true)) {
        return false;
    }

    if (in_array($role, ['System Administrator', 'Document Officer', 'Auditor'], true)) {
        return true;
    }

    return match ($class) {
        'Public'   => true,
        'Internal' => ($userDept === $docDept) || has_explicit_doc_permission($pdo, $docId, $userId, false),
        'Confidential' => (
            ($role === 'Department Manager' && $userDept === $docDept)
            || ($role === 'Document Officer' && ($userDept === $docDept || (int) $doc['owner_user_id'] === $userId || (int) $doc['uploaded_by'] === $userId))
            || has_explicit_doc_permission($pdo, $docId, $userId, false)
        ),
        'Restricted' => (
            ($role === 'Department Manager' && $userDept === $docDept)
            || has_explicit_doc_permission($pdo, $docId, $userId, false)
        ),
        default => false,
    };
}

/**
 * Determines whether the user may download the physical file of a document.
 * Stricter than metadata view: Auditors cannot download non-Public files.
 *
 * @param array<string, mixed> $doc
 * @param array<string, mixed> $user
 */
function can_download_document(PDO $pdo, array $doc, array $user): bool
{
    $role      = (string) $user['role'];
    $userId    = (int) $user['user_id'];
    $userDept  = (int) $user['department_id'];
    $docDept   = (int) $doc['department_id'];
    $docId     = (int) $doc['document_id'];
    $class     = (string) $doc['classification'];
    $isDeleted = (int) ($doc['is_soft_deleted'] ?? 0) === 1 || ($doc['status'] ?? '') === 'Deleted';

    if ($isDeleted) {
        return false;
    }

    if (in_array($role, ['System Administrator', 'Document Officer'], true)) {
        return true;
    }

    if ($role === 'Auditor') {
        return $class === 'Public';
    }

    return match ($class) {
        'Public'   => true,
        'Internal' => ($userDept === $docDept) || has_explicit_doc_permission($pdo, $docId, $userId, true),
        'Confidential' => (
            ($role === 'Department Manager' && $userDept === $docDept)
            || ($role === 'Document Officer' && ($userDept === $docDept || (int) $doc['owner_user_id'] === $userId || (int) $doc['uploaded_by'] === $userId))
            || has_explicit_doc_permission($pdo, $docId, $userId, true)
        ),
        'Restricted' => (
            ($role === 'Department Manager' && $userDept === $docDept)
            || has_explicit_doc_permission($pdo, $docId, $userId, true)
        ),
        default => false,
    };
}

/**
 * Returns classifications the given user role is permitted to assign on upload.
 *
 * @return string[]
 */
function allowed_upload_classifications(array $user): array
{
    return match ($user['role']) {
        'Document Officer', 'Employee' => CLASSIFICATIONS,
        default                        => [],
    };
}

/**
 * Checks whether the user is permitted to upload new documents.
 */
function can_upload_document(array $user): bool
{
    return !empty(allowed_upload_classifications($user));
}

/**
 * Checks whether the user may upload a document into a department with a classification.
 */
function can_upload_with_scope(array $user, string $classification, int $departmentId): bool
{
    $role = (string) $user['role'];
    if (!can_upload_document($user)) {
        return false;
    }
    if (!in_array($classification, allowed_upload_classifications($user), true)) {
        return false;
    }
    if ($role === 'Document Officer') {
        return true;
    }
    return $departmentId === (int) $user['department_id'];
}

/**
 * Checks whether the user may edit a document's metadata.
 */
function can_edit_document(array $doc, array $user): bool
{
    $role = (string) $user['role'];
    if ($role === 'System Administrator') {
        return false;
    }
    if ((int) ($doc['is_soft_deleted'] ?? 0) === 1 || ($doc['status'] ?? '') === 'Deleted') {
        return false;
    }
    if (in_array($role, ['Document Officer', 'Auditor'], true)) {
        return true;
    }
    if ($role === 'Department Manager') {
        return (int) $doc['department_id'] === (int) $user['department_id'];
    }
    return $role === 'Employee'
        && (int) $doc['uploaded_by'] === (int) $user['user_id']
        && (int) $doc['department_id'] === (int) $user['department_id']
        && in_array($doc['classification'], ['Public', 'Internal'], true);
}

/**
 * Checks whether the user may archive or restore a document.
 */
function can_archive_document(array $doc, array $user): bool
{
    $role = (string) $user['role'];
    if ($role === 'System Administrator') {
        return false;
    }
    if ((int) ($doc['is_soft_deleted'] ?? 0) === 1 || ($doc['status'] ?? '') === 'Deleted') {
        return false;
    }
    if (in_array($role, ['Document Officer', 'Auditor'], true)) {
        return true;
    }
    if ($role === 'Department Manager') {
        return (int) $doc['department_id'] === (int) $user['department_id'];
    }
    return false;
}

/**
 * Checks whether the user may delete (soft-delete) a document.
 */
function can_delete_document(array $doc, array $user): bool
{
    $role = (string) $user['role'];
    if (in_array($role, ['System Administrator', 'Auditor'], true)) {
        return false;
    }
    if ((int) ($doc['is_soft_deleted'] ?? 0) === 1 || ($doc['status'] ?? '') === 'Deleted') {
        return false;
    }
    if ($role === 'Document Officer') {
        return true;
    }
    if ($role === 'Department Manager') {
        return (int) $doc['department_id'] === (int) $user['department_id'];
    }
    if ($role === 'Employee') {
        return (int) $doc['department_id'] === (int) $user['department_id']
            && (int) $doc['uploaded_by'] === (int) $user['user_id']
            && in_array($doc['classification'], ['Public', 'Internal'], true);
    }
    return false;
}

/**
 * Checks whether the user may upload a new version for a document.
 */
function can_upload_version(PDO $pdo, array $doc, array $user): bool
{
    $role = (string) $user['role'];
    if (in_array($role, ['System Administrator', 'Auditor'], true)) {
        return false;
    }
    if ((int) ($doc['is_soft_deleted'] ?? 0) === 1 || ($doc['status'] ?? '') === 'Deleted') {
        return false;
    }
    if ($role === 'Document Officer') {
        return true;
    }
    if ($role === 'Department Manager') {
        return (int) $doc['department_id'] === (int) $user['department_id'];
    }
    return false;
}

/**
 * Checks whether the user may manage Restricted explicit user permissions for a document.
 */
function can_manage_permissions(array $doc, array $user): bool
{
    $role = (string) $user['role'];
    if ($role === 'System Administrator') {
        return true;
    }
    return $role === 'Department Manager' && (int) $doc['department_id'] === (int) $user['department_id'];
}

/**
 * Checks whether the user may execute SHA-256 integrity verification on a document.
 */
function can_verify_integrity(PDO $pdo, array $doc, array $user): bool
{
    if (in_array($user['role'], ['System Administrator', 'Document Officer', 'Auditor'], true)) {
        return true;
    }
    return can_view_document($pdo, $doc, $user);
}

/**
 * Checks whether the user can access full Security Monitoring & Audit Logs.
 */
function can_view_audit_logs(array $user): bool
{
    return in_array($user['role'], ['System Administrator', 'Auditor'], true);
}

/**
 * Checks whether the user can manage user accounts.
 */
function can_manage_users(array $user): bool
{
    return $user['role'] === 'System Administrator';
}

/**
 * Checks whether the user can view department-scoped document activity.
 */
function can_view_dept_activity(array $user): bool
{
    return in_array($user['role'], ['System Administrator', 'Department Manager', 'Auditor'], true);
}

/**
 * Checks whether the user can access and download compliance/audit reports.
 */
function can_download_reports(array $user): bool
{
    return in_array($user['role'], ['System Administrator', 'Document Officer', 'Auditor'], true);
}

/**
 * Checks whether the user can view/manage login attempts and account lockouts.
 * System Administrators have system-wide access; Department Managers are scoped to their department.
 */
function can_track_login_attempts(array $user): bool
{
    return in_array($user['role'], ['System Administrator', 'Department Manager'], true);
}
