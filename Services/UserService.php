<?php
/**
 * SecureDocs - User Account, Role & Password Management Service
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Fetches all user accounts joined with department metadata for System Administrators.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_all_users_with_departments(PDO $pdo): array
{
    return $pdo->query(
        'SELECT u.*, d.department_code, d.department_name
         FROM users u
         INNER JOIN departments d ON d.department_id = u.department_id
         ORDER BY (u.account_status = "Locked") DESC, u.user_id ASC'
    )->fetchAll();
}

/**
 * Fetches active Restricted/cross-department document permissions assigned to a user.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_user_assigned_permissions(PDO $pdo, int $userId): array
{
    $stmt = $pdo->prepare(
        'SELECT d.document_id, d.document_code, d.title, d.category, d.classification,
                dept.department_code, dp.can_view, dp.can_download, dp.expires_at,
                g.full_name AS granted_by_name
         FROM document_permissions dp
         INNER JOIN documents d ON d.document_id = dp.document_id
         INNER JOIN departments dept ON dept.department_id = d.department_id
         INNER JOIN users g ON g.user_id = dp.granted_by
         WHERE dp.user_id = :uid
           AND d.is_soft_deleted = 0
         ORDER BY dp.created_at DESC'
    );
    $stmt->execute([':uid' => $userId]);
    return $stmt->fetchAll();
}

/**
 * Validates current password, confirmation match, and password strength without applying the change.
 *
 * @return array{ok: bool, errors: string[]}
 */
function validate_own_password_change(
    PDO $pdo,
    array $currentUser,
    string $currentPw,
    string $newPw,
    string $confirmPw
): array {
    $errors = [];

    $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE user_id = :uid LIMIT 1');
    $stmt->execute([':uid' => (int) $currentUser['user_id']]);
    $storedHash = (string) $stmt->fetchColumn();

    if ($currentPw === '' || !password_verify($currentPw, $storedHash)) {
        $errors[] = 'Your current password is incorrect.';
        audit_log(
            $pdo,
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf('User %s failed current-password verification during password change.', $currentUser['username']),
            'WARNING',
            null,
            (int) $currentUser['user_id'],
            (string) $currentUser['username']
        );
    }

    if ($newPw !== $confirmPw) {
        $errors[] = 'New password and confirmation do not match.';
    }

    if ($currentPw !== '' && hash_equals($currentPw, $newPw)) {
        $errors[] = 'New password must be different from your current password.';
    }

    $errors = array_merge($errors, validate_password_strength($newPw, (string) $currentUser['username']));

    return ['ok' => empty($errors), 'errors' => $errors];
}

/**
 * Verifies a user's 4-digit MFA setup code with rate limiting for step-up authorization.
 *
 * @return array{ok: bool, error?: string}
 */
function verify_user_mfa_stepup(PDO $pdo, int $userId, string $mfaCode, string $auditContext = 'sensitive action'): array
{
    $rate = rate_limit_check($pdo, 'profile_mfa:' . $userId, 5, 300);
    if (!$rate['allowed']) {
        return ['ok' => false, 'error' => 'Too many failed MFA verification attempts. Please wait a few minutes.'];
    }

    $code = trim($mfaCode);
    if (!preg_match('/^[0-9]{4}$/', $code)) {
        return ['ok' => false, 'error' => 'Please enter your 4-digit MFA setup code.'];
    }

    $hashStmt = $pdo->prepare('SELECT mfa_code_hash FROM users WHERE user_id = :uid LIMIT 1');
    $hashStmt->execute([':uid' => $userId]);
    $mfaHash = (string) ($hashStmt->fetchColumn() ?: '');
    if ($mfaHash === '' || !password_verify($code, $mfaHash)) {
        audit_log($pdo, 'USER_UPDATED', sprintf('Failed 4-digit MFA verification for %s.', $auditContext), 'WARNING');
        return ['ok' => false, 'error' => 'Invalid 4-digit MFA setup code.'];
    }

    return ['ok' => true];
}

/**
 * Changes the authenticated user's own password after verifying their current password.
 *
 * @return array{ok: bool, errors: string[]}
 */
function change_own_password(
    PDO $pdo,
    array $currentUser,
    string $currentPw,
    string $newPw,
    string $confirmPw
): array {
    $validation = validate_own_password_change($pdo, $currentUser, $currentPw, $newPw, $confirmPw);
    if (!$validation['ok']) {
        return $validation;
    }

    $newHash = hash_user_password($newPw);
    $upd = $pdo->prepare(
        'UPDATE users
         SET password_hash = :hash,
             must_change_password = 0,
             password_changed_at = NOW()
         WHERE user_id = :uid'
    );
    $upd->execute([
        ':hash' => $newHash,
        ':uid'  => (int) $currentUser['user_id'],
    ]);

    session_regenerate_id(true);
    csrf_rotate();

    audit_log(
        $pdo,
        'PASSWORD_CHANGE',
        sprintf('User %s successfully changed their account password.', $currentUser['username']),
        'INFO',
        null,
        (int) $currentUser['user_id'],
        (string) $currentUser['username']
    );

    return ['ok' => true, 'errors' => []];
}
