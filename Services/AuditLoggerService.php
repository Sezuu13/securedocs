<?php
/**
 * SecureDocs - Immutable Security Audit & Login Attempt Logging Service
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Resolves the client IP address safely without trusting spoofable X-Forwarded-For headers
 * in local standalone Apache/XAMPP deployments.
 */
function get_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    if ($ip === '::1') {
        return '127.0.0.1';
    }
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/**
 * Returns a truncated User-Agent string suitable for audit records.
 */
function get_user_agent(): string
{
    $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown');
    $ua = preg_replace('/[\x00-\x1F\x7F]/', ' ', $ua) ?? 'Unknown';
    return mb_substr(trim($ua), 0, 250);
}

/**
 * Inserts an immutable event into the audit_logs table.
 */
function audit_log(
    PDO $pdo,
    string $actionType,
    string $description,
    string $severity = 'INFO',
    ?int $targetDocumentId = null,
    ?int $userId = null,
    ?string $usernameSnapshot = null,
    ?int $targetUserId = null
): void {
    $severity = in_array($severity, TABLE_AUDIT_SEVERITIES, true) ? $severity : 'INFO';

    if ($userId === null && isset($_SESSION['user_id'])) {
        $userId = (int) $_SESSION['user_id'];
    }
    if ($usernameSnapshot === null && isset($_SESSION['username'])) {
        $usernameSnapshot = (string) $_SESSION['username'];
    }

    try {
        $stmt = $pdo->prepare(
            'INSERT INTO audit_logs (
                user_id, username_snapshot, action_type, target_document_id,
                target_user_id, description, ip_address, user_agent, severity
            ) VALUES (
                :user_id, :username_snapshot, :action_type, :target_document_id,
                :target_user_id, :description, :ip_address, :user_agent, :severity
            )'
        );
        $stmt->execute([
            ':user_id'            => $userId,
            ':username_snapshot'  => $usernameSnapshot !== null ? mb_substr($usernameSnapshot, 0, 100) : null,
            ':action_type'        => $actionType,
            ':target_document_id' => $targetDocumentId,
            ':target_user_id'     => $targetUserId,
            ':description'        => $description,
            ':ip_address'         => get_client_ip(),
            ':user_agent'         => get_user_agent(),
            ':severity'           => $severity,
        ]);
    } catch (PDOException $e) {
        error_log('[SecureDocs Audit Log Error] ' . $e->getMessage() . ' | Action: ' . $actionType);
    }
}

/**
 * Records an authentication attempt in login_attempts (never logs passwords).
 */
function record_login_attempt(
    PDO $pdo,
    string $username,
    bool $wasSuccessful,
    ?int $userId = null,
    ?string $failureReason = null
): void {
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO login_attempts (
                username, user_id, ip_address, user_agent, was_successful, failure_reason
            ) VALUES (
                :username, :user_id, :ip_address, :user_agent, :was_successful, :failure_reason
            )'
        );
        $stmt->execute([
            ':username'       => mb_substr(trim($username), 0, 100),
            ':user_id'        => $userId,
            ':ip_address'     => get_client_ip(),
            ':user_agent'     => get_user_agent(),
            ':was_successful' => $wasSuccessful ? 1 : 0,
            ':failure_reason' => $failureReason !== null ? mb_substr($failureReason, 0, 120) : null,
        ]);
    } catch (PDOException $e) {
        error_log('[SecureDocs Login Attempt Error] ' . $e->getMessage());
    }
}
