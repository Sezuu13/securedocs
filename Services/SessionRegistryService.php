<?php
/**
 * SecureDocs - Database-Backed Active Session Registry & Revocation Service
 *
 * Ties PHP session lifetimes to server-side `user_sessions` rows so users can view
 * active devices and remotely revoke sessions with real server enforcement.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Returns the SHA-256 hash of the active PHP session ID (never stores/exposes raw IDs).
 */
function current_session_token_hash(): string
{
    $sid = session_id();
    return $sid !== '' ? hash('sha256', $sid) : '';
}

/**
 * Registers or refreshes the authenticated session record on login.
 */
function register_user_session(PDO $pdo, int $userId): void
{
    $tokenHash = current_session_token_hash();
    if ($tokenHash === '') {
        return;
    }

    $device = parse_user_agent_device(get_user_agent());
    $ip     = get_client_ip();

    try {
        $stmt = $pdo->prepare(
            'INSERT INTO user_sessions (
                session_token_hash, user_id, device_label, browser_family,
                os_family, ip_address, is_revoked, created_at, last_seen_at, expires_at
             ) VALUES (
                :hash, :uid, :dev, :browser, :os, :ip, 0, NOW(), NOW(),
                DATE_ADD(NOW(), INTERVAL :ttl SECOND)
             ) ON DUPLICATE KEY UPDATE
                user_id = VALUES(user_id),
                device_label = VALUES(device_label),
                browser_family = VALUES(browser_family),
                os_family = VALUES(os_family),
                ip_address = VALUES(ip_address),
                is_revoked = 0,
                revoked_at = NULL,
                revoked_by = NULL,
                last_seen_at = NOW(),
                expires_at = DATE_ADD(NOW(), INTERVAL :ttl2 SECOND)'
        );
        $stmt->execute([
            ':hash'    => $tokenHash,
            ':uid'     => $userId,
            ':dev'     => $device['device_label'],
            ':browser' => $device['browser'],
            ':os'      => $device['os'],
            ':ip'      => $ip,
            ':ttl'     => SESSION_TIMEOUT_SECONDS,
            ':ttl2'    => SESSION_TIMEOUT_SECONDS,
        ]);
    } catch (PDOException $e) {
        error_log('[SecureDocs Session Registry Error] ' . $e->getMessage());
    }
}

/**
 * Validates that the current PHP session is not remotely revoked or expired in DB,
 * and updates `last_seen_at` / `expires_at` when `$updateActivity` is true.
 */
function touch_and_validate_user_session(PDO $pdo, int $userId, bool $updateActivity = true): bool
{
    $tokenHash = current_session_token_hash();
    if ($tokenHash === '') {
        return false;
    }

    try {
        $stmt = $pdo->prepare(
            'SELECT session_pk, is_revoked, UNIX_TIMESTAMP(expires_at) AS exp_ts
             FROM user_sessions
             WHERE session_token_hash = :hash AND user_id = :uid
             LIMIT 1'
        );
        $stmt->execute([':hash' => $tokenHash, ':uid' => $userId]);
        $row = $stmt->fetch();

        if (!$row) {
            register_user_session($pdo, $userId);
            return true;
        }

        if ((int) $row['is_revoked'] === 1 || (int) $row['exp_ts'] <= time()) {
            return false;
        }

        if ($updateActivity) {
            $upd = $pdo->prepare(
                'UPDATE user_sessions
                 SET last_seen_at = NOW(),
                     expires_at = DATE_ADD(NOW(), INTERVAL :ttl SECOND)
                 WHERE session_pk = :pk'
            );
            $upd->execute([
                ':ttl' => SESSION_TIMEOUT_SECONDS,
                ':pk'  => (int) $row['session_pk'],
            ]);
        }
        return true;
    } catch (PDOException $e) {
        error_log('[SecureDocs Session Validate Error] ' . $e->getMessage());
        return true;
    }
}

/**
 * Marks the current session row as revoked on clean logout.
 */
function mark_current_session_revoked(PDO $pdo, ?int $userId = null): void
{
    $tokenHash = current_session_token_hash();
    if ($tokenHash === '') {
        return;
    }
    try {
        $stmt = $pdo->prepare(
            'UPDATE user_sessions
             SET is_revoked = 1, revoked_at = NOW(), revoked_by = :by_uid
             WHERE session_token_hash = :hash'
        );
        $stmt->execute([':by_uid' => $userId, ':hash' => $tokenHash]);
    } catch (PDOException $e) {
        error_log('[SecureDocs Session Logout Error] ' . $e->getMessage());
    }
}

/**
 * Fetches active, non-revoked sessions for the signed-in user with masked IPs.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_user_active_sessions(PDO $pdo, int $userId, string $role): array
{
    $currentHash = current_session_token_hash();
    $stmt = $pdo->prepare(
        'SELECT session_pk, session_token_hash, device_label, browser_family, os_family,
                ip_address, created_at, last_seen_at, expires_at
         FROM user_sessions
         WHERE user_id = :uid
           AND is_revoked = 0
           AND expires_at > NOW()
         ORDER BY (session_token_hash = :cur_hash) DESC, last_seen_at DESC'
    );
    $stmt->execute([':uid' => $userId, ':cur_hash' => $currentHash]);
    $rows = $stmt->fetchAll();

    $result = [];
    foreach ($rows as $row) {
        $isCurrent = hash_equals($currentHash, (string) $row['session_token_hash']);
        $result[] = [
            'session_pk'   => (int) $row['session_pk'],
            'device_label' => (string) $row['device_label'],
            'browser'      => (string) $row['browser_family'],
            'os'           => (string) $row['os_family'],
            'ip_masked'    => mask_ip_address((string) $row['ip_address'], $role, true),
            'created_at'   => format_datetime((string) $row['created_at']),
            'last_seen_at' => format_datetime((string) $row['last_seen_at']),
            'expires_at'   => format_datetime((string) $row['expires_at']),
            'is_current'   => $isCurrent,
        ];
    }
    return $result;
}

/**
 * Revokes an active session owned by the given user (prevents cross-user IDOR).
 *
 * @return array{ok: bool, self_revoked?: bool, error?: string}
 */
function revoke_user_session(PDO $pdo, int $userId, int $sessionPk, array $actingUser): array
{
    $stmt = $pdo->prepare(
        'SELECT session_pk, session_token_hash, device_label, ip_address, is_revoked
         FROM user_sessions
         WHERE session_pk = :pk AND user_id = :uid
         LIMIT 1'
    );
    $stmt->execute([':pk' => $sessionPk, ':uid' => $userId]);
    $row = $stmt->fetch();

    if (!$row) {
        audit_log(
            $pdo,
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf('Blocked attempt by %s to revoke unowned or non-existent session #%d.', $actingUser['username'], $sessionPk),
            'WARNING',
            null,
            $userId,
            (string) $actingUser['username']
        );
        return ['ok' => false, 'error' => 'Session record not found or not owned by your account.'];
    }

    if ((int) $row['is_revoked'] === 1) {
        return ['ok' => false, 'error' => 'Session is already revoked.'];
    }

    $upd = $pdo->prepare(
        'UPDATE user_sessions
         SET is_revoked = 1, revoked_at = NOW(), revoked_by = :by_uid
         WHERE session_pk = :pk AND user_id = :uid'
    );
    $upd->execute([
        ':by_uid' => (int) $actingUser['user_id'],
        ':pk'     => $sessionPk,
        ':uid'    => $userId,
    ]);

    $selfRevoked = hash_equals(current_session_token_hash(), (string) $row['session_token_hash']);

    audit_log(
        $pdo,
        'SESSION_REVOKED',
        sprintf(
            'Revoked active session #%d (%s, IP %s)%s.',
            $sessionPk,
            $row['device_label'],
            mask_ip_address((string) $row['ip_address'], (string) $actingUser['role'], true),
            $selfRevoked ? ' [current session]' : ''
        ),
        'INFO',
        null,
        (int) $actingUser['user_id'],
        (string) $actingUser['username']
    );

    if ($selfRevoked) {
        destroy_secure_session();
    }

    return ['ok' => true, 'self_revoked' => $selfRevoked];
}
