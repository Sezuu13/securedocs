<?php
/**
 * SecureDocs - Session, Authentication & RBAC Route-Guard Middleware
 *
 * Enforces:
 * - Hardened session initialization & cookie flags (HttpOnly, SameSite=Strict)
 * - Inactivity timeout and User-Agent binding checks
 * - Role-based route access guards and read-only Auditor enforcement
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Renders the reusable Access Denied page and exits with HTTP 403.
 */
function render_access_denied(string $title = 'Access Denied', string $message = 'You do not have sufficient clearance or role permissions to perform this action.'): never
{
    http_response_code(403);
    $deniedTitle = $title;
    $deniedMessage = $message;
    include APP_ROOT . '/includes/access_denied.php';
    exit;
}

/**
 * Starts a hardened PHP session and applies security headers.
 */
function init_secure_session(): void
{
    send_security_headers(true);

    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Strict');

    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    if ($isHttps) {
        ini_set('session.cookie_secure', '1');
    }

    session_name(SESSION_NAME);
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => BASE_URL === '' ? '/' : BASE_URL . '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    session_start();

    // Ensure CSRF token exists for the session
    csrf_token();
}

/**
 * Enforces login, session fingerprint binding, inactivity timeout, and live Active status.
 *
 * @param bool $updateActivity Whether this request refreshes the inactivity timer
 * @return array<string, mixed> Authenticated user record
 */
function require_login(bool $updateActivity = true): array
{
    init_secure_session();

    if (!is_logged_in()) {
        redirect_to('login.php');
    }

    // Verify User-Agent binding to deter basic session hijacking
    $currentUaHash = hash('sha256', get_user_agent());
    if (isset($_SESSION['ua_hash']) && !hash_equals((string) $_SESSION['ua_hash'], $currentUaHash)) {
        audit_log(
            get_db(),
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            'Session terminated due to User-Agent mismatch (possible session hijacking attempt).',
            'CRITICAL',
            null,
            (int) ($_SESSION['user_id'] ?? 0) ?: null,
            (string) ($_SESSION['username'] ?? 'unknown')
        );
        destroy_secure_session();
        redirect_to('login.php?reason=security');
    }

    // Enforce automatic 15-minute inactivity timeout
    $lastActivity = isset($_SESSION['last_activity']) ? (int) $_SESSION['last_activity'] : 0;
    if ($lastActivity > 0 && (time() - $lastActivity) > SESSION_TIMEOUT_SECONDS) {
        audit_log(
            get_db(),
            'SESSION_TIMEOUT',
            'User session automatically expired after ' . (int) (SESSION_TIMEOUT_SECONDS / 60) . ' minutes of inactivity.',
            'INFO',
            null,
            (int) ($_SESSION['user_id'] ?? 0) ?: null,
            (string) ($_SESSION['username'] ?? 'unknown')
        );
        destroy_secure_session();
        redirect_to('login.php?reason=timeout');
    }

    $user = current_user();
    if ($user === null) {
        destroy_secure_session();
        redirect_to('login.php?reason=inactive');
    }

    if (!touch_and_validate_user_session(get_db(), (int) $user['user_id'], $updateActivity)) {
        destroy_secure_session();
        redirect_to('login.php?reason=revoked');
    }

    if ($updateActivity) {
        $_SESSION['last_activity'] = time();
    }

    return $user;
}

/**
 * Requires the authenticated user to hold one of the permitted roles.
 * Logs an UNAUTHORIZED_ACCESS_ATTEMPT and responds with HTTP 403 if denied.
 *
 * @param string[] $allowedRoles
 * @return array<string, mixed>
 */
function require_role(array $allowedRoles): array
{
    $user = require_login();

    if (!in_array($user['role'], $allowedRoles, true)) {
        audit_log(
            get_db(),
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf(
                'Role "%s" attempted to access restricted endpoint %s (allowed: %s).',
                $user['role'],
                $_SERVER['REQUEST_URI'] ?? 'unknown',
                implode(', ', $allowedRoles)
            ),
            'WARNING',
            null,
            (int) $user['user_id'],
            (string) $user['username']
        );
        render_access_denied(
            'Role Clearance Required',
            'Your account role (' . $user['role'] . ') does not have permission to access this module. This attempt has been recorded in the security audit log.'
        );
    }

    return $user;
}

/**
 * Enforces that Auditors (read-only role) cannot execute mutating actions.
 */
function require_not_auditor(array $user, ?int $docId = null, string $actionContext = 'modify system data'): void
{
    if ($user['role'] === 'Auditor') {
        audit_log(
            get_db(),
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf('Read-only Auditor attempted to %s on %s.', $actionContext, $_SERVER['REQUEST_URI'] ?? 'unknown'),
            'WARNING',
            $docId,
            (int) $user['user_id'],
            (string) $user['username']
        );
        render_access_denied(
            'Read-Only Account Restriction',
            'Auditor accounts have strictly read-only oversight privileges and cannot ' . $actionContext . '. This attempt has been logged.'
        );
    }
}
