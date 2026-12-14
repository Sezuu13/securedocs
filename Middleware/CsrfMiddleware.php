<?php
/**
 * SecureDocs - CSRF Protection Middleware
 * Generates cryptographically secure per-session tokens and validates them
 * in constant time using hash_equals().
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Returns the active session's CSRF token, generating one if absent.
 *
 * @return string 64-character hexadecimal token
 */
function csrf_token(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        throw new RuntimeException('Session must be active before generating CSRF tokens.');
    }

    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf_token'];
}

/**
 * Forces generation of a fresh CSRF token (called on login/privilege changes).
 */
function csrf_rotate(): string
{
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}

/**
 * Renders a hidden HTML input containing the current CSRF token.
 */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="'
        . htmlspecialchars(csrf_token(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
        . '">';
}

/**
 * Verifies a submitted token against the session token in constant time.
 */
function csrf_verify(?string $submittedToken): bool
{
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        return false;
    }
    if (!is_string($submittedToken) || $submittedToken === '') {
        return false;
    }

    return hash_equals($_SESSION['csrf_token'], $submittedToken);
}

/**
 * Extracts CSRF token from POST body or X-CSRF-Token header and enforces validity.
 * Terminates with HTTP 403 and logs the attempt if invalid.
 */
function csrf_require_valid(): void
{
    $token = $_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? null);
    if (!csrf_verify(is_string($token) ? $token : null)) {
        if (function_exists('audit_log') && function_exists('get_db')) {
            $userId = isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : null;
            $username = isset($_SESSION['username']) ? (string) $_SESSION['username'] : 'anonymous';
            audit_log(
                get_db(),
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                'Blocked state-changing request with missing or invalid CSRF token on ' . ($_SERVER['REQUEST_URI'] ?? 'unknown'),
                'WARNING',
                null,
                $userId,
                $username
            );
        }

        http_response_code(403);
        $isJson = str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json');
        if ($isJson) {
            header('Content-Type: application/json; charset=UTF-8');
            echo json_encode(['ok' => false, 'error' => 'Invalid or expired security token (CSRF). Please refresh and try again.']);
            exit;
        }

        if (function_exists('render_access_denied')) {
            render_access_denied(
                'Invalid Security Token (CSRF)',
                'Your request could not be verified because the security token was missing, expired, or invalid. Please return to the previous page, refresh it, and submit the form again.'
            );
        }
        exit('403 Forbidden - Invalid CSRF token.');
    }
}
