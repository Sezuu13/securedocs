<?php
/**
 * SecureDocs - Shared Dashboard JSON API Bootstrap & Security Guard
 *
 * Enforces:
 * - Strict CSP/security headers
 * - Authenticated session & server-side user_sessions validity
 * - Rate limiting per endpoint scope + user + IP
 * - JSON-only responses (never redirects or leaks stack traces)
 */

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/includes/bootstrap.php';

/**
 * Authenticates the API caller and applies rate limiting.
 *
 * @return array{pdo: PDO, user: array<string, mixed>}
 */
function dashboard_api_guard(string $scope, int $maxHits = 120, bool $updateActivity = true): array
{
    init_secure_session();
    header('Content-Type: application/json; charset=UTF-8');

    if (!is_logged_in()) {
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Session expired or not authenticated.']);
        exit;
    }

    $pdo = get_db();
    $user = current_user();
    if ($user === null || ($user['account_status'] ?? '') !== 'Active') {
        destroy_secure_session();
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Account session is no longer active.']);
        exit;
    }

    // Verify inactivity timeout & DB session registry
    $lastActivity = isset($_SESSION['last_activity']) ? (int) $_SESSION['last_activity'] : 0;
    if ($lastActivity > 0 && (time() - $lastActivity) > SESSION_TIMEOUT_SECONDS) {
        destroy_secure_session();
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Session timed out due to inactivity.']);
        exit;
    }

    if (!touch_and_validate_user_session($pdo, (int) $user['user_id'], $updateActivity)) {
        destroy_secure_session();
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Session was revoked or expired.']);
        exit;
    }

    if ($updateActivity) {
        $_SESSION['last_activity'] = time();
    }

    enforce_api_rate_limit($pdo, $scope, $maxHits, 60, (int) $user['user_id']);

    return ['pdo' => $pdo, 'user' => $user];
}

/**
 * Emits a standardized JSON response and exits.
 *
 * @param array<string, mixed> $payload
 */
function dashboard_api_json(array $payload, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}
