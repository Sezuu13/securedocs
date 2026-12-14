<?php
/**
 * SecureDocs - Session Keep-Alive Controller (JSON)
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

header('Content-Type: application/json; charset=UTF-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'Method not allowed.']);
    exit;
}

init_secure_session();

$user = current_user();
if (!is_logged_in() || $user === null) {
    http_response_code(401);
    echo json_encode(['ok' => false, 'error' => 'Session expired.']);
    exit;
}

$pdo = get_db();
enforce_api_rate_limit($pdo, 'keepalive', 30, 60, (int) $user['user_id']);

$submitted = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf_token'] ?? null);
if (!csrf_verify(is_string($submitted) ? $submitted : null)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Invalid CSRF token.']);
    exit;
}

if (!touch_and_validate_user_session($pdo, (int) $user['user_id'], true)) {
    destroy_secure_session();
    http_response_code(401);
    echo json_encode(['ok' => false, 'error' => 'Session revoked or expired.']);
    exit;
}

$_SESSION['last_activity'] = time();

echo json_encode([
    'ok'         => true,
    'remaining'  => SESSION_TIMEOUT_SECONDS,
    'expires_at' => date('c', time() + SESSION_TIMEOUT_SECONDS),
]);
