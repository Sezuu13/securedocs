<?php
/**
 * SecureDocs - Server-Side Theme Preference Endpoint
 * Persists light/dark preference in session, cookie, and user record (when column exists).
 */

declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/bootstrap.php';

$user = require_login(false);

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
    exit;
}

csrf_require_valid();

$raw = file_get_contents('php://input');
$payload = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
$theme = is_array($payload) ? (string) ($payload['theme'] ?? '') : (string) ($_POST['theme'] ?? '');

if (!in_array($theme, ['light', 'dark'], true)) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'error' => 'Invalid theme value']);
    exit;
}

$_SESSION['theme'] = $theme;

$isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
setcookie('securedocs_theme', $theme, [
    'expires'  => time() + (86400 * 365),
    'path'     => BASE_URL === '' ? '/' : BASE_URL . '/',
    'secure'   => $isHttps,
    'httponly' => false,
    'samesite' => 'Strict',
]);

// Persist to users.theme_preference if migration has been applied
try {
    $pdo = get_db();
    $stmt = $pdo->prepare('UPDATE users SET theme_preference = :theme WHERE user_id = :uid');
    $stmt->execute([':theme' => $theme, ':uid' => (int) $user['user_id']]);
} catch (Throwable $e) {
    // Graceful fallback if migration not yet run
}

header('Content-Type: application/json; charset=utf-8');
echo json_encode(['ok' => true, 'theme' => $theme]);
