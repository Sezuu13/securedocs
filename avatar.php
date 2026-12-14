<?php
/**
 * SecureDocs - Authenticated Profile Avatar Endpoint
 * Serves re-encoded user avatars from outside the public web root.
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/bootstrap.php';

$currentUser = require_login(false);
$pdo = get_db();

$targetId = isset($_GET['u']) && ctype_digit((string) $_GET['u']) ? (int) $_GET['u'] : 0;
if ($targetId <= 0) {
    http_response_code(404);
    exit('Not found.');
}

try {
    $stmt = $pdo->prepare('SELECT avatar_path FROM users WHERE user_id = :id LIMIT 1');
    $stmt->execute([':id' => $targetId]);
    $avatarPath = (string) ($stmt->fetchColumn() ?: '');
} catch (Throwable $e) {
    http_response_code(404);
    exit('Not found.');
}

if ($avatarPath === '' || !preg_match('/^avatars\/([a-f0-9]{32})\.(jpg|webp)$/', $avatarPath, $m)) {
    http_response_code(404);
    exit('Not found.');
}

$fullPath = STORAGE_PATH . DIRECTORY_SEPARATOR . 'avatars' . DIRECTORY_SEPARATOR . $m[1] . '.' . $m[2];
if (!is_file($fullPath) || !is_readable($fullPath)) {
    http_response_code(404);
    exit('Not found.');
}

$mime = $m[2] === 'webp' ? 'image/webp' : 'image/jpeg';
header('Content-Type: ' . $mime);
header('X-Content-Type-Options: nosniff');
header('Cache-Control: private, max-age=3600');
header('Content-Length: ' . (string) filesize($fullPath));
readfile($fullPath);
exit;
