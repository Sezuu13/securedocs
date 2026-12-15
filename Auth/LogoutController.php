<?php
/**
 * SecureDocs - Authentication Sign-Out Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

init_secure_session();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();

    if (is_logged_in()) {
        $pdo = get_db();
        $uid = (int) ($_SESSION['user_id'] ?? 0) ?: null;
        mark_current_session_revoked($pdo, $uid);
        audit_log(
            $pdo,
            'LOGOUT',
            sprintf('User %s signed out cleanly.', $_SESSION['username'] ?? 'unknown'),
            'INFO',
            null,
            $uid,
            (string) ($_SESSION['username'] ?? 'unknown')
        );
    }

    destroy_secure_session();
    redirect_to('login.php?reason=logout');
}

if (!is_logged_in()) {
    redirect_to('login.php');
}

send_security_headers(true);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Confirm Sign Out — <?= e(APP_NAME) ?></title>
    <link rel="stylesheet" href="<?= e(app_url('assets/css/style.css')) ?>">
    <link rel="stylesheet" href="<?= e(app_url('assets/css/pages/auth.css')) ?>">
</head>
<body class="auth-body">
    <main class="auth-card">
        <div class="state-panel">
            <div class="state-icon state-icon-warning">
                <?= svg_icon('logout', 'icon-lg') ?>
            </div>
            <h2>Confirm Sign Out</h2>
            <p class="text-muted">Are you sure you want to end your current SecureDocs session for <strong><?= e($_SESSION['username'] ?? '') ?></strong>?</p>
            <div class="btn-row btn-row-center">
                <form method="post" action="<?= e(app_url('logout.php')) ?>">
                    <?= csrf_field() ?>
                    <button type="submit" class="btn btn-danger">Sign Out Securely</button>
                </form>
                <a href="<?= e(app_url('index.php')) ?>" class="btn btn-secondary">Cancel</a>
            </div>
        </div>
    </main>
</body>
</html>
