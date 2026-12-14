<?php
/**
 * SecureDocs - Reusable HTTP 403 Access Denied View
 */

declare(strict_types=1);

$pageTitle = $deniedTitle ?? 'Access Denied';
$activeNav = '';
$deniedBody = $deniedMessage ?? 'You do not have permission to access this resource.';
$currentUser = is_logged_in() ? current_user() : null;

if ($currentUser !== null) {
    include APP_ROOT . '/includes/header.php';
    ?>
    <div class="card card-narrow card-danger-top">
        <div class="state-panel">
            <div class="state-icon state-icon-danger">
                <?= svg_icon('lock', 'icon-lg') ?>
            </div>
            <span class="badge badge-compromised">HTTP 403 — Access Denied</span>
            <h2><?= e($pageTitle) ?></h2>
            <p class="text-muted"><?= e($deniedBody) ?></p>
            <p class="security-note">
                This security event has been recorded in the immutable audit trail for review by System Administrators and Auditors.
            </p>
            <div class="btn-row">
                <a href="<?= e(app_url('index.php')) ?>" class="btn btn-primary">Return to Dashboard</a>
                <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary">Browse Authorized Documents</a>
            </div>
        </div>
    </div>
    <?php
    include APP_ROOT . '/includes/footer.php';
} else {
    send_security_headers(true);
    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title><?= e($pageTitle) ?> — <?= e(APP_NAME) ?></title>
        <link rel="stylesheet" href="<?= e(app_url('assets/css/style.css')) ?>">
    </head>
    <body class="auth-body">
        <main class="auth-card">
            <div class="state-panel">
                <div class="state-icon state-icon-danger">
                    <?= svg_icon('lock', 'icon-lg') ?>
                </div>
                <span class="badge badge-compromised">HTTP 403 — Forbidden</span>
                <h2><?= e($pageTitle) ?></h2>
                <p class="text-muted"><?= e($deniedBody) ?></p>
                <div class="btn-row">
                    <a href="<?= e(app_url('login.php')) ?>" class="btn btn-primary">Go to Sign In</a>
                </div>
            </div>
        </main>
    </body>
    </html>
    <?php
}
