<?php
/**
 * SecureDocs - Authentication Sign-In Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

init_secure_session();

if (is_logged_in() && current_user() !== null) {
    redirect_to('index.php');
}

$error = '';
$enteredUsername = '';

$reason = isset($_GET['reason']) ? (string) $_GET['reason'] : '';
$notice = match ($reason) {
    'timeout'  => 'Your session expired after 15 minutes of inactivity. Please sign in again.',
    'logout'   => 'You have been signed out securely and your session was terminated.',
    'inactive' => 'Your account is no longer active. Please contact a System Administrator.',
    'revoked'  => 'Your session was revoked from Account Security or terminated remotely. Please sign in again.',
    'security' => 'Your session was terminated due to a security validation mismatch. Please sign in again.',
    default    => '',
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();

    $enteredUsername = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    $authResult = attempt_user_login(get_db(), $enteredUsername, $password);
    if ($authResult['ok']) {
        if (!empty($authResult['must_change_password'])) {
            flash_set('warning', 'Security Policy: Please update your password before continuing.');
            redirect_to('profile.php');
        }
        redirect_to('index.php');
    }

    $error = $authResult['error'] ?? 'Authentication failed.';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In — <?= e(APP_NAME) ?></title>
    <script src="<?= e(app_url('assets/js/theme-init.js')) ?>"></script>
    <link rel="stylesheet" href="<?= e(app_url('assets/css/style.css')) ?>">
    <link rel="stylesheet" href="<?= e(app_url('assets/css/pages/auth.css')) ?>">
</head>
<body class="auth-body">
<main class="auth-wrapper">
    <section class="auth-aside">
        <div class="auth-ambient-glow auth-glow-1" aria-hidden="true"></div>
        <div class="auth-ambient-glow auth-glow-2" aria-hidden="true"></div>
        <div class="auth-grid-overlay" aria-hidden="true"></div>

        <div class="auth-aside-content">
            <div class="auth-brand-badge" aria-hidden="true">
                <?= svg_icon('shield', 'icon-md') ?>
            </div>
            <h1 class="auth-brand-title"><?= e(APP_NAME) ?></h1>
            <p class="auth-brand-desc">
                A security-hardened document management portal with role-based access control, integrity verification, and comprehensive audit logging.
            </p>
        </div>
    </section>

    <section class="auth-panel">
        <h2>Sign In</h2>
        <p class="text-muted mb-3">Enter your credentials to access SecureDocs.</p>

        <?php if ($notice !== ''): ?>
            <div class="alert alert-info" role="status">
                <span><?= e($notice) ?></span>
            </div>
        <?php endif; ?>

        <?php if ($error !== ''): ?>
            <div class="alert alert-error" role="alert">
                <span><?= e($error) ?></span>
            </div>
        <?php endif; ?>

        <form method="post" action="<?= e(app_url('login.php')) ?>" autocomplete="off" novalidate>
            <?= csrf_field() ?>

            <div class="form-group">
                <label class="form-label" for="username">Username</label>
                <input type="text"
                       id="username"
                       name="username"
                       class="form-control"
                       value="<?= e($enteredUsername) ?>"
                       maxlength="100"
                       required
                       autofocus
                       placeholder="Enter your username">
            </div>

            <div class="form-group">
                <label class="form-label" for="password">Password</label>
                <input type="password"
                       id="password"
                       name="password"
                       class="form-control"
                       maxlength="255"
                       required
                       placeholder="Enter your password">
            </div>

            <button type="submit" class="btn btn-primary btn-full">
                <?= svg_icon('lock', 'icon-xs') ?>
                <span>Sign In</span>
            </button>
        </form>
    </section>
</main>
<script src="<?= e(app_url('assets/js/validation.js')) ?>" defer></script>
</body>
</html>
