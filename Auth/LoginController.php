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
</head>
<body class="auth-body">
<main class="auth-wrapper">
    <section class="auth-aside">
        <div class="auth-brand"><?= e(APP_NAME) ?></div>

        <div class="auth-aside-content">
            <h1>Welcome back</h1>
            <p class="auth-aside-subtitle">Sign in to continue securing and managing documents.</p>
            <div class="auth-aside-divider" aria-hidden="true"></div>
        </div>
    </section>

    <section class="auth-panel">
        <div class="auth-panel-header">
            <span class="auth-kicker">USER LOGIN</span>
            <p class="auth-subtitle">Sign in to <?= e(APP_NAME) ?></p>
        </div>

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
                <div class="auth-password-wrap">
                    <input type="password"
                           id="password"
                           name="password"
                           class="form-control"
                           maxlength="255"
                           required
                           placeholder="Enter your password">
                    <button type="button"
                            class="auth-pw-toggle"
                            data-toggle-pw="password"
                            data-toggle-icon
                            aria-label="Show password"
                            aria-pressed="false">
                        <?= svg_icon('eye', 'icon-sm') ?>
                    </button>
                </div>
            </div>

            <div class="auth-meta-row">
                <span class="auth-meta-label">Protected Access</span>
                <span class="auth-version">v<?= e(APP_VERSION) ?></span>
            </div>

            <button type="submit" class="btn btn-full auth-submit-btn">
                <span>LOGIN</span>
            </button>

            <p class="auth-legal-note">Authorized personnel only. Sessions expire after 15 minutes of inactivity.</p>
        </form>
    </section>
</main>
<script src="<?= e(app_url('assets/js/validation.js')) ?>" defer></script>
</body>
</html>
