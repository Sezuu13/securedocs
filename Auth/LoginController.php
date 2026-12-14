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
    <title>Sign in — <?= e(APP_NAME) ?></title>
    <link rel="stylesheet" href="<?= e(app_url('assets/css/login.css')) ?>">
</head>
<body class="login-page">
<div class="login-layout">
    <header class="brand-top">
        <p class="brand-wordmark"><?= e(APP_NAME) ?></p>
    </header>

    <main class="form-area">
        <div class="form-container">
            <h1 class="login-heading">Sign in</h1>
            <p class="login-subtitle">Use your work account.</p>

            <?php if ($notice !== ''): ?>
                <div class="banner banner--status" role="status">
                    <?= e($notice) ?>
                </div>
            <?php endif; ?>

            <?php if ($error !== ''): ?>
                <div class="banner banner--error" role="alert">
                    <?= e($error) ?>
                </div>
            <?php endif; ?>

            <form id="loginForm" class="login-form" method="post" action="<?= e(app_url('login.php')) ?>" novalidate>
                <?= csrf_field() ?>

                <div class="field">
                    <label class="field-label" for="username">Username</label>
                    <input type="text"
                           id="username"
                           name="username"
                           class="field-input"
                           value="<?= e($enteredUsername) ?>"
                           autocomplete="username"
                           maxlength="100"
                           required
                           autofocus
                           aria-describedby="usernameError">
                    <p id="usernameError" class="field-error" role="alert" hidden></p>
                </div>

                <div class="field">
                    <label class="field-label" for="password">Password</label>
                    <div class="input-wrap">
                        <input type="password"
                               id="password"
                               name="password"
                               class="field-input field-input--password"
                               autocomplete="current-password"
                               maxlength="255"
                               required
                               aria-describedby="passwordError capsLockWarning">
                        <button type="button"
                                id="togglePassword"
                                class="password-toggle"
                                aria-pressed="false"
                                aria-controls="password"
                                aria-label="Show password">Show</button>
                    </div>
                    <p id="capsLockWarning" class="field-hint" role="status" aria-live="polite" hidden>Caps Lock is on.</p>
                    <p id="passwordError" class="field-error" role="alert" hidden></p>
                </div>

                <button type="submit" id="submitBtn" class="submit-btn">
                    <span class="submit-spinner" aria-hidden="true"></span>
                    <span id="submitLabel">Sign in</span>
                </button>
            </form>

            <p class="login-help">Trouble signing in? Contact your administrator.</p>
        </div>
    </main>

    <footer class="brand-bottom">
        <p class="logging-notice">Activity on this system is logged.</p>
    </footer>
</div>
<script src="<?= e(app_url('assets/js/login.js')) ?>" defer></script>
</body>
</html>
