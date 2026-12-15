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
$showOtpModal = false;
$otpError = '';
$otpNotice = '';
$showMfaModal = false;
$mfaError = '';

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

    $action = (string) ($_POST['action'] ?? 'login');

    if ($action === 'cancel_otp') {
        unset($_SESSION['pending_otp']);
        redirect_to('login.php');
    } elseif ($action === 'cancel_mfa') {
        unset($_SESSION['pending_mfa']);
        redirect_to('login.php');
    } elseif ($action === 'verify_mfa') {
        $mfaCode = (string) ($_POST['mfa_code'] ?? '');
        $mfaResult = complete_mfa_login(get_db(), $mfaCode);
        if ($mfaResult['ok']) {
            if (!empty($mfaResult['must_change_password'])) {
                flash_set('warning', 'Security Policy: Please update your password before continuing.');
                redirect_to('profile.php');
            }
            redirect_to('index.php');
        }

        if (!empty($_SESSION['pending_mfa'])) {
            $showMfaModal = true;
            $mfaError = $mfaResult['error'] ?? 'MFA verification failed.';
        } else {
            $error = $mfaResult['error'] ?? 'Your login session expired. Please sign in again.';
        }
    } elseif ($action === 'resend_otp') {
        $resendResult = resend_pending_otp(get_db());
        if ($resendResult['ok']) {
            $showOtpModal = true;
            $otpNotice = sprintf(
                'A new OTP has been sent to %s. It expires in %d minutes.',
                (string) ($resendResult['masked_email'] ?? 'your email'),
                OTP_EXPIRY_MINUTES
            );
        } else {
            if (!empty($_SESSION['pending_otp'])) {
                $showOtpModal = true;
                $otpError = $resendResult['error'] ?? 'Unable to resend OTP.';
            } else {
                $error = $resendResult['error'] ?? 'Your login session expired. Please sign in again.';
            }
        }
    } elseif ($action === 'verify_otp') {
        $otpCode = (string) ($_POST['otp_code'] ?? '');
        $otpResult = complete_otp_login(get_db(), $otpCode);
        if ($otpResult['ok']) {
            if (!empty($otpResult['must_change_password'])) {
                flash_set('warning', 'Security Policy: Please update your password before continuing.');
                redirect_to('profile.php');
            }
            redirect_to('index.php');
        }

        if (!empty($_SESSION['pending_otp'])) {
            $showOtpModal = true;
            $otpError = $otpResult['error'] ?? 'OTP verification failed.';
        } else {
            $error = $otpResult['error'] ?? 'Your login session expired. Please sign in again.';
        }
    } else {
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

        if (!empty($authResult['mfa_required'])) {
            $showMfaModal = true;
        } elseif (!empty($authResult['otp_required'])) {
            $showOtpModal = true;
            $otpNotice = !empty($authResult['otp_reused'])
                ? sprintf(
                    'An active OTP was already sent to %s. Enter the same %d-digit code below to complete sign-in.',
                    (string) ($authResult['masked_email'] ?? 'your registered email'),
                    OTP_CODE_LENGTH
                )
                : sprintf(
                    'An OTP has been sent to %s. Enter the %d-digit code below to complete sign-in.',
                    (string) ($authResult['masked_email'] ?? 'your registered email'),
                    OTP_CODE_LENGTH
                );
        } else {
            $error = $authResult['error'] ?? 'Authentication failed.';
        }
    }
} elseif (!empty($_SESSION['pending_mfa']) && is_array($_SESSION['pending_mfa'])) {
    if ((int) ($_SESSION['pending_mfa']['expires_at'] ?? 0) > time()) {
        $showMfaModal = true;
    } else {
        unset($_SESSION['pending_mfa']);
    }
} elseif (!empty($_SESSION['pending_otp']) && is_array($_SESSION['pending_otp'])) {
    if ((int) ($_SESSION['pending_otp']['expires_at'] ?? 0) > time()) {
        $showOtpModal = true;
        $otpNotice = sprintf(
            'An OTP was sent to %s. Enter the %d-digit code below to complete sign-in.',
            (string) ($_SESSION['pending_otp']['masked_email'] ?? 'your registered email'),
            OTP_CODE_LENGTH
        );
    } else {
        unset($_SESSION['pending_otp']);
    }
}

$pendingOtpEmail = (string) ($_SESSION['pending_otp']['masked_email'] ?? '');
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

<?php if ($showMfaModal): ?>
<div class="modal-backdrop" id="mfaModalBackdrop" role="dialog" aria-modal="true" aria-labelledby="mfaModalTitle">
    <div class="modal-card">
        <div class="modal-header">
            <span class="badge badge-info">MFA Verification</span>
            <h3 id="mfaModalTitle" style="margin:0;">Enter Your 4-Digit Setup Code</h3>
        </div>

        <div class="alert alert-info mb-2" role="status">
            <span>MFA is enabled on your account. Enter your personal 4-digit setup code to sign in immediately (no email OTP required).</span>
        </div>

        <?php if ($mfaError !== ''): ?>
            <div class="alert alert-error mb-2" role="alert">
                <span><?= e($mfaError) ?></span>
            </div>
        <?php endif; ?>

        <form method="post" action="<?= e(app_url('login.php')) ?>" autocomplete="off" novalidate>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="verify_mfa">

            <div class="form-group">
                <label class="form-label" for="mfa_code">4-Digit MFA Setup Code</label>
                <input type="password"
                       id="mfa_code"
                       name="mfa_code"
                       class="form-control"
                       inputmode="numeric"
                       pattern="[0-9]{4}"
                       maxlength="4"
                       autocomplete="one-time-code"
                       required
                       autofocus
                       placeholder="••••"
                       style="letter-spacing: 0.45em; font-weight: 600; text-align: center; font-size: 1.25rem;">
            </div>

            <button type="submit" class="btn btn-primary btn-full mb-2">
                <?= svg_icon('shield', 'icon-xs') ?>
                <span>Verify Setup Code &amp; Sign In</span>
            </button>
        </form>

        <div class="btn-row" style="display:flex; justify-content:flex-end; margin-top:8px;">
            <form method="post" action="<?= e(app_url('login.php')) ?>" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="cancel_mfa">
                <button type="submit" class="btn btn-secondary btn-sm">Cancel</button>
            </form>
        </div>
    </div>
</div>
<?php endif; ?>

<?php if ($showOtpModal): ?>
<div class="modal-backdrop" id="otpModalBackdrop" role="dialog" aria-modal="true" aria-labelledby="otpModalTitle">
    <div class="modal-card">
        <div class="modal-header">
            <span class="badge badge-info">2-Step Verification</span>
            <h3 id="otpModalTitle" style="margin:0;">OTP Sent to Your Email</h3>
        </div>

        <?php if ($otpNotice !== ''): ?>
            <div class="alert alert-info mb-2" role="status">
                <span><?= e($otpNotice) ?></span>
            </div>
        <?php else: ?>
            <p class="text-muted text-sm mb-2">
                An OTP has been sent to <strong><?= e($pendingOtpEmail) ?></strong>. Please check your inbox and enter the <?= e(OTP_CODE_LENGTH) ?>-digit code below.
            </p>
        <?php endif; ?>

        <?php if ($otpError !== ''): ?>
            <div class="alert alert-error mb-2" role="alert">
                <span><?= e($otpError) ?></span>
            </div>
        <?php endif; ?>

        <form method="post" action="<?= e(app_url('login.php')) ?>" autocomplete="off" novalidate>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="verify_otp">

            <div class="form-group">
                <label class="form-label" for="otp_code"><?= e(OTP_CODE_LENGTH) ?>-Digit OTP Code</label>
                <input type="text"
                       id="otp_code"
                       name="otp_code"
                       class="form-control"
                       inputmode="numeric"
                       pattern="[0-9]{<?= e(OTP_CODE_LENGTH) ?>}"
                       maxlength="<?= e(OTP_CODE_LENGTH) ?>"
                       autocomplete="one-time-code"
                       required
                       autofocus
                       placeholder="Enter <?= e(OTP_CODE_LENGTH) ?>-digit code"
                       style="letter-spacing: 0.3em; font-weight: 600; text-align: center; font-size: 1.15rem;">
            </div>

            <button type="submit" class="btn btn-primary btn-full mb-2">
                <?= svg_icon('shield', 'icon-xs') ?>
                <span>Verify OTP &amp; Sign In</span>
            </button>
        </form>

        <div class="btn-row" style="display:flex; gap:8px; justify-content:space-between; margin-top:8px;">
            <form method="post" action="<?= e(app_url('login.php')) ?>" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="resend_otp">
                <button type="submit" class="btn btn-secondary btn-sm">Resend OTP</button>
            </form>

            <form method="post" action="<?= e(app_url('login.php')) ?>" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="cancel_otp">
                <button type="submit" class="btn btn-secondary btn-sm">Cancel</button>
            </form>
        </div>
    </div>
</div>
<?php endif; ?>

<script src="<?= e(app_url('assets/js/validation.js')) ?>" defer></script>
</body>
</html>
