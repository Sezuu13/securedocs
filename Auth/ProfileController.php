<?php
/**
 * SecureDocs - User Profile, Avatar & Account Security Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$pageTitle = 'My Profile & Account Security';
$pageSubtitle = 'Manage your profile photo, password, active sessions, MFA status, and clearance permissions.';
$activeNav = 'profile';

$pwErrors = [];
$avatarErrors = [];
$mfaErrors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'change_password') {
        $pwResult = change_own_password(
            $pdo,
            $currentUser,
            (string) ($_POST['current_password'] ?? ''),
            (string) ($_POST['new_password'] ?? ''),
            (string) ($_POST['confirm_password'] ?? '')
        );

        if ($pwResult['ok']) {
            // Revoke all other active sessions on password change
            $curTokenHash = hash('sha256', session_id());
            $revStmt = $pdo->prepare(
                'UPDATE user_sessions
                 SET is_revoked = 1, revoked_at = NOW(), revoked_by = :uid
                 WHERE user_id = :uid2 AND session_token_hash != :cur AND is_revoked = 0'
            );
            $revStmt->execute([
                ':uid'  => (int) $currentUser['user_id'],
                ':uid2' => (int) $currentUser['user_id'],
                ':cur'  => $curTokenHash,
            ]);
            flash_set('success', 'Your password has been updated and all other active sessions have been signed out.');
            redirect_to('profile.php');
        }
        $pwErrors = $pwResult['errors'];
    } elseif ($action === 'upload_avatar') {
        $rate = rate_limit_check($pdo, 'avatar_upload:' . (int) $currentUser['user_id'], 10, 300);
        if (!$rate['allowed']) {
            $avatarErrors[] = 'Upload rate limit exceeded. Please wait a few minutes before trying again.';
        } elseif (empty($_FILES['avatar_file']) || !is_array($_FILES['avatar_file'])) {
            $avatarErrors[] = 'No image file was received.';
        } else {
            $file = $_FILES['avatar_file'];
            if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                $avatarErrors[] = 'File upload failed (error code ' . (int) ($file['error'] ?? 0) . ').';
            } elseif ((int) ($file['size'] ?? 0) <= 0 || (int) $file['size'] > 2 * 1024 * 1024) {
                $avatarErrors[] = 'Profile photo must be between 1 byte and 2 MB.';
            } else {
                $tmpPath = (string) $file['tmp_name'];
                $finfo = new finfo(FILEINFO_MIME_TYPE);
                $realMime = (string) $finfo->file($tmpPath);
                $allowedMimes = ['image/jpeg', 'image/png', 'image/webp'];

                if (!in_array($realMime, $allowedMimes, true)) {
                    $avatarErrors[] = 'Only JPEG, PNG, or static WebP images are permitted (SVG/GIF blocked).';
                } else {
                    $rawBytes = file_get_contents($tmpPath);
                    if ($rawBytes === false) {
                        $avatarErrors[] = 'Unable to read uploaded image.';
                    } elseif ($realMime === 'image/webp' && str_contains($rawBytes, 'ANIM')) {
                        $avatarErrors[] = 'Animated WebP images are not permitted.';
                    } else {
                        $info = @getimagesizefromstring($rawBytes);
                        if ($info === false || empty($info[0]) || empty($info[1])) {
                            $avatarErrors[] = 'Invalid or corrupted image file.';
                        } elseif ($info[0] > 4096 || $info[1] > 4096 || ($info[0] * $info[1]) > 16777216) {
                            $avatarErrors[] = 'Image dimensions exceed maximum allowed limits (4096x4096).';
                        } elseif (!function_exists('imagecreatetruecolor')) {
                            $avatarErrors[] = 'Server image processing library (GD) is unavailable.';
                        } else {
                            $srcImg = @imagecreatefromstring($rawBytes);
                            if ($srcImg === false) {
                                $avatarErrors[] = 'Could not decode image payload.';
                            } else {
                                $srcW = imagesx($srcImg);
                                $srcH = imagesy($srcImg);
                                $side = min($srcW, $srcH);
                                $srcX = (int) floor(($srcW - $side) / 2);
                                $srcY = (int) floor(($srcH - $side) / 2);

                                $dst = imagecreatetruecolor(512, 512);
                                $white = imagecolorallocate($dst, 255, 255, 255);
                                imagefill($dst, 0, 0, $white);
                                imagecopyresampled($dst, $srcImg, 0, 0, $srcX, $srcY, 512, 512, $side, $side);
                                imagedestroy($srcImg);

                                $avatarDir = STORAGE_PATH . DIRECTORY_SEPARATOR . 'avatars';
                                if (!is_dir($avatarDir)) {
                                    @mkdir($avatarDir, 0750, true);
                                }
                                $randName = bin2hex(random_bytes(16)) . '.jpg';
                                $destPath = $avatarDir . DIRECTORY_SEPARATOR . $randName;

                                if (!imagejpeg($dst, $destPath, 88)) {
                                    imagedestroy($dst);
                                    $avatarErrors[] = 'Failed to save re-encoded profile photo.';
                                } else {
                                    imagedestroy($dst);
                                    // Remove previous avatar file if present
                                    $oldRel = (string) ($currentUser['avatar_path'] ?? '');
                                    if ($oldRel !== '' && preg_match('/^avatars\/([a-f0-9]{32})\.(jpg|webp)$/', $oldRel, $om)) {
                                        $oldFull = STORAGE_PATH . DIRECTORY_SEPARATOR . 'avatars' . DIRECTORY_SEPARATOR . $om[1] . '.' . $om[2];
                                        if (is_file($oldFull)) {
                                            @unlink($oldFull);
                                        }
                                    }

                                    $newRel = 'avatars/' . $randName;
                                    $upd = $pdo->prepare('UPDATE users SET avatar_path = :p, avatar_updated_at = NOW() WHERE user_id = :uid');
                                    $upd->execute([':p' => $newRel, ':uid' => (int) $currentUser['user_id']]);

                                    audit_log($pdo, 'PROFILE_PHOTO_UPDATED', 'Updated profile photo (re-encoded 512x512 JPEG).', 'INFO');
                                    flash_set('success', 'Profile photo updated.');
                                    redirect_to('profile.php');
                                }
                            }
                        }
                    }
                }
            }
        }
    } elseif ($action === 'remove_avatar') {
        $oldRel = (string) ($currentUser['avatar_path'] ?? '');
        if ($oldRel !== '' && preg_match('/^avatars\/([a-f0-9]{32})\.(jpg|webp)$/', $oldRel, $om)) {
            $oldFull = STORAGE_PATH . DIRECTORY_SEPARATOR . 'avatars' . DIRECTORY_SEPARATOR . $om[1] . '.' . $om[2];
            if (is_file($oldFull)) {
                @unlink($oldFull);
            }
        }
        $upd = $pdo->prepare('UPDATE users SET avatar_path = NULL, avatar_updated_at = NOW() WHERE user_id = :uid');
        $upd->execute([':uid' => (int) $currentUser['user_id']]);
        audit_log($pdo, 'PROFILE_PHOTO_UPDATED', 'Removed profile photo.', 'INFO');
        flash_set('info', 'Profile photo removed.');
        redirect_to('profile.php');
    } elseif ($action === 'revoke_session') {
        $sessionPk = isset($_POST['session_pk']) && ctype_digit((string) $_POST['session_pk']) ? (int) $_POST['session_pk'] : 0;
        if ($sessionPk > 0) {
            $stmt = $pdo->prepare(
                'UPDATE user_sessions
                 SET is_revoked = 1, revoked_at = NOW(), revoked_by = :uid
                 WHERE session_pk = :pk AND user_id = :uid2 AND is_revoked = 0'
            );
            $stmt->execute([':uid' => (int) $currentUser['user_id'], ':pk' => $sessionPk, ':uid2' => (int) $currentUser['user_id']]);
            audit_log($pdo, 'SESSION_REVOKED', sprintf('Revoked active session #%d from profile.', $sessionPk), 'INFO');
            flash_set('success', 'Selected session has been revoked.');
        }
        redirect_to('profile.php');
    } elseif ($action === 'revoke_other_sessions') {
        $curTokenHash = hash('sha256', session_id());
        $stmt = $pdo->prepare(
            'UPDATE user_sessions
             SET is_revoked = 1, revoked_at = NOW(), revoked_by = :uid
             WHERE user_id = :uid2 AND session_token_hash != :cur AND is_revoked = 0'
        );
        $stmt->execute([':uid' => (int) $currentUser['user_id'], ':uid2' => (int) $currentUser['user_id'], ':cur' => $curTokenHash]);
        audit_log($pdo, 'SESSION_REVOKED', 'Revoked all other active sessions from profile.', 'INFO');
        flash_set('success', 'All other active sessions have been signed out.');
        redirect_to('profile.php');
    } elseif ($action === 'enable_mfa') {
        $setupCode = trim((string) ($_POST['mfa_setup_code'] ?? ''));
        $confirmCode = trim((string) ($_POST['mfa_setup_code_confirm'] ?? ''));

        if (!preg_match('/^[0-9]{4}$/', $setupCode)) {
            $mfaErrors[] = 'MFA setup code must be exactly 4 digits (0-9).';
        } elseif ($setupCode !== $confirmCode) {
            $mfaErrors[] = 'The 4-digit MFA setup code and confirmation do not match.';
        } else {
            $codeHash = hash_user_password($setupCode);
            $stmt = $pdo->prepare(
                'UPDATE users
                 SET mfa_enabled = 1,
                     mfa_method = "SetupCode",
                     mfa_code_hash = :hash,
                     mfa_enrolled_at = NOW()
                 WHERE user_id = :uid'
            );
            $stmt->execute([':hash' => $codeHash, ':uid' => (int) $currentUser['user_id']]);
            $wasActive = ((int) $currentUser['mfa_enabled'] === 1) && !empty($currentUser['has_mfa_code']);
            audit_log(
                $pdo,
                'USER_UPDATED',
                $wasActive ? 'Updated 4-digit MFA setup code on own account.' : 'Enabled MFA with a personal 4-digit setup code.',
                'INFO'
            );
            flash_set(
                'success',
                $wasActive
                    ? 'Your 4-digit MFA setup code has been updated.'
                    : 'MFA enabled with your 4-digit setup code. You will use this code instead of Email OTP on future sign-ins.'
            );
            redirect_to('profile.php');
        }
    } elseif ($action === 'disable_mfa') {
        $stmt = $pdo->prepare(
            'UPDATE users
             SET mfa_enabled = 0,
                 mfa_method = "None",
                 mfa_code_hash = NULL,
                 mfa_enrolled_at = NULL
             WHERE user_id = :uid'
        );
        $stmt->execute([':uid' => (int) $currentUser['user_id']]);
        audit_log($pdo, 'USER_UPDATED', 'Disabled MFA on own account; reverted to Email OTP authentication.', 'INFO');
        flash_set('info', 'MFA disabled. Email OTP is now your main 2-step authentication.');
        redirect_to('profile.php');
    }
}

$assignedPerms = fetch_user_assigned_permissions($pdo, (int) $currentUser['user_id']);

// Active sessions for this user
$curSessionHash = hash('sha256', session_id());
$sessStmt = $pdo->prepare(
    'SELECT session_pk, session_token_hash, device_label, browser_family, os_family, ip_address, last_seen_at, expires_at
     FROM user_sessions
     WHERE user_id = :uid AND is_revoked = 0 AND expires_at > NOW()
     ORDER BY last_seen_at DESC'
);
$sessStmt->execute([':uid' => (int) $currentUser['user_id']]);
$activeSessions = $sessStmt->fetchAll();

// Last 5 security events for this account
$evStmt = $pdo->prepare(
    'SELECT action_type, severity, ip_address, description, created_at
     FROM audit_logs
     WHERE user_id = :uid OR target_user_id = :uid2
     ORDER BY log_id DESC
     LIMIT 5'
);
$evStmt->execute([':uid' => (int) $currentUser['user_id'], ':uid2' => (int) $currentUser['user_id']]);
$recentSecurityEvents = $evStmt->fetchAll();

$pwDays = !empty($currentUser['password_changed_at'])
    ? (int) floor((time() - strtotime((string) $currentUser['password_changed_at'])) / 86400)
    : null;

$pageStyles = ['assets/css/pages/profile.css'];
include APP_ROOT . '/includes/header.php';
?>

<div class="grid-two">
    <!-- Left Card: Avatar + Account Identity + Security Details -->
    <section class="card">
        <div class="card-header">
            <h2 class="card-title">Account Identity &amp; Clearance</h2>
            <?= render_badge('status', (string) $currentUser['account_status']) ?>
        </div>

        <!-- Profile Picture Block -->
        <div class="profile-avatar-block">
            <?= render_user_avatar($currentUser, 'avatar-xl') ?>
            <div style="flex:1;min-width:200px;">
                <div class="avatar-dropzone" id="avatarDropzone">
                    <p class="text-xs text-muted mb-2">
                        Upload JPEG, PNG, or WebP (max 2 MB). Photos are cropped to a square and stripped of metadata.
                    </p>
                    <div class="btn-row">
                        <label for="avatarFileInput" class="btn btn-secondary btn-sm" style="cursor:pointer;">
                            <?= svg_icon('upload', 'icon-xs') ?> Upload photo
                        </label>
                        <?php if (!empty($currentUser['avatar_path'])): ?>
                            <form method="post" action="<?= e(app_url('profile.php')) ?>" class="inline-form"
                                  data-confirm="Remove your profile photo?">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="remove_avatar">
                                <button type="submit" class="btn btn-ghost btn-sm text-danger">Remove photo</button>
                            </form>
                        <?php endif; ?>
                    </div>
                    <input type="file"
                           id="avatarFileInput"
                           accept="image/jpeg,image/png,image/webp"
                           class="is-hidden"
                           data-avatar-upload-url="<?= e(app_url('profile.php')) ?>">
                    <div id="avatarClientError" class="text-xs text-danger mt-1" role="alert"></div>
                </div>
            </div>
        </div>

        <?php if (!empty($avatarErrors)): ?>
            <div class="alert alert-error" role="alert">
                <span><?= e(implode(' ', $avatarErrors)) ?></span>
            </div>
        <?php endif; ?>

        <dl class="meta-list">
            <div class="meta-item">
                <dt>Full Name</dt>
                <dd><?= e($currentUser['full_name']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Employee Code</dt>
                <dd class="ts-mono"><?= e($currentUser['employee_code']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Username</dt>
                <dd class="ts-mono"><?= e($currentUser['username']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Email Address</dt>
                <dd><?= e($currentUser['email']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Assigned Role</dt>
                <dd><?= render_badge('role', (string) $currentUser['role']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Department</dt>
                <dd><?= render_badge('dept', (string) $currentUser['department_code'], (string) $currentUser['department_name']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>MFA Status</dt>
                <dd>
                    <?php
                    $hasMfaCode = !empty($currentUser['has_mfa_code']);
                    $mfaActive = ((int) $currentUser['mfa_enabled'] === 1) && $hasMfaCode;
                    ?>
                    <?php if (!empty($mfaErrors)): ?>
                        <div class="alert alert-error mb-2" role="alert">
                            <span><?= e(implode(' ', $mfaErrors)) ?></span>
                        </div>
                    <?php endif; ?>
                    <?php if ($mfaActive): ?>
                        <div class="btn-row" style="align-items:center; flex-wrap:wrap; gap:8px;">
                            <?= render_badge('status', 'Active', 'Enabled') ?>
                            <form method="post" action="<?= e(app_url('profile.php')) ?>" class="inline-form"
                                  data-confirm="Disable MFA? Email OTP will be used as your main authentication on next sign-in.">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="disable_mfa">
                                <button type="submit" class="btn btn-secondary btn-sm">Disable MFA (Use Email OTP)</button>
                            </form>
                        </div>
                        <details class="mt-2">
                            <summary class="text-xs text-muted" style="cursor:pointer;">Change 4-digit setup code</summary>
                            <form method="post" action="<?= e(app_url('profile.php')) ?>" class="mt-2" autocomplete="off">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="enable_mfa">
                                <div class="btn-row" style="gap:8px; flex-wrap:wrap; align-items:center;">
                                    <input type="password"
                                           name="mfa_setup_code"
                                           class="form-control"
                                           inputmode="numeric"
                                           pattern="[0-9]{4}"
                                           maxlength="4"
                                           required
                                           placeholder="New 4-digit code"
                                           style="width:145px;">
                                    <input type="password"
                                           name="mfa_setup_code_confirm"
                                           class="form-control"
                                           inputmode="numeric"
                                           pattern="[0-9]{4}"
                                           maxlength="4"
                                           required
                                           placeholder="Confirm code"
                                           style="width:135px;">
                                    <button type="submit" class="btn btn-primary btn-sm">Update Code</button>
                                </div>
                            </form>
                        </details>
                    <?php else: ?>
                        <div class="btn-row" style="align-items:center; margin-bottom:8px;">
                            <?= render_badge('status', 'Quarantined', 'Off (Using Email OTP)') ?>
                        </div>
                        <form method="post" action="<?= e(app_url('profile.php')) ?>" autocomplete="off">
                            <?= csrf_field() ?>
                            <input type="hidden" name="action" value="enable_mfa">
                            <div class="btn-row" style="gap:8px; flex-wrap:wrap; align-items:center;">
                                <input type="password"
                                       name="mfa_setup_code"
                                       class="form-control"
                                       inputmode="numeric"
                                       pattern="[0-9]{4}"
                                       maxlength="4"
                                       required
                                       placeholder="4-digit code"
                                       style="width:130px;">
                                <input type="password"
                                       name="mfa_setup_code_confirm"
                                       class="form-control"
                                       inputmode="numeric"
                                       pattern="[0-9]{4}"
                                       maxlength="4"
                                       required
                                       placeholder="Confirm code"
                                       style="width:130px;">
                                <button type="submit" class="btn btn-primary btn-sm">Enable MFA</button>
                            </div>
                            <p class="text-xs text-muted mt-1" style="margin-bottom:0;">
                                Set a 4-digit setup code to sign in immediately without waiting for Email OTP. Leave off to use Email OTP.
                            </p>
                        </form>
                    <?php endif; ?>
                </dd>
            </div>
            <div class="meta-item">
                <dt>Password Age</dt>
                <dd>
                    <?= format_timestamp_html($currentUser['password_changed_at']) ?>
                    <?php if ($pwDays !== null && $pwDays > 90): ?>
                        <span class="badge badge-confidential ml-1"><?= e($pwDays) ?>d old — Rotation Recommended</span>
                    <?php elseif ($pwDays !== null): ?>
                        <span class="text-xs text-muted">(<?= e($pwDays) ?> days old)</span>
                    <?php endif; ?>
                </dd>
            </div>
            <div class="meta-item">
                <dt>Last Successful Login</dt>
                <dd><?= format_timestamp_html($currentUser['last_login_at']) ?> &middot; <span class="ts-mono"><?= e(mask_ip_address($currentUser['last_login_ip'] ?? null, (string) $currentUser['role'], true)) ?></span></dd>
            </div>
        </dl>

        <!-- Active Sessions -->
        <div class="sessions-block">
            <div class="card-header mb-2">
                <h3 class="sessions-heading mb-0">Active Sessions (<?= e(count($activeSessions)) ?>)</h3>
                <?php if (count($activeSessions) > 1): ?>
                    <form method="post" action="<?= e(app_url('profile.php')) ?>" class="inline-form"
                          data-confirm="Sign out all other active sessions?">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="revoke_other_sessions">
                        <button type="submit" class="btn btn-secondary btn-sm">Revoke all others</button>
                    </form>
                <?php endif; ?>
            </div>
            <ul class="sessions-list">
                <?php if (empty($activeSessions)): ?>
                    <li class="text-xs text-muted">No active tracked sessions found.</li>
                <?php else: ?>
                    <?php foreach ($activeSessions as $sess): ?>
                        <?php $isCurrent = hash_equals($curSessionHash, (string) $sess['session_token_hash']); ?>
                        <li class="session-item">
                            <div>
                                <div class="session-device">
                                    <strong><?= e($sess['device_label']) ?></strong>
                                    <?php if ($isCurrent): ?>
                                        <?= render_badge('status', 'Active', 'Current') ?>
                                    <?php endif; ?>
                                </div>
                                <div class="session-meta">
                                    <span class="ts-mono"><?= e(mask_ip_address($sess['ip_address'], (string) $currentUser['role'], true)) ?></span>
                                    &middot; Last seen <?= format_timestamp_html($sess['last_seen_at']) ?>
                                </div>
                            </div>
                            <?php if (!$isCurrent): ?>
                                <form method="post" action="<?= e(app_url('profile.php')) ?>" class="inline-form">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="revoke_session">
                                    <input type="hidden" name="session_pk" value="<?= e($sess['session_pk']) ?>">
                                    <button type="submit" class="btn btn-danger btn-sm">Revoke</button>
                                </form>
                            <?php endif; ?>
                        </li>
                    <?php endforeach; ?>
                <?php endif; ?>
            </ul>
        </div>
    </section>

    <!-- Right Column: Password Change + Last 5 Security Events -->
    <div class="side-stack">
        <section class="card mb-0">
            <div class="card-header">
                <div>
                    <h2 class="card-title">Change Password</h2>
                    <p class="card-subtitle">All other active sessions will be signed out after your password is changed.</p>
                </div>
            </div>

            <?php if (!empty($pwErrors)): ?>
                <div class="alert alert-error" role="alert">
                    <div>
                        <strong>Password update failed:</strong>
                        <ul class="mt-2 mb-0">
                            <?php foreach ($pwErrors as $err): ?>
                                <li><?= e($err) ?></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                </div>
            <?php endif; ?>

            <form method="post" action="<?= e(app_url('profile.php')) ?>" data-password-confirm autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="change_password">

                <div class="form-group">
                    <label class="form-label" for="current_password">Current Password <span class="required-mark">*</span></label>
                    <div class="btn-row" style="flex-wrap:nowrap;">
                        <input type="password" id="current_password" name="current_password" class="form-control" required>
                        <button type="button" class="btn btn-secondary btn-sm" data-toggle-pw="current_password" aria-pressed="false">Show</button>
                    </div>
                </div>

                <div class="form-group">
                    <label class="form-label" for="new_password">New Password <span class="required-mark">*</span></label>
                    <div class="btn-row" style="flex-wrap:nowrap;">
                        <input type="password"
                               id="new_password"
                               name="new_password"
                               class="form-control"
                               data-strength-meter="pwStrengthBar"
                               data-pw-new
                               minlength="<?= e(PASSWORD_MIN_LENGTH) ?>"
                               required>
                        <button type="button" class="btn btn-secondary btn-sm" data-toggle-pw="new_password" aria-pressed="false">Show</button>
                    </div>
                    <div class="strength-meter"><div id="pwStrengthBar" class="strength-bar"></div></div>
                    <ul class="policy-list" data-policy-for="new_password">
                        <li data-rule="length">At least <?= e(PASSWORD_MIN_LENGTH) ?> characters</li>
                        <li data-rule="upper">One uppercase letter (A–Z)</li>
                        <li data-rule="lower">One lowercase letter (a–z)</li>
                        <li data-rule="number">One digit (0–9)</li>
                        <li data-rule="special">One special character (!@#$%...)</li>
                    </ul>
                </div>

                <div class="form-group">
                    <label class="form-label" for="confirm_password">Confirm New Password <span class="required-mark">*</span></label>
                    <div class="btn-row" style="flex-wrap:nowrap;">
                        <input type="password" id="confirm_password" name="confirm_password" class="form-control" data-pw-confirm required>
                        <button type="button" class="btn btn-secondary btn-sm" data-toggle-pw="confirm_password" aria-pressed="false">Show</button>
                    </div>
                    <span id="pwMatchIndicator" class="text-xs" aria-live="polite"></span>
                </div>

                <button type="submit" class="btn btn-primary">
                    <?= svg_icon('key', 'icon-xs') ?> Update Password Securely
                </button>
            </form>
        </section>

        <!-- Last 5 Security Events -->
        <section class="card mb-0">
            <div class="card-header">
                <h2 class="card-title">Recent Account Security Events</h2>
            </div>
            <?php if (empty($recentSecurityEvents)): ?>
                <p class="text-xs text-muted">No recent security events recorded for this account.</p>
            <?php else: ?>
                <ul class="events-feed">
                    <?php foreach ($recentSecurityEvents as $ev): ?>
                        <li class="event-row event-row--<?= e(strtolower($ev['severity'])) ?>">
                            <div class="event-row-top">
                                <span class="event-action"><?= e($ev['action_type']) ?></span>
                                <?= render_badge('severity', (string) $ev['severity']) ?>
                                <span class="event-time"><?= format_timestamp_html($ev['created_at']) ?></span>
                            </div>
                            <div class="event-row-meta">
                                <span><?= e($ev['description']) ?></span>
                                <span class="ts-mono"><?= e(mask_ip_address($ev['ip_address'], (string) $currentUser['role'], true)) ?></span>
                            </div>
                        </li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </section>
    </div>
</div>

<!-- Explicit Restricted Permissions Table -->
<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Explicitly Assigned Document Clearances</h2>
            <p class="card-subtitle">Restricted or cross-departmental documents explicitly granted to your account.</p>
        </div>
        <a href="<?= e(app_url('documents/index.php?tab=locked')) ?>" class="btn btn-secondary btn-sm">
            <?= svg_icon('key', 'icon-xs') ?> Request access
        </a>
    </div>
    <div class="table-wrap">
        <table class="data-table data-table--responsive">
            <thead>
                <tr>
                    <th scope="col">Document</th>
                    <th scope="col">Classification</th>
                    <th scope="col">Permissions</th>
                    <th scope="col">Granted By</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Action</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($assignedPerms)): ?>
                <tr>
                    <td colspan="6" class="empty-cell">
                        <div class="empty-panel">
                            <p>No explicit Restricted document permissions are assigned to your account.</p>
                            <a href="<?= e(app_url('documents/index.php?tab=locked')) ?>" class="btn btn-secondary btn-sm">Browse Clearance-Locked Records</a>
                        </div>
                    </td>
                </tr>
            <?php else: ?>
                <?php foreach ($assignedPerms as $perm): ?>
                    <?php $expired = $perm['expires_at'] !== null && strtotime((string) $perm['expires_at']) <= time(); ?>
                    <tr>
                        <td data-label="Document">
                            <span class="doc-title-link"><?= e($perm['title']) ?></span>
                            <span class="cell-sub doc-code-nowrap"><?= e($perm['document_code']) ?> &middot; <?= e($perm['department_code']) ?></span>
                        </td>
                        <td data-label="Classification"><?= render_badge('classification', (string) $perm['classification']) ?></td>
                        <td data-label="Permissions">
                            <?= (int) $perm['can_view'] === 1 ? '<span class="badge badge-internal">View</span> ' : '' ?>
                            <?= (int) $perm['can_download'] === 1 ? '<span class="badge badge-public">Download</span>' : '' ?>
                        </td>
                        <td data-label="Granted By"><?= e($perm['granted_by_name']) ?></td>
                        <td data-label="Expires">
                            <?php if ($perm['expires_at'] === null): ?>
                                Never
                            <?php elseif ($expired): ?>
                                <?= render_badge('status', 'Quarantined', 'Expired') ?>
                            <?php else: ?>
                                <?= format_timestamp_html($perm['expires_at']) ?>
                            <?php endif; ?>
                        </td>
                        <td data-label="Action">
                            <?php if (!$expired): ?>
                                <a href="<?= e(app_url('documents/view.php?id=' . $perm['document_id'])) ?>" class="btn btn-secondary btn-sm">Open</a>
                            <?php else: ?>
                                <span class="text-xs text-muted">Revoked (Expired)</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<!-- Square Avatar Cropper Modal (CSP-safe, vanilla JS canvas) -->
<div class="modal-backdrop is-hidden" id="avatarCropModal" role="dialog" aria-modal="true" aria-labelledby="avatarCropTitle">
    <div class="modal-card">
        <div class="modal-header">
            <h2 id="avatarCropTitle" class="card-title">Crop Profile Photo</h2>
        </div>
        <div class="cropper-stage">
            <canvas id="avatarCropCanvas" class="cropper-canvas" width="240" height="240"></canvas>
        </div>
        <div class="form-group">
            <label for="avatarZoomRange" class="form-label text-xs">Zoom</label>
            <input type="range" id="avatarZoomRange" min="1" max="3" step="0.05" value="1" class="form-control">
        </div>
        <div class="btn-row" style="justify-content:flex-end;">
            <button type="button" class="btn btn-secondary btn-sm" id="avatarCropCancel">Cancel</button>
            <button type="button" class="btn btn-primary btn-sm" id="avatarCropSave">Save Photo</button>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
