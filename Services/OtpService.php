<?php
/**
 * SecureDocs - Email OTP (One-Time Password) Service
 * Generates, hashes, emails, and verifies 6-digit login OTP codes.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Masks an email address for safe display in the login OTP popup (e.g., jo***@gmail.com).
 */
function otp_mask_email(string $email): string
{
    $parts = explode('@', $email, 2);
    if (count($parts) !== 2) {
        return '***';
    }
    [$local, $domain] = $parts;
    $len = strlen($local);
    if ($len <= 2) {
        $maskedLocal = substr($local, 0, 1) . str_repeat('*', max(1, $len - 1));
    } else {
        $maskedLocal = substr($local, 0, 2) . str_repeat('*', min(5, $len - 2));
    }
    return $maskedLocal . '@' . $domain;
}

/**
 * Generates a numeric OTP, stores its SHA-256 hash in `user_otps`, and sends it via Gmail SMTP.
 * When `$forceResend` is false, reuses any active unexpired OTP for the user instead of issuing a new one.
 *
 * @param array<string, mixed> $user
 * @return array{ok: bool, reused?: bool, masked_email?: string, expires_at?: int, expires_minutes?: int, cooldown_remaining?: int, error?: string}
 */
function otp_send_login_code(PDO $pdo, array $user, bool $forceResend = false): array
{
    $userId = (int) $user['user_id'];
    $email = trim((string) ($user['email'] ?? ''));
    $fullName = trim((string) ($user['full_name'] ?? $user['username'] ?? 'User'));

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return [
            'ok'    => false,
            'error' => 'Your account does not have a valid email address configured for OTP.',
        ];
    }

    // Reuse an existing active, unexpired OTP on normal login so re-logins after logout use the same OTP
    if (!$forceResend) {
        $activeStmt = $pdo->prepare(
            'SELECT otp_id, sent_to_email, expires_at,
                    TIMESTAMPDIFF(SECOND, NOW(), expires_at) AS seconds_remaining
             FROM user_otps
             WHERE user_id = :uid
               AND purpose = "LOGIN"
               AND used_at IS NULL
               AND expires_at > NOW()
               AND attempts < :max_att
             ORDER BY otp_id DESC
             LIMIT 1'
        );
        $activeStmt->bindValue(':uid', $userId, PDO::PARAM_INT);
        $activeStmt->bindValue(':max_att', (int) OTP_MAX_ATTEMPTS, PDO::PARAM_INT);
        $activeStmt->execute();
        $activeOtp = $activeStmt->fetch();

        if ($activeOtp) {
            $secondsRemaining = max(1, (int) ($activeOtp['seconds_remaining'] ?? (OTP_EXPIRY_MINUTES * 60)));
            return [
                'ok'           => true,
                'reused'       => true,
                'masked_email' => otp_mask_email((string) ($activeOtp['sent_to_email'] ?: $email)),
                'expires_at'   => time() + $secondsRemaining,
            ];
        }
    }

    // Enforce resend cooldown
    $coolStmt = $pdo->prepare(
        'SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS elapsed
         FROM user_otps
         WHERE user_id = :uid AND purpose = "LOGIN" AND used_at IS NULL
         ORDER BY otp_id DESC
         LIMIT 1'
    );
    $coolStmt->execute([':uid' => $userId]);
    $elapsed = $coolStmt->fetchColumn();
    if ($elapsed !== false && (int) $elapsed < OTP_RESEND_COOLDOWN_SECONDS) {
        $wait = OTP_RESEND_COOLDOWN_SECONDS - (int) $elapsed;
        return [
            'ok'                 => false,
            'cooldown_remaining' => $wait,
            'error'              => sprintf('Please wait %d second(s) before requesting another OTP.', $wait),
        ];
    }

    // Generate cryptographically secure numeric OTP
    $length = max(4, (int) OTP_CODE_LENGTH);
    $max = (10 ** $length) - 1;
    $code = str_pad((string) random_int(0, $max), $length, '0', STR_PAD_LEFT);
    $otpHash = hash('sha256', $userId . '|' . $code);
    $expiryMins = max(1, (int) OTP_EXPIRY_MINUTES);
    $ip = function_exists('get_client_ip') ? get_client_ip() : ($_SERVER['REMOTE_ADDR'] ?? '');

    // Invalidate previous active login OTPs for this user
    $invStmt = $pdo->prepare(
        'UPDATE user_otps SET used_at = NOW() WHERE user_id = :uid AND purpose = "LOGIN" AND used_at IS NULL'
    );
    $invStmt->execute([':uid' => $userId]);

    $insStmt = $pdo->prepare(
        'INSERT INTO user_otps (user_id, otp_hash, purpose, sent_to_email, expires_at, ip_address)
         VALUES (:uid, :hash, "LOGIN", :email, DATE_ADD(NOW(), INTERVAL :mins MINUTE), :ip)'
    );
    $insStmt->bindValue(':uid', $userId, PDO::PARAM_INT);
    $insStmt->bindValue(':hash', $otpHash, PDO::PARAM_STR);
    $insStmt->bindValue(':email', $email, PDO::PARAM_STR);
    $insStmt->bindValue(':mins', $expiryMins, PDO::PARAM_INT);
    $insStmt->bindValue(':ip', $ip, PDO::PARAM_STR);
    $insStmt->execute();
    $otpId = (int) $pdo->lastInsertId();

    $safeName = htmlspecialchars($fullName, ENT_QUOTES, 'UTF-8');
    $safeCode = htmlspecialchars($code, ENT_QUOTES, 'UTF-8');
    $subject = APP_NAME . ' — Your Login Verification Code (' . $code . ')';

    $htmlBody = <<<HTML
<!DOCTYPE html>
<html lang="en">
<body style="font-family:Segoe UI,Arial,sans-serif;background:#f4f6f9;padding:24px;color:#0f172a;">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:10px;padding:28px;border:1px solid #e2e8f0;">
    <h2 style="margin:0 0 8px;color:#0f172a;">SecureDocs Login Verification</h2>
    <p style="margin:0 0 16px;color:#475569;font-size:14px;">Hello {$safeName},</p>
    <p style="margin:0 0 18px;color:#334155;font-size:14px;">
      Use the one-time password (OTP) below to complete your sign-in to <strong>SecureDocs</strong>:
    </p>
    <div style="background:#f1f5f9;border:1px dashed #94a3b8;border-radius:8px;padding:16px;text-align:center;margin:0 0 18px;">
      <span style="font-size:28px;font-weight:700;letter-spacing:6px;color:#1d4ed8;font-family:Consolas,monospace;">{$safeCode}</span>
    </div>
    <p style="margin:0 0 8px;color:#475569;font-size:13px;">
      This code expires in <strong>{$expiryMins} minutes</strong>.
    </p>
    <p style="margin:0;color:#64748b;font-size:12px;">
      If you did not attempt to sign in, please ignore this email or contact your System Administrator.
    </p>
  </div>
</body>
</html>
HTML;

    $textBody = "SecureDocs Login Verification\n\n"
        . "Hello {$fullName},\n\n"
        . "Your one-time password (OTP) is: {$code}\n"
        . "This code expires in {$expiryMins} minutes.\n";

    $mailResult = send_smtp_email($email, $fullName, $subject, $htmlBody, $textBody);
    if (!$mailResult['ok']) {
        // Mark this OTP as used so it doesn't linger if delivery failed
        $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE otp_id = :id')->execute([':id' => $otpId]);
        audit_log(
            $pdo,
            'LOGIN_FAILED',
            sprintf('Failed to deliver login OTP email to %s: %s', $email, $mailResult['error'] ?? 'SMTP error'),
            'WARNING',
            null,
            $userId,
            (string) $user['username']
        );
        return ['ok' => false, 'error' => $mailResult['error'] ?? 'Failed to send OTP email.'];
    }

    audit_log(
        $pdo,
        'USER_UPDATED',
        sprintf('Sent login OTP verification email to %s from IP %s.', otp_mask_email($email), $ip),
        'INFO',
        null,
        $userId,
        (string) $user['username']
    );

    return [
        'ok'              => true,
        'masked_email'    => otp_mask_email($email),
        'expires_minutes' => $expiryMins,
    ];
}

/**
 * Verifies a user-submitted numeric login OTP code.
 *
 * @return array{ok: bool, error?: string, expired?: bool}
 */
function otp_verify_login_code(PDO $pdo, int $userId, string $submittedCode): array
{
    $length = max(4, (int) OTP_CODE_LENGTH);
    $code = preg_replace('/\s+/', '', trim($submittedCode)) ?? '';
    if (!preg_match('/^\d{' . $length . '}$/', $code)) {
        return ['ok' => false, 'error' => sprintf('Please enter the %d-digit numeric OTP sent to your email.', $length)];
    }

    $stmt = $pdo->prepare(
        'SELECT otp_id, otp_hash, attempts, expires_at
         FROM user_otps
         WHERE user_id = :uid AND purpose = "LOGIN" AND used_at IS NULL
         ORDER BY otp_id DESC
         LIMIT 1'
    );
    $stmt->execute([':uid' => $userId]);
    $row = $stmt->fetch();

    if (!$row) {
        return ['ok' => false, 'expired' => true, 'error' => 'No active OTP found. Please click Resend OTP to get a new code.'];
    }

    if (strtotime((string) $row['expires_at']) <= time()) {
        $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE otp_id = :id')->execute([':id' => (int) $row['otp_id']]);
        return ['ok' => false, 'expired' => true, 'error' => 'This OTP has expired. Please click Resend OTP to receive a new one.'];
    }

    if ((int) $row['attempts'] >= OTP_MAX_ATTEMPTS) {
        $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE otp_id = :id')->execute([':id' => (int) $row['otp_id']]);
        return ['ok' => false, 'expired' => true, 'error' => 'Too many incorrect OTP attempts. Please request a new OTP.'];
    }

    $expectedHash = (string) $row['otp_hash'];
    $actualHash = hash('sha256', $userId . '|' . $code);

    if (!hash_equals($expectedHash, $actualHash)) {
        $newAttempts = ((int) $row['attempts']) + 1;
        $pdo->prepare('UPDATE user_otps SET attempts = :att WHERE otp_id = :id')
            ->execute([':att' => $newAttempts, ':id' => (int) $row['otp_id']]);
        $remaining = max(0, OTP_MAX_ATTEMPTS - $newAttempts);
        return [
            'ok'    => false,
            'error' => sprintf('Invalid OTP code. (%d attempt(s) remaining)', $remaining),
        ];
    }

    // Keep the OTP active until it expires, exceeds max attempts, or is replaced by Resend OTP
    // so a user who gets logged out can sign back in using the same OTP.
    if ((int) $row['attempts'] > 0) {
        $pdo->prepare('UPDATE user_otps SET attempts = 0 WHERE otp_id = :id')->execute([':id' => (int) $row['otp_id']]);
    }
    return ['ok' => true];
}

/**
 * Generates and emails a one-time 6-digit OTP for profile security verification
 * (enabling MFA setup code or unlocking profile modifications when MFA is off).
 *
 * @param array<string, mixed> $user
 * @return array{ok: bool, masked_email?: string, expires_minutes?: int, cooldown_remaining?: int, error?: string}
 */
function otp_send_profile_code(PDO $pdo, array $user, string $actionLabel = 'profile security verification'): array
{
    $userId = (int) $user['user_id'];
    $email = trim((string) ($user['email'] ?? ''));
    $fullName = trim((string) ($user['full_name'] ?? $user['username'] ?? 'User'));

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return [
            'ok'    => false,
            'error' => 'Your account does not have a valid email address configured for OTP.',
        ];
    }

    // Enforce resend cooldown
    $coolStmt = $pdo->prepare(
        'SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS elapsed
         FROM user_otps
         WHERE user_id = :uid AND purpose = "VERIFY_EMAIL" AND used_at IS NULL
         ORDER BY otp_id DESC
         LIMIT 1'
    );
    $coolStmt->execute([':uid' => $userId]);
    $elapsed = $coolStmt->fetchColumn();
    if ($elapsed !== false && (int) $elapsed < OTP_RESEND_COOLDOWN_SECONDS) {
        $wait = OTP_RESEND_COOLDOWN_SECONDS - (int) $elapsed;
        return [
            'ok'                 => false,
            'cooldown_remaining' => $wait,
            'error'              => sprintf('Please wait %d second(s) before requesting another OTP.', $wait),
        ];
    }

    $length = max(4, (int) OTP_CODE_LENGTH);
    $max = (10 ** $length) - 1;
    $code = str_pad((string) random_int(0, $max), $length, '0', STR_PAD_LEFT);
    $otpHash = hash('sha256', $userId . '|VERIFY_EMAIL|' . $code);
    $expiryMins = max(1, (int) OTP_EXPIRY_MINUTES);
    $ip = function_exists('get_client_ip') ? get_client_ip() : ($_SERVER['REMOTE_ADDR'] ?? '');

    // Invalidate previous active profile verification OTPs for this user
    $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE user_id = :uid AND purpose = "VERIFY_EMAIL" AND used_at IS NULL')
        ->execute([':uid' => $userId]);

    $insStmt = $pdo->prepare(
        'INSERT INTO user_otps (user_id, otp_hash, purpose, sent_to_email, expires_at, ip_address)
         VALUES (:uid, :hash, "VERIFY_EMAIL", :email, DATE_ADD(NOW(), INTERVAL :mins MINUTE), :ip)'
    );
    $insStmt->bindValue(':uid', $userId, PDO::PARAM_INT);
    $insStmt->bindValue(':hash', $otpHash, PDO::PARAM_STR);
    $insStmt->bindValue(':email', $email, PDO::PARAM_STR);
    $insStmt->bindValue(':mins', $expiryMins, PDO::PARAM_INT);
    $insStmt->bindValue(':ip', $ip, PDO::PARAM_STR);
    $insStmt->execute();
    $otpId = (int) $pdo->lastInsertId();

    $safeName = htmlspecialchars($fullName, ENT_QUOTES, 'UTF-8');
    $safeCode = htmlspecialchars($code, ENT_QUOTES, 'UTF-8');
    $safePurpose = htmlspecialchars($actionLabel, ENT_QUOTES, 'UTF-8');
    $subject = APP_NAME . ' — Security Verification Code (' . $code . ')';

    $htmlBody = <<<HTML
<!DOCTYPE html>
<html lang="en">
<body style="font-family:Segoe UI,Arial,sans-serif;background:#f4f6f9;padding:24px;color:#0f172a;">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:10px;padding:28px;border:1px solid #e2e8f0;">
    <h2 style="margin:0 0 8px;color:#0f172a;">SecureDocs Security Verification</h2>
    <p style="margin:0 0 16px;color:#475569;font-size:14px;">Hello {$safeName},</p>
    <p style="margin:0 0 18px;color:#334155;font-size:14px;">
      Use the one-time password (OTP) below to authorize <strong>{$safePurpose}</strong> on your <strong>SecureDocs</strong> account:
    </p>
    <div style="background:#f1f5f9;border:1px dashed #94a3b8;border-radius:8px;padding:16px;text-align:center;margin:0 0 18px;">
      <span style="font-size:28px;font-weight:700;letter-spacing:6px;color:#1d4ed8;font-family:Consolas,monospace;">{$safeCode}</span>
    </div>
    <p style="margin:0 0 8px;color:#475569;font-size:13px;">
      This code expires in <strong>{$expiryMins} minutes</strong> and can only be used once.
    </p>
    <p style="margin:0;color:#64748b;font-size:12px;">
      If you did not request this verification, please change your password immediately or contact your System Administrator.
    </p>
  </div>
</body>
</html>
HTML;

    $textBody = "SecureDocs Security Verification\n\n"
        . "Hello {$fullName},\n\n"
        . "Your one-time password (OTP) for {$actionLabel} is: {$code}\n"
        . "This code expires in {$expiryMins} minutes and can only be used once.\n";

    $mailResult = send_smtp_email($email, $fullName, $subject, $htmlBody, $textBody);
    if (!$mailResult['ok']) {
        $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE otp_id = :id')->execute([':id' => $otpId]);
        audit_log(
            $pdo,
            'USER_UPDATED',
            sprintf('Failed to deliver profile verification OTP email to %s: %s', $email, $mailResult['error'] ?? 'SMTP error'),
            'WARNING',
            null,
            $userId,
            (string) $user['username']
        );
        return ['ok' => false, 'error' => $mailResult['error'] ?? 'Failed to send OTP email.'];
    }

    audit_log(
        $pdo,
        'USER_UPDATED',
        sprintf('Sent profile verification OTP email (%s) to %s from IP %s.', $actionLabel, otp_mask_email($email), $ip),
        'INFO',
        null,
        $userId,
        (string) $user['username']
    );

    return [
        'ok'              => true,
        'masked_email'    => otp_mask_email($email),
        'expires_minutes' => $expiryMins,
    ];
}

/**
 * Verifies and consumes a one-time profile security OTP code.
 *
 * @return array{ok: bool, error?: string, expired?: bool}
 */
function otp_verify_profile_code(PDO $pdo, int $userId, string $submittedCode): array
{
    $length = max(4, (int) OTP_CODE_LENGTH);
    $code = preg_replace('/\s+/', '', trim($submittedCode)) ?? '';
    if (!preg_match('/^\d{' . $length . '}$/', $code)) {
        return ['ok' => false, 'error' => sprintf('Please enter the %d-digit numeric OTP sent to your email.', $length)];
    }

    $stmt = $pdo->prepare(
        'SELECT otp_id, otp_hash, attempts, expires_at
         FROM user_otps
         WHERE user_id = :uid AND purpose = "VERIFY_EMAIL" AND used_at IS NULL
         ORDER BY otp_id DESC
         LIMIT 1'
    );
    $stmt->execute([':uid' => $userId]);
    $row = $stmt->fetch();

    if (!$row) {
        return ['ok' => false, 'expired' => true, 'error' => 'No active verification OTP found. Please request a new OTP.'];
    }

    if (strtotime((string) $row['expires_at']) <= time()) {
        $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE otp_id = :id')->execute([':id' => (int) $row['otp_id']]);
        return ['ok' => false, 'expired' => true, 'error' => 'This OTP has expired. Please request a new one.'];
    }

    if ((int) $row['attempts'] >= OTP_MAX_ATTEMPTS) {
        $pdo->prepare('UPDATE user_otps SET used_at = NOW() WHERE otp_id = :id')->execute([':id' => (int) $row['otp_id']]);
        return ['ok' => false, 'expired' => true, 'error' => 'Too many incorrect OTP attempts. Please request a new OTP.'];
    }

    $expectedHash = (string) $row['otp_hash'];
    $actualHash = hash('sha256', $userId . '|VERIFY_EMAIL|' . $code);

    if (!hash_equals($expectedHash, $actualHash)) {
        $newAttempts = ((int) $row['attempts']) + 1;
        $pdo->prepare('UPDATE user_otps SET attempts = :att WHERE otp_id = :id')
            ->execute([':att' => $newAttempts, ':id' => (int) $row['otp_id']]);
        $remaining = max(0, OTP_MAX_ATTEMPTS - $newAttempts);
        return [
            'ok'    => false,
            'error' => sprintf('Invalid OTP code. (%d attempt(s) remaining)', $remaining),
        ];
    }

    // Consume OTP immediately on success
    $pdo->prepare('UPDATE user_otps SET used_at = NOW(), attempts = 0 WHERE otp_id = :id')
        ->execute([':id' => (int) $row['otp_id']]);
    return ['ok' => true];
}
