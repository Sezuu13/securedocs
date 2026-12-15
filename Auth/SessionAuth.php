<?php
/**
 * SecureDocs - Authentication, Password Policy & Session Lifecycle
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Checks whether the current session contains an authenticated user.
 */
function is_logged_in(): bool
{
    return !empty($_SESSION['user_id']) && !empty($_SESSION['role']);
}

/**
 * Destroys the active PHP session completely and expires the session cookie.
 */
function destroy_secure_session(): void
{
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            [
                'expires'  => time() - 42000,
                'path'     => $params['path'],
                'domain'   => $params['domain'],
                'secure'   => (bool) $params['secure'],
                'httponly' => (bool) $params['httponly'],
                'samesite' => $params['samesite'] ?? 'Strict',
            ]
        );
    }

    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
}

/**
 * Returns the live authenticated user record from the database (refreshed per request
 * so deactivation, lockouts, or role changes take effect immediately).
 *
 * @return array<string, mixed>|null
 */
function current_user(): ?array
{
    static $cached = false;
    static $userRow = null;

    if ($cached) {
        return $userRow;
    }

    if (!is_logged_in()) {
        $cached = true;
        return null;
    }

    $pdo = get_db();
    try {
        $stmt = $pdo->prepare(
            'SELECT u.user_id, u.employee_code, u.username, u.email, u.full_name,
                    u.role, u.department_id, u.account_status, u.last_login_at,
                    u.last_login_ip, u.password_changed_at, u.must_change_password,
                    u.mfa_enabled, u.mfa_method, u.mfa_enrolled_at,
                    (u.mfa_code_hash IS NOT NULL AND u.mfa_code_hash <> "") AS has_mfa_code,
                    u.avatar_path, u.avatar_updated_at, u.theme_preference,
                    d.department_code, d.department_name
             FROM users u
             INNER JOIN departments d ON d.department_id = u.department_id
             WHERE u.user_id = :user_id
             LIMIT 1'
        );
        $stmt->execute([':user_id' => (int) $_SESSION['user_id']]);
        $row = $stmt->fetch();
    } catch (Throwable $e) {
        $stmt = $pdo->prepare(
            'SELECT u.user_id, u.employee_code, u.username, u.email, u.full_name,
                    u.role, u.department_id, u.account_status, u.last_login_at,
                    u.last_login_ip, u.password_changed_at, u.must_change_password,
                    u.mfa_enabled, u.mfa_method, u.mfa_enrolled_at,
                    d.department_code, d.department_name
             FROM users u
             INNER JOIN departments d ON d.department_id = u.department_id
             WHERE u.user_id = :user_id
             LIMIT 1'
        );
        $stmt->execute([':user_id' => (int) $_SESSION['user_id']]);
        $row = $stmt->fetch();
    }

    if (!$row || $row['account_status'] !== 'Active') {
        $cached = true;
        return null;
    }

    $_SESSION['role']          = $row['role'];
    $_SESSION['department_id'] = (int) $row['department_id'];
    $_SESSION['username']      = $row['username'];
    $_SESSION['full_name']     = $row['full_name'];

    $cached = true;
    $userRow = $row;
    return $userRow;
}

/**
 * Establishes an authenticated session after credential verification.
 * Regenerates session ID and rotates CSRF token to defeat session fixation.
 *
 * @param array<string, mixed> $user
 */
function complete_user_login(PDO $pdo, array $user): void
{
    session_regenerate_id(true);
    csrf_rotate();

    $_SESSION['user_id']       = (int) $user['user_id'];
    $_SESSION['username']      = (string) $user['username'];
    $_SESSION['full_name']     = (string) $user['full_name'];
    $_SESSION['role']          = (string) $user['role'];
    $_SESSION['department_id'] = (int) $user['department_id'];
    $_SESSION['last_activity'] = time();
    $_SESSION['login_time']    = time();
    $_SESSION['ua_hash']       = hash('sha256', get_user_agent());

    $stmt = $pdo->prepare(
        'UPDATE users
         SET failed_login_count = 0,
             locked_until = NULL,
             account_status = "Active",
             last_login_at = NOW(),
             last_login_ip = :ip
         WHERE user_id = :user_id'
    );
    $stmt->execute([
        ':ip'      => get_client_ip(),
        ':user_id' => (int) $user['user_id'],
    ]);

    record_login_attempt($pdo, (string) $user['username'], true, (int) $user['user_id'], null);
    register_user_session($pdo, (int) $user['user_id']);

    audit_log(
        $pdo,
        'LOGIN_SUCCESS',
        sprintf('User %s (%s) authenticated successfully.', $user['username'], $user['role']),
        'INFO',
        null,
        (int) $user['user_id'],
        (string) $user['username']
    );
}

/**
 * Hashes a plaintext password using PASSWORD_HASH_ALGO (BCRYPT cost=12).
 */
function hash_user_password(string $plainPassword): string
{
    return password_hash($plainPassword, PASSWORD_HASH_ALGO, PASSWORD_HASH_OPTIONS);
}

/**
 * Validates password complexity policy server-side.
 *
 * @return string[] List of unmet policy requirements (empty array when valid)
 */
function validate_password_strength(string $password, string $username = ''): array
{
    $errors = [];
    if (strlen($password) < PASSWORD_MIN_LENGTH) {
        $errors[] = 'Password must be at least ' . PASSWORD_MIN_LENGTH . ' characters long.';
    }
    if (!preg_match('/[A-Z]/', $password)) {
        $errors[] = 'Password must include at least one uppercase letter (A-Z).';
    }
    if (!preg_match('/[a-z]/', $password)) {
        $errors[] = 'Password must include at least one lowercase letter (a-z).';
    }
    if (!preg_match('/[0-9]/', $password)) {
        $errors[] = 'Password must include at least one number (0-9).';
    }
    if (!preg_match('/[^A-Za-z0-9]/', $password)) {
        $errors[] = 'Password must include at least one special character (e.g., !@#$%^&*).';
    }
    if ($username !== '' && stripos($password, $username) !== false) {
        $errors[] = 'Password must not contain your username.';
    }
    return $errors;
}

/**
 * Validates login credentials with IP throttling, constant-time dummy verification,
 * inactive/locked checks, and per-account lockout tracking.
 *
 * @return array{ok: bool, error?: string, must_change_password?: bool}
 */
function attempt_user_login(PDO $pdo, string $enteredUsername, string $password): array
{
    $ip = get_client_ip();

    if ($enteredUsername === '' || $password === '' || strlen($enteredUsername) > 100 || strlen($password) > 255) {
        return ['ok' => false, 'error' => 'Please enter both your username and password.'];
    }

    $ipStmt = $pdo->prepare(
        'SELECT COUNT(*) FROM login_attempts
         WHERE ip_address = :ip
           AND was_successful = 0
           AND attempted_at >= DATE_SUB(NOW(), INTERVAL :win MINUTE)'
    );
    $ipStmt->bindValue(':ip', $ip, PDO::PARAM_STR);
    $ipStmt->bindValue(':win', LOCKOUT_MINUTES, PDO::PARAM_INT);
    $ipStmt->execute();
    $ipFailures = (int) $ipStmt->fetchColumn();

    if ($ipFailures >= MAX_IP_FAILED_ATTEMPTS) {
        record_login_attempt($pdo, $enteredUsername, false, null, 'IP brute-force throttle');
        audit_log(
            $pdo,
            'LOGIN_FAILED',
            sprintf('Blocked login from IP %s due to IP brute-force threshold (%d failures in %d min).', $ip, $ipFailures, LOCKOUT_MINUTES),
            'CRITICAL',
            null,
            null,
            $enteredUsername
        );
        return [
            'ok'    => false,
            'error' => 'Too many failed login attempts from this network address. Please wait ' . LOCKOUT_MINUTES . ' minutes and try again.',
        ];
    }

    $stmt = $pdo->prepare(
        'SELECT user_id, username, email, full_name, password_hash, role,
                department_id, account_status, failed_login_count, locked_until,
                must_change_password, mfa_enabled, mfa_method, mfa_code_hash
         FROM users
         WHERE username = :username
         LIMIT 1'
    );
    $stmt->execute([':username' => $enteredUsername]);
    $user = $stmt->fetch();

    $dummyHash = '$2y$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi';

    if (!$user) {
        password_verify($password, $dummyHash);
        record_login_attempt($pdo, $enteredUsername, false, null, 'Unknown username');
        audit_log(
            $pdo,
            'LOGIN_FAILED',
            sprintf('Failed login attempt for unrecognized username "%s" from IP %s.', mb_substr($enteredUsername, 0, 60), $ip),
            'WARNING',
            null,
            null,
            mb_substr($enteredUsername, 0, 60)
        );
        return ['ok' => false, 'error' => 'Invalid username or password.'];
    }

    if ($user['account_status'] === 'Inactive') {
        record_login_attempt($pdo, $enteredUsername, false, (int) $user['user_id'], 'Account inactive');
        audit_log(
            $pdo,
            'LOGIN_FAILED',
            sprintf('Blocked login attempt for deactivated (Inactive) account "%s".', $user['username']),
            'WARNING',
            null,
            (int) $user['user_id'],
            (string) $user['username']
        );
        return ['ok' => false, 'error' => 'This account has been deactivated. Please contact your System Administrator.'];
    }

    $lockedError = null;
    if ($user['account_status'] === 'Locked') {
        if ($user['locked_until'] === null) {
            $lockedError = 'This account is locked by an administrator. Please contact IT Security to unlock it.';
        } elseif (strtotime((string) $user['locked_until']) > time()) {
            $minsLeft = (int) ceil((strtotime((string) $user['locked_until']) - time()) / 60);
            $lockedError = sprintf(
                'Account temporarily locked due to repeated failed login attempts. Try again in %d minute(s) or contact a System Administrator.',
                max(1, $minsLeft)
            );
        } else {
            $resetStmt = $pdo->prepare(
                'UPDATE users SET account_status = "Active", failed_login_count = 0, locked_until = NULL WHERE user_id = :id'
            );
            $resetStmt->execute([':id' => (int) $user['user_id']]);
            $user['account_status'] = 'Active';
            $user['failed_login_count'] = 0;
            $user['locked_until'] = null;
        }
    }

    if ($lockedError !== null) {
        record_login_attempt($pdo, $enteredUsername, false, (int) $user['user_id'], 'Account locked');
        audit_log(
            $pdo,
            'LOGIN_FAILED',
            sprintf('Blocked login attempt on locked account "%s" from IP %s.', $user['username'], $ip),
            'WARNING',
            null,
            (int) $user['user_id'],
            (string) $user['username']
        );
        return ['ok' => false, 'error' => $lockedError];
    }

    if (password_verify($password, (string) $user['password_hash'])) {
        if ((int) ($user['mfa_enabled'] ?? 0) === 1 && !empty($user['mfa_code_hash'])) {
            session_regenerate_id(true);
            unset($_SESSION['pending_otp']);
            $_SESSION['pending_mfa'] = [
                'user_id'    => (int) $user['user_id'],
                'username'   => (string) $user['username'],
                'attempts'   => 0,
                'expires_at' => time() + (OTP_EXPIRY_MINUTES * 60),
                'created_at' => time(),
            ];

            return [
                'ok'           => false,
                'mfa_required' => true,
            ];
        }

        if (defined('OTP_EMAIL_ENABLED') && OTP_EMAIL_ENABLED === true) {
            $otpSend = otp_send_login_code($pdo, $user);
            if (!$otpSend['ok']) {
                return [
                    'ok'    => false,
                    'error' => $otpSend['error'] ?? 'Could not send OTP verification email.',
                ];
            }

            session_regenerate_id(true);
            $_SESSION['pending_otp'] = [
                'user_id'      => (int) $user['user_id'],
                'username'     => (string) $user['username'],
                'masked_email' => (string) ($otpSend['masked_email'] ?? ''),
                'expires_at'   => (int) ($otpSend['expires_at'] ?? (time() + (OTP_EXPIRY_MINUTES * 60))),
                'created_at'   => time(),
            ];

            return [
                'ok'           => false,
                'otp_required' => true,
                'otp_reused'   => !empty($otpSend['reused']),
                'masked_email' => (string) ($otpSend['masked_email'] ?? ''),
            ];
        }

        complete_user_login($pdo, $user);
        return [
            'ok'                   => true,
            'must_change_password' => (int) $user['must_change_password'] === 1,
        ];
    }

    $newCount = ((int) $user['failed_login_count']) + 1;
    record_login_attempt($pdo, $enteredUsername, false, (int) $user['user_id'], 'Invalid password');

    if ($newCount >= MAX_LOGIN_ATTEMPTS) {
        $lockStmt = $pdo->prepare(
            'UPDATE users
             SET failed_login_count = :count,
                 account_status = "Locked",
                 locked_until = DATE_ADD(NOW(), INTERVAL :mins MINUTE)
             WHERE user_id = :id'
        );
        $lockStmt->bindValue(':count', $newCount, PDO::PARAM_INT);
        $lockStmt->bindValue(':mins', LOCKOUT_MINUTES, PDO::PARAM_INT);
        $lockStmt->bindValue(':id', (int) $user['user_id'], PDO::PARAM_INT);
        $lockStmt->execute();

        audit_log(
            $pdo,
            'ACCOUNT_LOCKED',
            sprintf(
                'Account "%s" automatically locked for %d minutes after %d consecutive failed login attempts from IP %s.',
                $user['username'],
                LOCKOUT_MINUTES,
                $newCount,
                $ip
            ),
            'CRITICAL',
            null,
            (int) $user['user_id'],
            (string) $user['username']
        );

        return [
            'ok'    => false,
            'error' => sprintf(
                'Account locked for %d minutes after %d failed login attempts. This security incident has been logged.',
                LOCKOUT_MINUTES,
                MAX_LOGIN_ATTEMPTS
            ),
        ];
    }

    $incStmt = $pdo->prepare('UPDATE users SET failed_login_count = :count WHERE user_id = :id');
    $incStmt->execute([':count' => $newCount, ':id' => (int) $user['user_id']]);

    $remaining = MAX_LOGIN_ATTEMPTS - $newCount;
    audit_log(
        $pdo,
        'LOGIN_FAILED',
        sprintf(
            'Failed login attempt for username "%s" from IP %s (Attempt %d/%d).',
            $user['username'],
            $ip,
            $newCount,
            MAX_LOGIN_ATTEMPTS
        ),
        'WARNING',
        null,
        (int) $user['user_id'],
        (string) $user['username']
    );

    return [
        'ok'    => false,
        'error' => sprintf(
            'Invalid username or password. (%d attempt(s) remaining before temporary lockout.)',
            $remaining
        ),
    ];
}

/**
 * Verifies the pending Email OTP challenge and completes login.
 *
 * @return array{ok: bool, error?: string, expired?: bool, must_change_password?: bool}
 */
function complete_otp_login(PDO $pdo, string $submittedCode): array
{
    $pending = $_SESSION['pending_otp'] ?? null;
    if (!is_array($pending) || empty($pending['user_id'])) {
        return ['ok' => false, 'expired' => true, 'error' => 'Your login session expired. Please sign in again.'];
    }

    $userId = (int) $pending['user_id'];
    $verify = otp_verify_login_code($pdo, $userId, $submittedCode);
    if (!$verify['ok']) {
        return $verify;
    }

    $stmt = $pdo->prepare(
        'SELECT user_id, username, email, full_name, role, department_id, account_status, must_change_password
         FROM users
         WHERE user_id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $userId]);
    $user = $stmt->fetch();

    if (!$user || $user['account_status'] !== 'Active') {
        unset($_SESSION['pending_otp']);
        return ['ok' => false, 'expired' => true, 'error' => 'Account is no longer active. Please contact your System Administrator.'];
    }

    unset($_SESSION['pending_otp']);
    complete_user_login($pdo, $user);

    return [
        'ok'                   => true,
        'must_change_password' => (int) $user['must_change_password'] === 1,
    ];
}

/**
 * Resends a fresh Email OTP for the current pending login challenge.
 *
 * @return array{ok: bool, masked_email?: string, error?: string}
 */
function resend_pending_otp(PDO $pdo): array
{
    $pending = $_SESSION['pending_otp'] ?? null;
    if (!is_array($pending) || empty($pending['user_id'])) {
        return ['ok' => false, 'error' => 'Your login session expired. Please sign in again.'];
    }

    $stmt = $pdo->prepare(
        'SELECT user_id, username, email, full_name, account_status
         FROM users
         WHERE user_id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => (int) $pending['user_id']]);
    $user = $stmt->fetch();

    if (!$user || $user['account_status'] !== 'Active') {
        unset($_SESSION['pending_otp']);
        return ['ok' => false, 'error' => 'Account is no longer active.'];
    }

    $res = otp_send_login_code($pdo, $user, true);
    if ($res['ok']) {
        $_SESSION['pending_otp']['masked_email'] = (string) ($res['masked_email'] ?? '');
        $_SESSION['pending_otp']['expires_at'] = time() + (OTP_EXPIRY_MINUTES * 60);
    }
    return $res;
}

/**
 * Verifies the user's personal 4-digit MFA setup code and completes login.
 *
 * @return array{ok: bool, error?: string, expired?: bool, must_change_password?: bool}
 */
function complete_mfa_login(PDO $pdo, string $submittedCode): array
{
    $pending = $_SESSION['pending_mfa'] ?? null;
    if (!is_array($pending) || empty($pending['user_id'])) {
        return ['ok' => false, 'expired' => true, 'error' => 'Your login session expired. Please sign in again.'];
    }

    if ((int) ($pending['expires_at'] ?? 0) <= time()) {
        unset($_SESSION['pending_mfa']);
        return ['ok' => false, 'expired' => true, 'error' => 'Your MFA verification session expired. Please sign in again.'];
    }

    $code = trim($submittedCode);
    if (!preg_match('/^[0-9]{4}$/', $code)) {
        return ['ok' => false, 'error' => 'Please enter your 4-digit MFA setup code.'];
    }

    $userId = (int) $pending['user_id'];
    $stmt = $pdo->prepare(
        'SELECT user_id, username, email, full_name, role, department_id, account_status,
                must_change_password, mfa_enabled, mfa_code_hash
         FROM users
         WHERE user_id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $userId]);
    $user = $stmt->fetch();

    if (!$user || $user['account_status'] !== 'Active') {
        unset($_SESSION['pending_mfa']);
        return ['ok' => false, 'expired' => true, 'error' => 'Account is no longer active. Please contact your System Administrator.'];
    }

    if ((int) ($user['mfa_enabled'] ?? 0) !== 1 || empty($user['mfa_code_hash'])) {
        unset($_SESSION['pending_mfa']);
        return ['ok' => false, 'expired' => true, 'error' => 'MFA is not configured on this account. Please sign in again.'];
    }

    if (!password_verify($code, (string) $user['mfa_code_hash'])) {
        $attempts = ((int) ($pending['attempts'] ?? 0)) + 1;
        $_SESSION['pending_mfa']['attempts'] = $attempts;
        $maxAttempts = defined('OTP_MAX_ATTEMPTS') ? (int) OTP_MAX_ATTEMPTS : 5;

        audit_log(
            $pdo,
            'LOGIN_FAILED',
            sprintf('Invalid 4-digit MFA setup code for "%s" from IP %s (Attempt %d/%d).', $user['username'], get_client_ip(), $attempts, $maxAttempts),
            'WARNING',
            null,
            $userId,
            (string) $user['username']
        );

        if ($attempts >= $maxAttempts) {
            unset($_SESSION['pending_mfa']);
            return ['ok' => false, 'expired' => true, 'error' => 'Too many invalid MFA setup code attempts. Please sign in again.'];
        }

        return [
            'ok'    => false,
            'error' => sprintf('Invalid 4-digit MFA setup code. (%d attempt(s) remaining.)', $maxAttempts - $attempts),
        ];
    }

    unset($_SESSION['pending_mfa']);
    complete_user_login($pdo, $user);

    return [
        'ok'                   => true,
        'must_change_password' => (int) $user['must_change_password'] === 1,
    ];
}
