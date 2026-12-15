<?php
/**
 * SecureDocs - System Administrator: User & Account Management Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_role(['System Administrator']);
$pdo = get_db();

// Live username / email uniqueness check endpoint for Create User form
if (isset($_GET['check_unique'])) {
    header('Content-Type: application/json; charset=utf-8');
    $field = (string) ($_GET['field'] ?? '');
    $value = strtolower(trim((string) ($_GET['value'] ?? '')));
    if (!in_array($field, ['username', 'email'], true) || $value === '') {
        echo json_encode(['available' => false]);
        exit;
    }
    $col = $field === 'username' ? 'username' : 'email';
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM users WHERE {$col} = :val");
    $stmt->execute([':val' => $value]);
    echo json_encode(['available' => ((int) $stmt->fetchColumn() === 0)]);
    exit;
}

/**
 * Generates a cryptographically random 16-char temporary password meeting all policy rules.
 */
function generate_temp_password(): string
{
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    $lower = 'abcdefghijkmnopqrstuvwxyz';
    $digit = '23456789';
    $spec  = '!@#$%^&*';
    $all   = $upper . $lower . $digit . $spec;

    $chars = [
        $upper[random_int(0, strlen($upper) - 1)],
        $lower[random_int(0, strlen($lower) - 1)],
        $digit[random_int(0, strlen($digit) - 1)],
        $spec[random_int(0, strlen($spec) - 1)],
    ];
    for ($i = 4; $i < 16; $i++) {
        $chars[] = $all[random_int(0, strlen($all) - 1)];
    }
    shuffle($chars);
    return implode('', $chars);
}

$pageTitle = 'User & Account Management';
$pageSubtitle = 'Create accounts, manage departments and RBAC roles, unlock accounts, and enforce access hygiene.';
$activeNav = 'users';

$departments = fetch_departments($pdo);
$errors = [];
$resetAuthErrors = [];

$adminId = (int) $currentUser['user_id'];
$adminMfaActive = ((int) ($currentUser['mfa_enabled'] ?? 0) === 1) && !empty($currentUser['has_mfa_code']);
$pendingPwReset = $_SESSION['admin_pending_pw_reset'][$adminId] ?? null;
if (is_array($pendingPwReset) && ((int) ($pendingPwReset['expires_at'] ?? 0)) <= time()) {
    unset($_SESSION['admin_pending_pw_reset'][$adminId], $_SESSION['admin_pw_otp_sent'][$adminId]);
    $pendingPwReset = null;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'create_user') {
        $fullName = trim((string) ($_POST['full_name'] ?? ''));
        $username = strtolower(trim((string) ($_POST['username'] ?? '')));
        $email    = strtolower(trim((string) ($_POST['email'] ?? '')));
        $empCode  = strtoupper(trim((string) ($_POST['employee_code'] ?? '')));
        $role     = (string) ($_POST['role'] ?? '');
        $deptId   = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id']) ? (int) $_POST['department_id'] : 0;

        if ($fullName === '' || mb_strlen($fullName) < 2 || mb_strlen($fullName) > 120) {
            $errors[] = 'Full name must be between 2 and 120 characters.';
        }
        if (preg_match('/^[a-z0-9._-]{3,50}$/', $username) !== 1) {
            $errors[] = 'Username must be 3–50 characters (lowercase letters, digits, dot, underscore, or hyphen).';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 120) {
            $errors[] = 'Please provide a valid email address.';
        }
        if (preg_match('/^[A-Z0-9-]{3,20}$/', $empCode) !== 1) {
            $errors[] = 'Employee code must be 3–20 uppercase alphanumeric characters/hyphens (e.g., EMP-0013).';
        }
        if (!in_array($role, ROLES, true)) {
            $errors[] = 'Invalid RBAC role selected.';
        }

        $dChk = $pdo->prepare('SELECT department_id FROM departments WHERE department_id = :id LIMIT 1');
        $dChk->execute([':id' => $deptId]);
        if (!$dChk->fetchColumn()) {
            $errors[] = 'Selected department does not exist.';
        }

        $avatarRel = null;
        if (empty($errors) && !empty($_FILES['avatar_file']) && is_array($_FILES['avatar_file']) && ($_FILES['avatar_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $file = $_FILES['avatar_file'];
            if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                $errors[] = 'Profile photo upload failed (error code ' . (int) ($file['error'] ?? 0) . ').';
            } elseif ((int) ($file['size'] ?? 0) <= 0 || (int) $file['size'] > 2 * 1024 * 1024) {
                $errors[] = 'Profile photo must be between 1 byte and 2 MB.';
            } else {
                $tmpPath = (string) $file['tmp_name'];
                $finfo = new finfo(FILEINFO_MIME_TYPE);
                $realMime = (string) $finfo->file($tmpPath);
                $allowedMimes = ['image/jpeg', 'image/png', 'image/webp'];

                if (!in_array($realMime, $allowedMimes, true)) {
                    $errors[] = 'Profile photo must be JPEG, PNG, or static WebP (SVG/GIF blocked).';
                } else {
                    $rawBytes = file_get_contents($tmpPath);
                    if ($rawBytes === false) {
                        $errors[] = 'Unable to read uploaded profile photo.';
                    } elseif ($realMime === 'image/webp' && str_contains($rawBytes, 'ANIM')) {
                        $errors[] = 'Animated WebP profile photos are not permitted.';
                    } else {
                        $info = @getimagesizefromstring($rawBytes);
                        if ($info === false || empty($info[0]) || empty($info[1])) {
                            $errors[] = 'Invalid or corrupted profile photo.';
                        } elseif ($info[0] > 4096 || $info[1] > 4096 || ($info[0] * $info[1]) > 16777216) {
                            $errors[] = 'Profile photo dimensions exceed maximum allowed limits (4096x4096).';
                        } elseif (!function_exists('imagecreatetruecolor')) {
                            $errors[] = 'Server image processing library (GD) is unavailable.';
                        } else {
                            $srcImg = @imagecreatefromstring($rawBytes);
                            if ($srcImg === false) {
                                $errors[] = 'Could not decode profile photo payload.';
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
                                    $errors[] = 'Failed to save re-encoded profile photo.';
                                } else {
                                    imagedestroy($dst);
                                    $avatarRel = 'avatars/' . $randName;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (empty($errors)) {
            $dupChk = $pdo->prepare('SELECT COUNT(*) FROM users WHERE username = :u OR email = :e OR employee_code = :c');
            $dupChk->execute([':u' => $username, ':e' => $email, ':c' => $empCode]);
            if ((int) $dupChk->fetchColumn() > 0) {
                $errors[] = 'A user with that username, email, or employee code already exists.';
            }
        }

        if (empty($errors)) {
            $tempPassword = generate_temp_password();
            $ins = $pdo->prepare(
                'INSERT INTO users (
                    employee_code, username, email, full_name, password_hash,
                    role, department_id, account_status, must_change_password,
                    password_changed_at, avatar_path, avatar_updated_at, created_by
                ) VALUES (
                    :code, :username, :email, :full_name, :hash,
                    :role, :dept_id, "Active", 1,
                    NOW(), :avatar_path, :avatar_updated_at, :created_by
                )'
            );
            $ins->execute([
                ':code'              => $empCode,
                ':username'          => $username,
                ':email'             => $email,
                ':full_name'         => $fullName,
                ':hash'              => hash_user_password($tempPassword),
                ':role'              => $role,
                ':dept_id'           => $deptId,
                ':avatar_path'       => $avatarRel,
                ':avatar_updated_at' => $avatarRel !== null ? date('Y-m-d H:i:s') : null,
                ':created_by'        => (int) $currentUser['user_id'],
            ]);
            $newUserId = (int) $pdo->lastInsertId();

            audit_log(
                $pdo,
                'USER_CREATED',
                sprintf('Created user account "%s" (%s) with role "%s" in dept #%d (forced password change on first login).', $username, $fullName, $role, $deptId),
                'INFO',
                null,
                (int) $currentUser['user_id'],
                (string) $currentUser['username'],
                $newUserId
            );

            flash_set('success', sprintf('Account "%s" created. One-time temporary password: %s (user must change it at first login).', $username, $tempPassword));
            redirect_to('admin/users.php');
        }
    } elseif ($action === 'update_user') {
        $targetId   = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $fullName   = trim((string) ($_POST['full_name'] ?? ''));
        $email      = strtolower(trim((string) ($_POST['email'] ?? '')));
        $role       = (string) ($_POST['role'] ?? '');
        $deptId     = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id']) ? (int) $_POST['department_id'] : 0;
        $deptReason = trim((string) ($_POST['dept_change_reason'] ?? ''));

        $tStmt = $pdo->prepare('SELECT * FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if (!$target) {
            $errors[] = 'Target user not found.';
        } elseif ($targetId === (int) $currentUser['user_id'] && $role !== 'System Administrator') {
            $errors[] = 'Safety guard: you cannot demote your own System Administrator account.';
        } elseif ($target['role'] === 'System Administrator' && $role !== 'System Administrator') {
            $admCnt = (int) $pdo->query('SELECT COUNT(*) FROM users WHERE role = "System Administrator" AND account_status = "Active"')->fetchColumn();
            if ($admCnt <= 1) {
                $errors[] = 'Safety guard: cannot demote the last remaining active System Administrator.';
            }
        }

        if ($target && (int) $target['department_id'] !== $deptId && $deptReason === '') {
            $errors[] = 'A reason is required when changing a user\'s department.';
        }

        if (empty($errors) && ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || !in_array($role, ROLES, true))) {
            $errors[] = 'Invalid user profile fields submitted.';
        }

        if (empty($errors) && $target) {
            $dup = $pdo->prepare('SELECT COUNT(*) FROM users WHERE email = :e AND user_id != :id');
            $dup->execute([':e' => $email, ':id' => $targetId]);
            if ((int) $dup->fetchColumn() > 0) {
                $errors[] = 'That email address is already assigned to another account.';
            } else {
                $upd = $pdo->prepare(
                    'UPDATE users SET full_name = :name, email = :email, role = :role, department_id = :dept WHERE user_id = :id'
                );
                $upd->execute([
                    ':name'  => $fullName,
                    ':email' => $email,
                    ':role'  => $role,
                    ':dept'  => $deptId,
                    ':id'    => $targetId,
                ]);

                if ($target['role'] !== $role) {
                    audit_log(
                        $pdo,
                        'ROLE_CHANGED',
                        sprintf('Changed role for "%s" from "%s" to "%s".', $target['username'], $target['role'], $role),
                        'WARNING',
                        null,
                        (int) $currentUser['user_id'],
                        (string) $currentUser['username'],
                        $targetId
                    );
                }
                if ((int) $target['department_id'] !== $deptId) {
                    audit_log(
                        $pdo,
                        'USER_UPDATED',
                        sprintf('Changed department for "%s" from dept #%d to dept #%d. Reason: %s', $target['username'], (int) $target['department_id'], $deptId, $deptReason),
                        'INFO',
                        null,
                        (int) $currentUser['user_id'],
                        (string) $currentUser['username'],
                        $targetId
                    );
                } elseif ($target['role'] === $role) {
                    audit_log(
                        $pdo,
                        'USER_UPDATED',
                        sprintf('Updated profile details for "%s".', $target['username']),
                        'INFO',
                        null,
                        (int) $currentUser['user_id'],
                        (string) $currentUser['username'],
                        $targetId
                    );
                }

                flash_set('success', sprintf('Updated account "%s".', $target['username']));
                redirect_to('admin/users.php');
            }
        }
    } elseif ($action === 'unlock_user') {
        $targetId = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $tStmt = $pdo->prepare('SELECT user_id, username FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if ($target) {
            $upd = $pdo->prepare(
                'UPDATE users SET account_status = "Active", failed_login_count = 0, locked_until = NULL WHERE user_id = :id'
            );
            $upd->execute([':id' => $targetId]);

            audit_log(
                $pdo,
                'ACCOUNT_UNLOCKED',
                sprintf('Administrator manually unlocked account "%s" and cleared failed login counter.', $target['username']),
                'INFO',
                null,
                (int) $currentUser['user_id'],
                (string) $currentUser['username'],
                $targetId
            );
            flash_set('success', sprintf('Account "%s" has been unlocked and restored to Active.', $target['username']));
        }
        redirect_to('admin/users.php');
    } elseif ($action === 'toggle_status') {
        $targetId  = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $newStatus = (string) ($_POST['new_status'] ?? '');
        $reason    = trim((string) ($_POST['reason'] ?? ''));

        if ($targetId === (int) $currentUser['user_id']) {
            flash_set('error', 'Safety guard: you cannot deactivate or lock your own active administrator account.');
            redirect_to('admin/users.php');
        }
        if (!in_array($newStatus, ACCOUNT_STATUSES, true)) {
            flash_set('error', 'Invalid status value.');
            redirect_to('admin/users.php');
        }

        $tStmt = $pdo->prepare('SELECT user_id, username, role, account_status FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if ($target) {
            if ($target['role'] === 'System Administrator' && $newStatus !== 'Active') {
                $admCnt = (int) $pdo->query('SELECT COUNT(*) FROM users WHERE role = "System Administrator" AND account_status = "Active"')->fetchColumn();
                if ($admCnt <= 1) {
                    flash_set('error', 'Safety guard: cannot deactivate the last remaining active System Administrator.');
                    redirect_to('admin/users.php');
                }
            }
            if ($newStatus === 'Inactive' && $reason === '') {
                flash_set('error', 'A reason is required to deactivate an account.');
                redirect_to('admin/users.php');
            }

            $upd = $pdo->prepare(
                'UPDATE users
                 SET account_status = :status,
                     failed_login_count = IF(:status2 = "Active", 0, failed_login_count),
                     locked_until = IF(:status3 = "Active", NULL, locked_until)
                 WHERE user_id = :id'
            );
            $upd->execute([
                ':status'  => $newStatus,
                ':status2' => $newStatus,
                ':status3' => $newStatus,
                ':id'      => $targetId,
            ]);

            audit_log(
                $pdo,
                'USER_STATUS_CHANGED',
                sprintf(
                    'Changed account status for "%s" from %s to %s.%s',
                    $target['username'],
                    $target['account_status'],
                    $newStatus,
                    $reason !== '' ? ' Reason: ' . $reason : ''
                ),
                $newStatus === 'Active' ? 'INFO' : 'WARNING',
                null,
                (int) $currentUser['user_id'],
                (string) $currentUser['username'],
                $targetId
            );
            flash_set('success', sprintf('Account "%s" status updated to %s.', $target['username'], $newStatus));
        }
        redirect_to('admin/users.php');
    } elseif ($action === 'reset_password') {
        $targetId = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $tStmt = $pdo->prepare('SELECT user_id, username FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if (!$target) {
            $errors[] = 'Target user not found.';
        } else {
            $tempPw = trim((string) ($_POST['temp_password'] ?? ''));
            if ($tempPw === '') {
                $tempPw = generate_temp_password();
            }
            $pwErrs = validate_password_strength($tempPw, (string) $target['username']);
            if (!empty($pwErrs)) {
                $errors = array_merge($errors, $pwErrs);
            } else {
                $_SESSION['admin_pending_pw_reset'][$adminId] = [
                    'target_user_id'  => $targetId,
                    'target_username' => (string) $target['username'],
                    'temp_password'   => $tempPw,
                    'expires_at'      => time() + 600,
                ];
                $pendingPwReset = $_SESSION['admin_pending_pw_reset'][$adminId];

                if (!$adminMfaActive) {
                    $otpSend = otp_send_profile_code($pdo, $currentUser, 'resetting password for ' . $target['username']);
                    if ($otpSend['ok']) {
                        $_SESSION['admin_pw_otp_sent'][$adminId] = [
                            'masked_email' => (string) ($otpSend['masked_email'] ?? otp_mask_email((string) $currentUser['email'])),
                            'sent_at'      => time(),
                        ];
                    } elseif (empty($_SESSION['admin_pw_otp_sent'][$adminId])) {
                        $resetAuthErrors[] = $otpSend['error'] ?? 'Unable to send verification OTP.';
                    }
                }
            }
        }
    } elseif ($action === 'authorize_reset_password') {
        if (!is_array($pendingPwReset) || ((int) ($pendingPwReset['expires_at'] ?? 0)) <= time()) {
            unset($_SESSION['admin_pending_pw_reset'][$adminId], $_SESSION['admin_pw_otp_sent'][$adminId]);
            $pendingPwReset = null;
            $errors[] = 'Password reset authorization expired. Please submit the password reset again.';
        } else {
            if ($adminMfaActive) {
                $authRes = verify_user_mfa_stepup($pdo, $adminId, (string) ($_POST['mfa_code'] ?? ''), 'admin user password reset');
            } else {
                $authRes = otp_verify_profile_code($pdo, $adminId, (string) ($_POST['otp_code'] ?? ''));
            }

            if (!$authRes['ok']) {
                $resetAuthErrors[] = $authRes['error'] ?? 'Verification failed.';
            } else {
                $targetId = (int) $pendingPwReset['target_user_id'];
                $targetUsername = (string) $pendingPwReset['target_username'];
                $tempPw = (string) $pendingPwReset['temp_password'];

                $upd = $pdo->prepare(
                    'UPDATE users
                     SET password_hash = :hash, must_change_password = 1, password_changed_at = NOW(),
                         failed_login_count = 0, locked_until = NULL
                     WHERE user_id = :id'
                );
                $upd->execute([
                    ':hash' => hash_user_password($tempPw),
                    ':id'   => $targetId,
                ]);
                audit_log(
                    $pdo,
                    'USER_UPDATED',
                    sprintf('Administrator reset password for "%s" after %s verification and flagged mandatory password change.', $targetUsername, $adminMfaActive ? 'MFA' : 'Email OTP'),
                    'WARNING',
                    null,
                    $adminId,
                    (string) $currentUser['username'],
                    $targetId
                );
                unset($_SESSION['admin_pending_pw_reset'][$adminId], $_SESSION['admin_pw_otp_sent'][$adminId]);
                flash_set('success', sprintf('Identity verified. Temporary password set for "%s": %s (must be changed on next sign-in).', $targetUsername, $tempPw));
                redirect_to('admin/users.php');
            }
        }
    } elseif ($action === 'resend_reset_password_otp') {
        if (is_array($pendingPwReset) && !$adminMfaActive) {
            $otpSend = otp_send_profile_code($pdo, $currentUser, 'resetting password for ' . (string) $pendingPwReset['target_username']);
            if ($otpSend['ok']) {
                $_SESSION['admin_pw_otp_sent'][$adminId] = [
                    'masked_email' => (string) ($otpSend['masked_email'] ?? otp_mask_email((string) $currentUser['email'])),
                    'sent_at'      => time(),
                ];
                flash_set('success', sprintf('A new %d-digit verification OTP has been sent to %s.', OTP_CODE_LENGTH, $_SESSION['admin_pw_otp_sent'][$adminId]['masked_email']));
            } else {
                $resetAuthErrors[] = $otpSend['error'] ?? 'Unable to resend verification OTP.';
            }
        }
    } elseif ($action === 'cancel_reset_password') {
        unset($_SESSION['admin_pending_pw_reset'][$adminId], $_SESSION['admin_pw_otp_sent'][$adminId]);
        flash_set('info', 'Password reset cancelled.');
        redirect_to('admin/users.php');
    }
}

$allUsers = fetch_all_users_with_departments($pdo);

// KPI counts and department breakdown across all accounts
$counts = ['total' => count($allUsers), 'Active' => 0, 'Inactive' => 0, 'Locked' => 0];
$deptCounts = [];
foreach ($departments as $d) {
    $deptCounts[(int) $d['department_id']] = ['code' => $d['department_code'], 'name' => $d['department_name'], 'count' => 0];
}
foreach ($allUsers as $u) {
    $counts[$u['account_status']] = ($counts[$u['account_status']] ?? 0) + 1;
    $did = (int) $u['department_id'];
    if (isset($deptCounts[$did])) {
        $deptCounts[$did]['count']++;
    }
}

// Filters, search, sort, pagination
$search       = trim((string) ($_GET['q'] ?? ''));
$roleFilter   = (string) ($_GET['role'] ?? '');
$deptFilter   = isset($_GET['department_id']) && ctype_digit((string) $_GET['department_id']) ? (int) $_GET['department_id'] : 0;
$statusFilter = (string) ($_GET['status'] ?? '');
$allowedSorts = ['status', 'name', 'role', 'dept', 'mfa', 'attempts', 'pw_age', 'last_login'];
$sort         = (string) ($_GET['sort'] ?? 'status');
if (!in_array($sort, $allowedSorts, true)) {
    $sort = 'status';
}
$dir          = strtolower((string) ($_GET['dir'] ?? 'asc')) === 'desc' ? 'desc' : 'asc';
$perPage      = 25;
$page         = isset($_GET['page']) && ctype_digit((string) $_GET['page']) ? max(1, (int) $_GET['page']) : 1;

if (!in_array($roleFilter, ROLES, true)) $roleFilter = '';
if (!in_array($statusFilter, ACCOUNT_STATUSES, true)) $statusFilter = '';

$filteredUsers = array_values(array_filter($allUsers, static function (array $u) use ($search, $roleFilter, $deptFilter, $statusFilter): bool {
    if ($roleFilter !== '' && $u['role'] !== $roleFilter) return false;
    if ($deptFilter > 0 && (int) $u['department_id'] !== $deptFilter) return false;
    if ($statusFilter !== '' && $u['account_status'] !== $statusFilter) return false;
    if ($search !== '') {
        $needle = strtolower($search);
        $hay = strtolower($u['full_name'] . ' ' . $u['username'] . ' ' . $u['employee_code'] . ' ' . $u['email']);
        if (!str_contains($hay, $needle)) return false;
    }
    return true;
}));

usort($filteredUsers, static function (array $a, array $b) use ($sort, $dir): int {
    $cmp = match ($sort) {
        'name'       => strcasecmp((string) $a['full_name'], (string) $b['full_name']),
        'role'       => strcasecmp((string) $a['role'], (string) $b['role']),
        'dept'       => strcasecmp((string) $a['department_code'], (string) $b['department_code']),
        'mfa'        => ((int) $a['mfa_enabled']) <=> ((int) $b['mfa_enabled']),
        'attempts'   => ((int) $a['failed_login_count']) <=> ((int) $b['failed_login_count']),
        'last_login' => strcmp((string) ($a['last_login_at'] ?? ''), (string) ($b['last_login_at'] ?? '')),
        'pw_age'     => strcmp((string) ($a['password_changed_at'] ?? ''), (string) ($b['password_changed_at'] ?? '')),
        default      => (($a['account_status'] === 'Locked' ? 0 : 1) <=> ($b['account_status'] === 'Locked' ? 0 : 1)) ?: ((int) $a['user_id'] <=> (int) $b['user_id']),
    };
    return $dir === 'desc' ? -$cmp : $cmp;
});

$totalFiltered = count($filteredUsers);
$totalPages = max(1, (int) ceil($totalFiltered / $perPage));
if ($page > $totalPages) $page = $totalPages;
$offset = ($page - 1) * $perPage;
$users = array_slice($filteredUsers, $offset, $perPage);

$editUser = null;
$editLookupId = null;
if (isset($_GET['edit']) && ctype_digit((string) $_GET['edit'])) {
    $editLookupId = (int) $_GET['edit'];
} elseif (!empty($errors) && $_SERVER['REQUEST_METHOD'] === 'POST' && in_array((string) ($_POST['action'] ?? ''), ['update_user', 'reset_password'], true) && ctype_digit((string) ($_POST['user_id'] ?? ''))) {
    $editLookupId = (int) $_POST['user_id'];
}
if ($editLookupId !== null) {
    foreach ($allUsers as $u) {
        if ((int) $u['user_id'] === $editLookupId) {
            $editUser = $u;
            break;
        }
    }
}

$baseQuery = [
    'q'             => $search,
    'role'          => $roleFilter,
    'department_id' => $deptFilter ?: '',
    'status'        => $statusFilter,
    'sort'          => $sort,
    'dir'           => $dir,
];

$sortLink = static function (string $col) use ($baseQuery, $sort, $dir): string {
    $nextDir = ($sort === $col && $dir === 'asc') ? 'desc' : 'asc';
    return app_url('admin/users.php?' . http_build_query(array_merge($baseQuery, ['sort' => $col, 'dir' => $nextDir, 'page' => 1])));
};

$renderSortHeader = static function (string $col, string $label) use ($sortLink, $sort, $dir): string {
    $isSorted = $sort === $col;
    $ariaSort = $isSorted ? ($dir === 'asc' ? 'ascending' : 'descending') : 'none';
    $indicator = $isSorted ? ($dir === 'asc' ? '↑' : '↓') : '↕';
    $btnClass = 'sort-btn' . ($isSorted ? ' is-sorted' : '');
    return '<th scope="col" aria-sort="' . e($ariaSort) . '">'
        . '<a href="' . e($sortLink($col)) . '" class="' . e($btnClass) . '">'
        . '<span>' . e($label) . '</span>'
        . '<span class="sort-indicator" aria-hidden="true">' . e($indicator) . '</span>'
        . '</a></th>';
};

$hasActiveFilters = ($search !== '' || $roleFilter !== '' || $deptFilter > 0 || $statusFilter !== '');
$maxDeptCount = 1;
foreach ($deptCounts as $dc) {
    if ((int) $dc['count'] > $maxDeptCount) {
        $maxDeptCount = (int) $dc['count'];
    }
}

$pageStyles = ['assets/css/pages/users.css'];
include APP_ROOT . '/includes/header.php';
?>

<?php
$activePct = $counts['total'] > 0 ? round(($counts['Active'] / $counts['total']) * 100, 1) : 0;
$lockedCount = (int) ($counts['Locked'] ?? 0);
$inactiveCount = (int) ($counts['Inactive'] ?? 0);
?>
<section class="users-kpi-grid" aria-label="Account Summary Indicators">
    <div class="users-kpi-card users-kpi-card--brand">
        <div class="users-kpi-top">
            <span class="users-kpi-label">Total Accounts</span>
            <span class="users-kpi-icon users-kpi-icon--brand" aria-hidden="true"><?= svg_icon('users', 'icon-md') ?></span>
        </div>
        <div class="users-kpi-value"><?= e($counts['total']) ?></div>
        <div class="users-kpi-footer">
            <span class="users-kpi-dot users-kpi-dot--brand" aria-hidden="true"></span>
            <span class="users-kpi-meta">
                <strong><?= e($inactiveCount) ?></strong> inactive &middot; <strong><?= e(count($deptCounts)) ?></strong> departments
            </span>
        </div>
    </div>

    <div class="users-kpi-card <?= $counts['Active'] > 0 ? 'users-kpi-card--healthy' : 'users-kpi-card--neutral' ?>">
        <div class="users-kpi-top">
            <span class="users-kpi-label">Active</span>
            <span class="users-kpi-icon <?= $counts['Active'] > 0 ? 'users-kpi-icon--healthy' : 'users-kpi-icon--neutral' ?>" aria-hidden="true"><?= svg_icon('check', 'icon-md') ?></span>
        </div>
        <div class="users-kpi-value"><?= e($counts['Active']) ?></div>
        <div class="users-kpi-footer">
            <span class="users-kpi-dot <?= $counts['Active'] > 0 ? 'users-kpi-dot--healthy' : 'users-kpi-dot--neutral' ?>" aria-hidden="true"></span>
            <span class="users-kpi-meta">
                <strong class="<?= $counts['Active'] > 0 ? 'users-kpi-status--healthy' : 'users-kpi-status--neutral' ?>">
                    <?= $counts['Active'] > 0 ? 'Healthy' : 'No Data' ?>
                </strong>
                &middot; <?= e($activePct) ?>% of total
            </span>
        </div>
    </div>

    <div class="users-kpi-card <?= $lockedCount > 0 ? 'users-kpi-card--critical' : 'users-kpi-card--neutral' ?>">
        <div class="users-kpi-top">
            <span class="users-kpi-label">Locked Out</span>
            <span class="users-kpi-icon <?= $lockedCount > 0 ? 'users-kpi-icon--critical' : 'users-kpi-icon--neutral' ?>" aria-hidden="true"><?= svg_icon('lock', 'icon-md') ?></span>
        </div>
        <div class="users-kpi-value <?= $lockedCount > 0 ? 'text-danger' : '' ?>"><?= e($lockedCount) ?></div>
        <div class="users-kpi-footer">
            <span class="users-kpi-dot <?= $lockedCount > 0 ? 'users-kpi-dot--critical' : 'users-kpi-dot--neutral' ?>" aria-hidden="true"></span>
            <span class="users-kpi-meta">
                <strong class="<?= $lockedCount > 0 ? 'users-kpi-status--critical' : 'users-kpi-status--neutral' ?>">
                    <?= $lockedCount > 0 ? 'Critical' : 'None Locked' ?>
                </strong>
                &middot; <?= $lockedCount > 0 ? 'Requires admin unlock' : 'No lockouts recorded' ?>
            </span>
        </div>
    </div>

    <div class="users-kpi-card users-kpi-card--brand users-kpi-card--depts">
        <div class="users-kpi-top">
            <span class="users-kpi-label">Accounts by Department</span>
            <span class="users-kpi-icon users-kpi-icon--brand" aria-hidden="true"><?= svg_icon('shield', 'icon-md') ?></span>
        </div>
        <?php if (empty($deptCounts)): ?>
            <div class="users-kpi-empty">No departments configured.</div>
        <?php else: ?>
            <div class="dept-bars" aria-label="Department account counts">
                <?php foreach ($deptCounts as $dc): ?>
                    <?php $barPct = (int) round(((int) $dc['count'] / $maxDeptCount) * 100); ?>
                    <div class="dept-bar-row" title="<?= e($dc['name']) ?>: <?= e($dc['count']) ?> account<?= (int) $dc['count'] === 1 ? '' : 's' ?>">
                        <span class="dept-bar-label"><?= e($dc['code']) ?></span>
                        <span class="dept-bar-track" aria-hidden="true">
                            <span class="dept-bar-fill<?= (int) $dc['count'] === 0 ? ' is-zero' : '' ?>" data-bar-width="<?= e($barPct) ?>"></span>
                        </span>
                        <span class="dept-bar-count"><?= e($dc['count']) ?></span>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </div>
</section>

<?php if (!empty($errors)): ?>
<div class="alert alert-error" role="alert">
    <div>
        <strong>Action could not be completed:</strong>
        <ul class="mt-2 mb-0">
            <?php foreach ($errors as $err): ?>
                <li><?= e($err) ?></li>
            <?php endforeach; ?>
        </ul>
    </div>
</div>
<?php endif; ?>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Enterprise User Directory</h2>
            <p class="card-subtitle">Locked accounts display live remaining lockout time and can be unlocked with an audited confirmation.</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-open-create-modal>
            + Create New Account
        </button>
    </div>

    <form method="get" action="<?= e(app_url('admin/users.php')) ?>" class="filter-bar users-filter-bar">
        <input type="hidden" name="sort" value="<?= e($sort) ?>">
        <input type="hidden" name="dir" value="<?= e($dir) ?>">
        <div class="filter-field filter-field-lg">
            <label for="user_q">Search Name, Username, Employee Code, or Email</label>
            <input type="text" id="user_q" name="q" class="form-control" value="<?= e($search) ?>" placeholder="e.g., Rachel, EMP-0011, @meridian-sec" data-debounced-search>
        </div>
        <div class="filter-field">
            <label for="user_role">Role</label>
            <select id="user_role" name="role" class="form-control" data-auto-submit>
                <option value="">All Roles</option>
                <?php foreach (ROLES as $r): ?>
                    <option value="<?= e($r) ?>" <?= $roleFilter === $r ? 'selected' : '' ?>><?= e($r) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="filter-field">
            <label for="user_dept">Department</label>
            <select id="user_dept" name="department_id" class="form-control" data-auto-submit>
                <option value="0">All Departments</option>
                <?php foreach ($departments as $d): ?>
                    <option value="<?= e($d['department_id']) ?>" <?= $deptFilter === (int) $d['department_id'] ? 'selected' : '' ?>>
                        <?= e($d['department_code'] . ' — ' . $d['department_name']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="filter-field">
            <label for="user_status">Status</label>
            <select id="user_status" name="status" class="form-control" data-auto-submit>
                <option value="">All Statuses</option>
                <?php foreach (ACCOUNT_STATUSES as $st): ?>
                    <option value="<?= e($st) ?>" <?= $statusFilter === $st ? 'selected' : '' ?>><?= e($st) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="btn-row users-filter-actions">
            <button type="submit" class="btn btn-primary btn-sm">Apply</button>
            <a href="<?= e(app_url('admin/users.php')) ?>" class="btn btn-secondary btn-sm">Reset</a>
        </div>
    </form>

    <div class="users-results-meta mb-2" aria-live="polite">
        Showing <strong class="mono"><?= e($totalFiltered > 0 ? ($offset + 1) : 0) ?>–<?= e(min($offset + $perPage, $totalFiltered)) ?></strong> of <strong class="mono"><?= e($totalFiltered) ?></strong> accounts
    </div>

    <div class="table-wrap table-wrap--sticky-first users-table-wrap">
        <table class="data-table data-table--sticky users-table">
            <thead>
                <tr>
                    <?= $renderSortHeader('name', 'User') ?>
                    <?= $renderSortHeader('role', 'Role') ?>
                    <?= $renderSortHeader('dept', 'Department') ?>
                    <?= $renderSortHeader('mfa', 'MFA') ?>
                    <?= $renderSortHeader('status', 'Status') ?>
                    <?= $renderSortHeader('attempts', 'Failed Attempts') ?>
                    <?= $renderSortHeader('pw_age', 'Password Age') ?>
                    <?= $renderSortHeader('last_login', 'Last Activity') ?>
                    <th scope="col" class="col-actions-fixed">Actions</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($users)): ?>
                <tr>
                    <td colspan="9" class="empty-cell">
                        <div class="empty-panel">
                            <?= svg_icon('search', 'icon-lg') ?>
                            <strong>No user accounts matched your filter criteria</strong>
                            <span><?= $hasActiveFilters ? 'Try adjusting your search query or clearing the active filters.' : 'No accounts are currently available.' ?></span>
                            <?php if ($hasActiveFilters): ?>
                                <a href="<?= e(app_url('admin/users.php')) ?>" class="btn btn-secondary btn-sm">Reset Filters</a>
                            <?php endif; ?>
                        </div>
                    </td>
                </tr>
            <?php else: ?>
                <?php foreach ($users as $u): ?>
                    <?php
                    $isLocked = $u['account_status'] === 'Locked';
                    $attempts = (int) $u['failed_login_count'];
                    $meterClass = $attempts >= 4 ? 'attempt-meter--crit' : ($attempts >= 1 ? 'attempt-meter--warn' : 'attempt-meter--zero');
                    $meterPct = min(100, (int) round(($attempts / MAX_LOGIN_ATTEMPTS) * 100));
                    $pwDays = $u['password_changed_at'] ? (int) floor((time() - strtotime((string) $u['password_changed_at'])) / 86400) : null;
                    $isSelf = (int) $u['user_id'] === (int) $currentUser['user_id'];
                    $menuId = 'user-action-menu-' . (int) $u['user_id'];
                    $avatarMeta = avatar_fallback_meta((string) $u['full_name']);
                    $avatarUrl = ((string) ($u['avatar_path'] ?? '') !== '')
                        ? app_url('avatar.php?u=' . (int) $u['user_id'] . '&v=' . urlencode((string) (strtotime((string) ($u['avatar_updated_at'] ?? '')) ?: 1)))
                        : '';
                    $lastLoginLabel = $u['last_login_at'] ? format_datetime((string) $u['last_login_at']) : 'Never';
                    $lastIpLabel = $u['last_login_ip'] ? mask_ip_address((string) $u['last_login_ip'], (string) $currentUser['role']) : '—';
                    $pwAgeLabel = $pwDays === null ? 'Never' : ($pwDays . 'd');
                    $mfaLabel = ((int) $u['mfa_enabled'] === 1) ? 'Enabled' : 'Off';
                    ?>
                    <tr class="<?= $isLocked ? 'row-locked' : '' ?>">
                        <td data-label="User">
                            <div class="users-identity">
                                <?= render_user_avatar($u, 'avatar-sm') ?>
                                <div class="users-identity-text">
                                    <strong class="users-identity-name"><?= e($u['full_name']) ?></strong>
                                    <span class="cell-sub users-cell-sub mono"><?= e($u['username']) ?> &middot; <?= e($u['employee_code']) ?> &middot; <?= e($u['email']) ?></span>
                                </div>
                            </div>
                        </td>
                        <td data-label="Role"><?= render_badge('role', (string) $u['role']) ?></td>
                        <td data-label="Department">
                            <span class="badge badge--dept badge-dept--soft">
                                <?= svg_icon('table', 'icon-xs') ?>
                                <span><?= e($u['department_code']) ?></span>
                            </span>
                        </td>
                        <td data-label="MFA">
                            <?php if ((int) $u['mfa_enabled'] === 1): ?>
                                <?= render_badge('status', 'Active', 'Enabled') ?>
                            <?php else: ?>
                                <span class="badge badge--status badge-mfa-off">
                                    <?= svg_icon('alert', 'icon-xs') ?>
                                    <span>Off</span>
                                </span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Status">
                            <?= render_badge('status', (string) $u['account_status']) ?>
                            <?php if ($isLocked && $u['locked_until']): ?>
                                <span class="cell-sub users-cell-sub ts-mono" data-lock-until="<?= e(strtotime((string) $u['locked_until'])) ?>">
                                    until <?= e(format_datetime($u['locked_until'])) ?>
                                </span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Failed Attempts">
                            <span class="attempt-meter <?= e($meterClass) ?>">
                                <span class="attempt-meter-bar" aria-hidden="true">
                                    <span class="attempt-meter-fill" data-bar-width="<?= e($meterPct) ?>"></span>
                                </span>
                                <span><?= e($attempts) ?>/<?= e(MAX_LOGIN_ATTEMPTS) ?></span>
                            </span>
                        </td>
                        <td data-label="Password Age" class="ts-mono">
                            <?php if ($pwDays === null): ?>
                                <span class="text-muted">Never</span>
                            <?php elseif ($pwDays > 90): ?>
                                <span class="badge badge-pw-stale" title="Password older than 90 days">
                                    <?= svg_icon('clock', 'icon-xs') ?>
                                    <span><?= e($pwDays) ?>d</span>
                                </span>
                            <?php else: ?>
                                <span><?= e($pwDays) ?>d</span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Last Activity">
                            <?= format_timestamp_html($u['last_login_at']) ?>
                            <?php if ($u['last_login_ip']): ?>
                                <span class="cell-sub users-cell-sub ts-mono"><?= e(mask_ip_address($u['last_login_ip'], (string) $currentUser['role'])) ?></span>
                            <?php endif; ?>
                        </td>
                        <td data-label="Actions" class="col-actions-fixed">
                            <div class="table-actions users-table-actions">
                                <a href="<?= e(app_url('admin/users.php?edit=' . $u['user_id'])) ?>"
                                   class="btn btn-secondary btn-sm"
                                   data-edit-user-trigger
                                   data-user-id="<?= e($u['user_id']) ?>"
                                   data-user-username="<?= e($u['username']) ?>"
                                   data-user-fullname="<?= e($u['full_name']) ?>"
                                   data-user-email="<?= e($u['email']) ?>"
                                   data-user-empcode="<?= e($u['employee_code']) ?>"
                                   data-user-role="<?= e($u['role']) ?>"
                                   data-user-dept-id="<?= e($u['department_id']) ?>"
                                   data-user-dept-code="<?= e($u['department_code']) ?>"
                                   data-user-status="<?= e($u['account_status']) ?>"
                                   data-user-mfa="<?= e((int) $u['mfa_enabled']) ?>"
                                   data-user-mfa-label="<?= e($mfaLabel) ?>"
                                   data-user-last-login="<?= e($lastLoginLabel) ?>"
                                   data-user-last-ip="<?= e($lastIpLabel) ?>"
                                   data-user-pw-age="<?= e($pwAgeLabel) ?>"
                                   data-user-avatar-url="<?= e($avatarUrl) ?>"
                                   data-user-initials="<?= e($avatarMeta['initials']) ?>"
                                   data-user-palette="<?= e($avatarMeta['palette_idx']) ?>">Edit</a>
                                <?php if ($isLocked): ?>
                                    <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="inline-form"
                                          data-confirm="Unlock account <?= e($u['username']) ?> and reset failed attempts?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="unlock_user">
                                        <input type="hidden" name="user_id" value="<?= e($u['user_id']) ?>">
                                        <button type="submit" class="btn btn-success btn-sm">Unlock</button>
                                    </form>
                                <?php endif; ?>
                                <?php if (!$isSelf && in_array($u['account_status'], ['Active', 'Inactive'], true)): ?>
                                    <div class="action-menu-wrap" data-action-menu-wrap>
                                        <button type="button"
                                                class="btn btn-secondary btn-sm btn-more-actions"
                                                aria-haspopup="menu"
                                                aria-expanded="false"
                                                aria-controls="<?= e($menuId) ?>"
                                                aria-label="More actions for <?= e($u['username']) ?>"
                                                data-action-menu-trigger>
                                            <span aria-hidden="true">&#8942;</span>
                                        </button>
                                        <div id="<?= e($menuId) ?>" class="action-menu-dropdown is-hidden" role="menu" data-action-menu>
                                            <?php if ($u['account_status'] === 'Active'): ?>
                                                <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="action-menu-form"
                                                      data-prompt-reason="Enter reason for deactivating <?= e($u['username']) ?>:">
                                                    <?= csrf_field() ?>
                                                    <input type="hidden" name="action" value="toggle_status">
                                                    <input type="hidden" name="user_id" value="<?= e($u['user_id']) ?>">
                                                    <input type="hidden" name="new_status" value="Inactive">
                                                    <input type="hidden" name="reason" value="">
                                                    <button type="submit" class="action-menu-item action-menu-item--danger" role="menuitem">
                                                        <?= svg_icon('x_circle', 'icon-xs') ?>
                                                        <span>Deactivate</span>
                                                    </button>
                                                </form>
                                            <?php elseif ($u['account_status'] === 'Inactive'): ?>
                                                <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="action-menu-form"
                                                      data-confirm="Activate account <?= e($u['username']) ?>?">
                                                    <?= csrf_field() ?>
                                                    <input type="hidden" name="action" value="toggle_status">
                                                    <input type="hidden" name="user_id" value="<?= e($u['user_id']) ?>">
                                                    <input type="hidden" name="new_status" value="Active">
                                                    <button type="submit" class="action-menu-item action-menu-item--success" role="menuitem">
                                                        <?= svg_icon('check', 'icon-xs') ?>
                                                        <span>Activate</span>
                                                    </button>
                                                </form>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                <?php endif; ?>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>

    <?php if ($totalPages > 1): ?>
        <div class="table-footer">
            <span class="table-meta">Page <?= e($page) ?> of <?= e($totalPages) ?></span>
            <nav class="pagination-controls" aria-label="User directory pagination">
                <?php if ($page > 1): ?>
                    <a href="<?= e(app_url('admin/users.php?' . http_build_query(array_merge($baseQuery, ['page' => $page - 1])))) ?>" class="btn btn-secondary btn-sm">Previous</a>
                <?php endif; ?>
                <?php
                $startPage = max(1, $page - 2);
                $endPage   = min($totalPages, $page + 2);
                for ($p = $startPage; $p <= $endPage; $p++):
                ?>
                    <a href="<?= e(app_url('admin/users.php?' . http_build_query(array_merge($baseQuery, ['page' => $p])))) ?>"
                       class="btn btn-sm pagination-page <?= $p === $page ? 'btn-primary is-active' : 'btn-secondary' ?>"
                       <?= $p === $page ? 'aria-current="page"' : '' ?>><?= e($p) ?></a>
                <?php endfor; ?>
                <?php if ($page < $totalPages): ?>
                    <a href="<?= e(app_url('admin/users.php?' . http_build_query(array_merge($baseQuery, ['page' => $page + 1])))) ?>" class="btn btn-secondary btn-sm">Next</a>
                <?php endif; ?>
            </nav>
        </div>
    <?php endif; ?>
</section>

<?php
$editAvatarMeta = $editUser ? avatar_fallback_meta((string) $editUser['full_name']) : ['initials' => 'SD', 'palette_idx' => 0];
$editPwDays = ($editUser && !empty($editUser['password_changed_at']))
    ? (int) floor((time() - strtotime((string) $editUser['password_changed_at'])) / 86400)
    : null;
$editLastLogin = ($editUser && !empty($editUser['last_login_at'])) ? format_datetime((string) $editUser['last_login_at']) : 'Never';
$editLastIp = ($editUser && !empty($editUser['last_login_ip'])) ? mask_ip_address((string) $editUser['last_login_ip'], (string) $currentUser['role']) : '—';
$editMfaOn = $editUser && (int) $editUser['mfa_enabled'] === 1;
$editMfaLabel = $editMfaOn ? 'Enabled' : 'Off';
?>
<div class="modal-backdrop <?= $editUser === null ? 'is-hidden' : '' ?>" id="editUserModal" role="dialog" aria-modal="true" aria-labelledby="editUserModalTitle">
    <div class="modal-card modal-card--edit-user">
        <div class="modal-header modal-header--between">
            <h2 id="editUserModalTitle" class="card-title">Edit Account: <span id="editModalUsernameLabel"><?= e($editUser['username'] ?? '') ?></span></h2>
            <button type="button" class="btn btn-secondary btn-sm modal-close-btn" data-close-edit-modal aria-label="Close edit user modal">&times; Close</button>
        </div>

        <div class="edit-user-profile" id="editUserProfileBanner">
            <div class="edit-user-profile-head">
                <div id="editModalAvatar">
                    <?php if ($editUser !== null): ?>
                        <?= render_user_avatar($editUser, 'avatar-md') ?>
                    <?php else: ?>
                        <span class="avatar-circle avatar-md avatar-tone-0" aria-hidden="true">SD</span>
                    <?php endif; ?>
                </div>
                <div class="edit-user-profile-identity">
                    <div class="edit-user-profile-name" id="editModalProfileName"><?= e($editUser['full_name'] ?? '') ?></div>
                    <div class="edit-user-profile-sub mono" id="editModalProfileSub">
                        <?= $editUser ? e($editUser['username'] . ' · ' . $editUser['employee_code'] . ' · ' . $editUser['email']) : '' ?>
                    </div>
                    <div class="edit-user-profile-badges" id="editModalProfileBadges">
                        <?php if ($editUser !== null): ?>
                            <?= render_badge('status', (string) $editUser['account_status']) ?>
                            <?= render_badge('role', (string) $editUser['role']) ?>
                            <span class="badge badge--dept badge-dept--soft">
                                <?= svg_icon('table', 'icon-xs') ?>
                                <span><?= e($editUser['department_code']) ?></span>
                            </span>
                            <span class="badge badge--status <?= $editMfaOn ? 'badge-public' : 'badge-mfa-off' ?>">
                                <?= svg_icon($editMfaOn ? 'check' : 'alert', 'icon-xs') ?>
                                <span><?= e($editMfaLabel) ?></span>
                            </span>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
            <div class="edit-user-profile-meta">
                <div>
                    <span class="edit-meta-label">Last Activity</span>
                    <span class="edit-meta-value mono" id="editModalLastLogin"><?= e($editLastLogin) ?></span>
                    <span class="edit-meta-sub mono" id="editModalLastIp">IP: <?= e($editLastIp) ?></span>
                </div>
                <div>
                    <span class="edit-meta-label">Password Age</span>
                    <span class="edit-meta-value mono" id="editModalPwAge"><?= e($editPwDays === null ? 'Never' : ($editPwDays . 'd')) ?></span>
                </div>
            </div>
        </div>

        <div class="edit-modal-sections">
            <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="edit-modal-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="update_user">
                <input type="hidden" name="user_id" id="edit_user_id" value="<?= e($editUser['user_id'] ?? '') ?>">

                <div class="form-grid">
                    <div class="form-group">
                        <label class="form-label" for="edit_full_name">Full Name</label>
                        <input type="text" id="edit_full_name" name="full_name" class="form-control" value="<?= e($editUser['full_name'] ?? '') ?>" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="edit_email">Email</label>
                        <input type="email" id="edit_email" name="email" class="form-control" value="<?= e($editUser['email'] ?? '') ?>" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="edit_role">Role</label>
                        <select id="edit_role" name="role" class="form-control">
                            <?php foreach (ROLES as $r): ?>
                                <option value="<?= e($r) ?>" <?= ($editUser && $editUser['role'] === $r) ? 'selected' : '' ?>><?= e($r) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="edit_dept">Department</label>
                        <select id="edit_dept" name="department_id" class="form-control">
                            <?php foreach ($departments as $d): ?>
                                <option value="<?= e($d['department_id']) ?>" <?= ($editUser && (int) $editUser['department_id'] === (int) $d['department_id']) ? 'selected' : '' ?>>
                                    <?= e($d['department_code'] . ' — ' . $d['department_name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label" for="dept_change_reason">Department Change Reason (required if changing department)</label>
                    <input type="text" id="dept_change_reason" name="dept_change_reason" class="form-control" maxlength="250" placeholder="e.g., Internal transfer approved by HR">
                </div>
                <div class="btn-row">
                    <button type="submit" class="btn btn-primary">Save Account Updates</button>
                    <button type="button" class="btn btn-secondary" data-close-edit-modal>Cancel</button>
                </div>
            </form>

            <div class="edit-modal-reset-box">
                <h3 class="edit-reset-title">Reset Password</h3>
                <p class="text-sm text-muted">Generates a strong temporary password server-side (or uses a custom one) and forces a change upon next login.</p>
                <form method="post" action="<?= e(app_url('admin/users.php')) ?>" autocomplete="off" class="edit-reset-form">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="reset_password">
                    <input type="hidden" name="user_id" id="reset_pw_user_id" value="<?= e($editUser['user_id'] ?? '') ?>">
                    <div class="form-group">
                        <label class="form-label" for="temp_password">Custom Temporary Password (leave blank to auto-generate)</label>
                        <input type="password" id="temp_password" name="temp_password" class="form-control" minlength="<?= e(PASSWORD_MIN_LENGTH) ?>">
                    </div>
                    <button type="submit" class="btn btn-warning">Set Temporary Password</button>
                </form>
            </div>
        </div>
    </div>
</div>

<div class="modal-backdrop <?= (empty($errors) || ($_POST['action'] ?? '') !== 'create_user') ? 'is-hidden' : '' ?>" id="createUserModal" role="dialog" aria-modal="true" aria-labelledby="createUserModalTitle">
    <div class="modal-card modal-card--edit-user">
        <div class="modal-header modal-header--between">
            <div>
                <h2 id="createUserModalTitle" class="card-title">Create New Enterprise Account</h2>
                <p class="card-subtitle">A strong one-time temporary password is generated server-side and forced to change on first login.</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm modal-close-btn" data-close-create-modal aria-label="Close create user modal">&times; Close</button>
        </div>
        <form method="post" action="<?= e(app_url('admin/users.php')) ?>" enctype="multipart/form-data" autocomplete="off">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create_user">

            <div class="form-group" style="display:flex; align-items:center; gap:14px; margin-bottom:14px;">
                <span class="avatar-circle avatar-md avatar-tone-0" id="newAvatarPreview" aria-hidden="true" style="overflow:hidden; flex-shrink:0;">
                    <span id="newAvatarInitials">SD</span>
                    <img id="newAvatarPreviewImg" src="" alt="" class="is-hidden" style="width:100%; height:100%; object-fit:cover;">
                </span>
                <div style="flex:1; min-width:0;">
                    <label class="form-label" for="new_avatar_file">Profile Picture <span class="text-xs text-muted">(Optional)</span></label>
                    <input type="file"
                           id="new_avatar_file"
                           name="avatar_file"
                           class="form-control"
                           accept="image/jpeg,image/png,image/webp">
                    <span class="form-hint">JPEG, PNG, or static WebP (max 2 MB).</span>
                </div>
            </div>

            <div class="form-grid">
                <div class="form-group">
                    <label class="form-label" for="new_full_name">Full Name <span class="required-mark">*</span></label>
                    <input type="text" id="new_full_name" name="full_name" class="form-control" maxlength="120" required>
                </div>
                <div class="form-group">
                    <label class="form-label" for="new_emp_code">Employee Code <span class="required-mark">*</span></label>
                    <input type="text" id="new_emp_code" name="employee_code" class="form-control" maxlength="20" placeholder="EMP-0013" required>
                </div>
                <div class="form-group">
                    <label class="form-label" for="new_username">Username <span class="required-mark">*</span></label>
                    <input type="text" id="new_username" name="username" class="form-control" maxlength="50" placeholder="j.dela.cruz"
                           data-unique-check="<?= e(app_url('admin/users.php?check_unique=1&field=username')) ?>" required>
                    <span class="form-hint" id="usernameUniqueMsg"></span>
                </div>
                <div class="form-group">
                    <label class="form-label" for="new_email">Email Address <span class="required-mark">*</span></label>
                    <input type="email" id="new_email" name="email" class="form-control" maxlength="120"
                           data-unique-check="<?= e(app_url('admin/users.php?check_unique=1&field=email')) ?>" required>
                    <span class="form-hint" id="emailUniqueMsg"></span>
                </div>
                <div class="form-group">
                    <label class="form-label" for="new_role">Assigned Role <span class="required-mark">*</span></label>
                    <select id="new_role" name="role" class="form-control" required>
                        <?php foreach (ROLES as $r): ?>
                            <option value="<?= e($r) ?>"><?= e($r) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label" for="new_dept">Department <span class="required-mark">*</span></label>
                    <select id="new_dept" name="department_id" class="form-control" required>
                        <?php foreach ($departments as $d): ?>
                            <option value="<?= e($d['department_id']) ?>"><?= e($d['department_code'] . ' — ' . $d['department_name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <div class="btn-row">
                <button type="submit" class="btn btn-primary">Create User Account</button>
                <button type="button" class="btn btn-secondary" data-close-create-modal>Cancel</button>
            </div>
        </form>
    </div>
</div>

<?php $adminPwOtpSent = $_SESSION['admin_pw_otp_sent'][$adminId] ?? null; ?>
<?php if (is_array($pendingPwReset)): ?>
<div class="modal-backdrop" id="adminPwAuthModal" role="dialog" aria-modal="true" aria-labelledby="adminPwAuthModalTitle">
    <div class="modal-card">
        <div class="modal-header modal-header--between">
            <h2 id="adminPwAuthModalTitle" class="card-title"><?= svg_icon('lock', 'icon-xs') ?> Authorize Password Reset</h2>
            <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="cancel_reset_password">
                <button type="submit" class="btn btn-secondary btn-sm modal-close-btn" aria-label="Cancel password reset">&times; Cancel</button>
            </form>
        </div>

        <p class="card-subtitle mb-3">
            <?php if ($adminMfaActive): ?>
                MFA is enabled on your administrator account. Enter your 4-digit MFA setup code to authorize resetting the password for
                <strong><?= e($pendingPwReset['target_username'] ?? '') ?></strong>.
            <?php else: ?>
                Enter the <?= e(OTP_CODE_LENGTH) ?>-digit Email OTP sent to
                <strong><?= e(is_array($adminPwOtpSent) ? ($adminPwOtpSent['masked_email'] ?? otp_mask_email((string) $currentUser['email'])) : otp_mask_email((string) $currentUser['email'])) ?></strong>
                to authorize resetting the password for <strong><?= e($pendingPwReset['target_username'] ?? '') ?></strong>.
            <?php endif; ?>
        </p>

        <?php if (!empty($resetAuthErrors)): ?>
            <div class="alert alert-error mb-3" role="alert">
                <span><?= e(implode(' ', $resetAuthErrors)) ?></span>
            </div>
        <?php endif; ?>

        <form method="post" action="<?= e(app_url('admin/users.php')) ?>" autocomplete="off">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="authorize_reset_password">
            <div class="form-group">
                <?php if ($adminMfaActive): ?>
                    <label class="form-label" for="admin_pw_auth_mfa_code">4-Digit MFA Setup Code <span class="required-mark">*</span></label>
                    <input type="password"
                           id="admin_pw_auth_mfa_code"
                           name="mfa_code"
                           class="form-control"
                           inputmode="numeric"
                           pattern="[0-9]{4}"
                           maxlength="4"
                           required
                           autofocus
                           placeholder="Enter 4-digit MFA code">
                <?php else: ?>
                    <label class="form-label" for="admin_pw_auth_otp_code"><?= e(OTP_CODE_LENGTH) ?>-Digit Email OTP <span class="required-mark">*</span></label>
                    <input type="text"
                           id="admin_pw_auth_otp_code"
                           name="otp_code"
                           class="form-control"
                           inputmode="numeric"
                           pattern="[0-9]{<?= e(OTP_CODE_LENGTH) ?>}"
                           maxlength="<?= e(OTP_CODE_LENGTH) ?>"
                           required
                           autofocus
                           placeholder="Enter <?= e(OTP_CODE_LENGTH) ?>-digit OTP">
                <?php endif; ?>
            </div>
            <div class="btn-row" style="justify-content:flex-end;">
                <?php if (!$adminMfaActive): ?>
                    <button type="submit" form="resendAdminResetOtpForm" class="btn btn-secondary btn-sm">Resend OTP</button>
                <?php endif; ?>
                <button type="submit" class="btn btn-warning btn-sm">Verify &amp; Set Temporary Password</button>
            </div>
        </form>
        <?php if (!$adminMfaActive): ?>
            <form id="resendAdminResetOtpForm" method="post" action="<?= e(app_url('admin/users.php')) ?>" class="is-hidden">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="resend_reset_password_otp">
            </form>
        <?php endif; ?>
    </div>
</div>
<?php endif; ?>

<?php include APP_ROOT . '/includes/footer.php'; ?>
