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

$pageTitle = 'User & Account Management';
$pageSubtitle = 'Create accounts, assign RBAC roles, unlock locked accounts, and manage activation status.';
$activeNav = 'users';

$departments = fetch_departments($pdo);
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'create_user') {
        $fullName   = trim((string) ($_POST['full_name'] ?? ''));
        $username   = strtolower(trim((string) ($_POST['username'] ?? '')));
        $email      = strtolower(trim((string) ($_POST['email'] ?? '')));
        $empCode    = strtoupper(trim((string) ($_POST['employee_code'] ?? '')));
        $role       = (string) ($_POST['role'] ?? '');
        $deptId     = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id']) ? (int) $_POST['department_id'] : 0;
        $password   = (string) ($_POST['password'] ?? '');
        $mustChange = isset($_POST['must_change_password']) ? 1 : 0;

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
            $errors[] = 'Employee code must be 3–20 uppercase alphanumeric characters/hyphens (e.g., EMP-0009).';
        }
        if (!in_array($role, ROLES, true)) {
            $errors[] = 'Invalid RBAC role selected.';
        }

        $dChk = $pdo->prepare('SELECT department_id FROM departments WHERE department_id = :id LIMIT 1');
        $dChk->execute([':id' => $deptId]);
        if (!$dChk->fetchColumn()) {
            $errors[] = 'Selected department does not exist.';
        }

        $errors = array_merge($errors, validate_password_strength($password, $username));

        if (empty($errors)) {
            $dupChk = $pdo->prepare('SELECT COUNT(*) FROM users WHERE username = :u OR email = :e OR employee_code = :c');
            $dupChk->execute([':u' => $username, ':e' => $email, ':c' => $empCode]);
            if ((int) $dupChk->fetchColumn() > 0) {
                $errors[] = 'A user with that username, email, or employee code already exists.';
            }
        }

        if (empty($errors)) {
            $ins = $pdo->prepare(
                'INSERT INTO users (
                    employee_code, username, email, full_name, password_hash,
                    role, department_id, account_status, must_change_password,
                    password_changed_at, created_by
                ) VALUES (
                    :code, :username, :email, :full_name, :hash,
                    :role, :dept_id, "Active", :must_change,
                    NOW(), :created_by
                )'
            );
            $ins->execute([
                ':code'        => $empCode,
                ':username'    => $username,
                ':email'       => $email,
                ':full_name'   => $fullName,
                ':hash'        => hash_user_password($password),
                ':role'        => $role,
                ':dept_id'     => $deptId,
                ':must_change' => $mustChange,
                ':created_by'  => (int) $currentUser['user_id'],
            ]);
            $newUserId = (int) $pdo->lastInsertId();

            audit_log(
                $pdo,
                'USER_CREATED',
                sprintf('Created user account "%s" (%s) with role "%s" in dept #%d.', $username, $fullName, $role, $deptId),
                'INFO',
                null,
                (int) $currentUser['user_id'],
                (string) $currentUser['username'],
                $newUserId
            );

            flash_set('success', sprintf('Account "%s" created successfully.', $username));
            redirect_to('admin/users.php');
        }
    } elseif ($action === 'update_user') {
        $targetId = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $fullName = trim((string) ($_POST['full_name'] ?? ''));
        $email    = strtolower(trim((string) ($_POST['email'] ?? '')));
        $role     = (string) ($_POST['role'] ?? '');
        $deptId   = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id']) ? (int) $_POST['department_id'] : 0;

        $tStmt = $pdo->prepare('SELECT * FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if (!$target) {
            $errors[] = 'Target user not found.';
        } elseif ($targetId === (int) $currentUser['user_id'] && $role !== 'System Administrator') {
            $errors[] = 'Safety guard: you cannot demote your own System Administrator account.';
        } elseif ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || !in_array($role, ROLES, true)) {
            $errors[] = 'Invalid user profile fields submitted.';
        } else {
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
                } else {
                    audit_log(
                        $pdo,
                        'USER_UPDATED',
                        sprintf('Updated profile/department details for "%s".', $target['username']),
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

        if ($targetId === (int) $currentUser['user_id']) {
            flash_set('error', 'Safety guard: you cannot deactivate or lock your own active administrator account.');
            redirect_to('admin/users.php');
        }
        if (!in_array($newStatus, ACCOUNT_STATUSES, true)) {
            flash_set('error', 'Invalid status value.');
            redirect_to('admin/users.php');
        }

        $tStmt = $pdo->prepare('SELECT user_id, username, account_status FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if ($target) {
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
                sprintf('Changed account status for "%s" from %s to %s.', $target['username'], $target['account_status'], $newStatus),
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
        $tempPw   = (string) ($_POST['temp_password'] ?? '');

        $tStmt = $pdo->prepare('SELECT user_id, username FROM users WHERE user_id = :id LIMIT 1');
        $tStmt->execute([':id' => $targetId]);
        $target = $tStmt->fetch();

        if (!$target) {
            $errors[] = 'Target user not found.';
        } else {
            $pwErrs = validate_password_strength($tempPw, (string) $target['username']);
            if (!empty($pwErrs)) {
                $errors = array_merge($errors, $pwErrs);
            } else {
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
                    sprintf('Administrator reset password for "%s" and flagged mandatory password change.', $target['username']),
                    'WARNING',
                    null,
                    (int) $currentUser['user_id'],
                    (string) $currentUser['username'],
                    $targetId
                );
                flash_set('success', sprintf('Temporary password set for "%s". User must change it on next sign-in.', $target['username']));
                redirect_to('admin/users.php');
            }
        }
    }
}

$users = fetch_all_users_with_departments($pdo);

$counts = ['total' => count($users), 'Active' => 0, 'Inactive' => 0, 'Locked' => 0];
foreach ($users as $u) {
    $counts[$u['account_status']] = ($counts[$u['account_status']] ?? 0) + 1;
}

$editUser = null;
if (isset($_GET['edit']) && ctype_digit((string) $_GET['edit'])) {
    $editId = (int) $_GET['edit'];
    foreach ($users as $u) {
        if ((int) $u['user_id'] === $editId) {
            $editUser = $u;
            break;
        }
    }
}

include APP_ROOT . '/includes/header.php';
?>

<section class="grid-stats">
    <div class="stat-card">
        <div>
            <div class="stat-label">Total Accounts</div>
            <div class="stat-value"><?= e($counts['total']) ?></div>
        </div>
        <div class="stat-icon stat-icon-blue"><?= svg_icon('users', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Active</div>
            <div class="stat-value"><?= e($counts['Active']) ?></div>
        </div>
        <div class="stat-icon stat-icon-green"><?= svg_icon('check', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Locked Out</div>
            <div class="stat-value <?= $counts['Locked'] > 0 ? 'text-danger' : '' ?>"><?= e($counts['Locked']) ?></div>
        </div>
        <div class="stat-icon stat-icon-red"><?= svg_icon('lock', 'icon-md') ?></div>
    </div>
    <div class="stat-card">
        <div>
            <div class="stat-label">Deactivated</div>
            <div class="stat-value"><?= e($counts['Inactive']) ?></div>
        </div>
        <div class="stat-icon stat-icon-amber"><?= svg_icon('alert', 'icon-md') ?></div>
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
            <p class="card-subtitle">Locked accounts display remaining lockout timestamps and can be unlocked immediately.</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-toggle-target="createUserPanel">
            + Create New Account
        </button>
    </div>

    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Department</th>
                    <th>Status</th>
                    <th>Failed Attempts</th>
                    <th>Last Login</th>
                    <th>Actions</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($users as $u): ?>
                <tr class="<?= $u['account_status'] === 'Locked' ? 'row-compromised' : '' ?>">
                    <td>
                        <strong><?= e($u['full_name']) ?></strong>
                        <span class="cell-sub mono"><?= e($u['username']) ?> &middot; <?= e($u['employee_code']) ?> &middot; <?= e($u['email']) ?></span>
                    </td>
                    <td><span class="badge badge-role"><?= e($u['role']) ?></span></td>
                    <td><span class="badge badge-dept"><?= e($u['department_code']) ?></span></td>
                    <td>
                        <span class="badge <?= e(status_badge_class($u['account_status'])) ?>"><?= e($u['account_status']) ?></span>
                        <?php if ($u['account_status'] === 'Locked' && $u['locked_until']): ?>
                            <span class="cell-sub text-xs">until <?= e(format_datetime($u['locked_until'])) ?></span>
                        <?php endif; ?>
                    </td>
                    <td class="mono"><?= e($u['failed_login_count']) ?> / <?= e(MAX_LOGIN_ATTEMPTS) ?></td>
                    <td class="text-xs">
                        <?= e(format_datetime($u['last_login_at'])) ?>
                        <?php if ($u['last_login_ip']): ?>
                            <span class="cell-sub mono"><?= e($u['last_login_ip']) ?></span>
                        <?php endif; ?>
                    </td>
                    <td>
                        <div class="table-actions">
                            <a href="<?= e(app_url('admin/users.php?edit=' . $u['user_id'])) ?>" class="btn btn-secondary btn-sm">Edit</a>
                            <?php if ($u['account_status'] === 'Locked'): ?>
                                <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="inline-form">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="unlock_user">
                                    <input type="hidden" name="user_id" value="<?= e($u['user_id']) ?>">
                                    <button type="submit" class="btn btn-success btn-sm">Unlock</button>
                                </form>
                            <?php endif; ?>
                            <?php if ((int) $u['user_id'] !== (int) $currentUser['user_id']): ?>
                                <?php if ($u['account_status'] === 'Active'): ?>
                                    <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="inline-form"
                                          data-confirm="Deactivate account <?= e($u['username']) ?>? They will be blocked from signing in immediately.">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="toggle_status">
                                        <input type="hidden" name="user_id" value="<?= e($u['user_id']) ?>">
                                        <input type="hidden" name="new_status" value="Inactive">
                                        <button type="submit" class="btn btn-danger btn-sm">Deactivate</button>
                                    </form>
                                <?php elseif ($u['account_status'] === 'Inactive'): ?>
                                    <form method="post" action="<?= e(app_url('admin/users.php')) ?>" class="inline-form">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="toggle_status">
                                        <input type="hidden" name="user_id" value="<?= e($u['user_id']) ?>">
                                        <input type="hidden" name="new_status" value="Active">
                                        <button type="submit" class="btn btn-success btn-sm">Activate</button>
                                    </form>
                                <?php endif; ?>
                            <?php endif; ?>
                        </div>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</section>

<?php if ($editUser !== null): ?>
<div class="grid-two">
    <section class="card">
        <div class="card-header">
            <h2 class="card-title">Edit Account: <?= e($editUser['username']) ?></h2>
            <a href="<?= e(app_url('admin/users.php')) ?>" class="btn btn-secondary btn-sm">Close</a>
        </div>
        <form method="post" action="<?= e(app_url('admin/users.php')) ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="update_user">
            <input type="hidden" name="user_id" value="<?= e($editUser['user_id']) ?>">

            <div class="form-group">
                <label class="form-label" for="edit_full_name">Full Name</label>
                <input type="text" id="edit_full_name" name="full_name" class="form-control" value="<?= e($editUser['full_name']) ?>" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="edit_email">Email</label>
                <input type="email" id="edit_email" name="email" class="form-control" value="<?= e($editUser['email']) ?>" required>
            </div>
            <div class="form-grid">
                <div class="form-group">
                    <label class="form-label" for="edit_role">Role</label>
                    <select id="edit_role" name="role" class="form-control">
                        <?php foreach (ROLES as $r): ?>
                            <option value="<?= e($r) ?>" <?= $editUser['role'] === $r ? 'selected' : '' ?>><?= e($r) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label" for="edit_dept">Department</label>
                    <select id="edit_dept" name="department_id" class="form-control">
                        <?php foreach ($departments as $d): ?>
                            <option value="<?= e($d['department_id']) ?>" <?= (int) $editUser['department_id'] === (int) $d['department_id'] ? 'selected' : '' ?>>
                                <?= e($d['department_code'] . ' — ' . $d['department_name']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <button type="submit" class="btn btn-primary">Save Account Updates</button>
        </form>
    </section>

    <section class="card">
        <div class="card-header">
            <h2 class="card-title">Reset Password for <?= e($editUser['username']) ?></h2>
        </div>
        <p class="text-sm text-muted">Assigns a strong temporary password and forces the user to change it upon next login.</p>
        <form method="post" action="<?= e(app_url('admin/users.php')) ?>" autocomplete="off">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="reset_password">
            <input type="hidden" name="user_id" value="<?= e($editUser['user_id']) ?>">
            <div class="form-group">
                <label class="form-label" for="temp_password">New Temporary Password</label>
                <input type="password" id="temp_password" name="temp_password" class="form-control" minlength="<?= e(PASSWORD_MIN_LENGTH) ?>" required>
                <p class="form-hint">Min 12 chars with uppercase, lowercase, digit, and special character.</p>
            </div>
            <button type="submit" class="btn btn-warning">Set Temporary Password</button>
        </form>
    </section>
</div>
<?php endif; ?>

<section class="card <?= empty($errors) ? 'is-hidden' : '' ?>" id="createUserPanel">
    <div class="card-header">
        <div>
            <h2 class="card-title">Create New Enterprise Account</h2>
            <p class="card-subtitle">All passwords are stored exclusively as BCRYPT cost-12 hashes.</p>
        </div>
    </div>
    <form method="post" action="<?= e(app_url('admin/users.php')) ?>" autocomplete="off">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create_user">

        <div class="form-grid">
            <div class="form-group">
                <label class="form-label" for="new_full_name">Full Name <span class="required-mark">*</span></label>
                <input type="text" id="new_full_name" name="full_name" class="form-control" maxlength="120" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="new_emp_code">Employee Code <span class="required-mark">*</span></label>
                <input type="text" id="new_emp_code" name="employee_code" class="form-control" maxlength="20" placeholder="EMP-0009" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="new_username">Username <span class="required-mark">*</span></label>
                <input type="text" id="new_username" name="username" class="form-control" maxlength="50" placeholder="j.dela.cruz" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="new_email">Email Address <span class="required-mark">*</span></label>
                <input type="email" id="new_email" name="email" class="form-control" maxlength="120" required>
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
            <div class="form-group form-group-full">
                <label class="form-label" for="create_password">Initial Password <span class="required-mark">*</span></label>
                <input type="password"
                       id="create_password"
                       name="password"
                       class="form-control"
                       data-strength-meter="createPwStrength"
                       minlength="<?= e(PASSWORD_MIN_LENGTH) ?>"
                       required>
                <div class="strength-meter"><div id="createPwStrength" class="strength-bar"></div></div>
                <ul class="policy-list" data-policy-for="create_password">
                    <li data-rule="length">At least <?= e(PASSWORD_MIN_LENGTH) ?> characters</li>
                    <li data-rule="upper">One uppercase letter</li>
                    <li data-rule="lower">One lowercase letter</li>
                    <li data-rule="number">One number</li>
                    <li data-rule="special">One special character</li>
                </ul>
            </div>
            <div class="form-group form-group-full">
                <label class="checkbox-row">
                    <input type="checkbox" name="must_change_password" value="1" checked>
                    <span>Require user to change password on first sign-in</span>
                </label>
            </div>
        </div>
        <button type="submit" class="btn btn-primary">Create User Account</button>
    </form>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
