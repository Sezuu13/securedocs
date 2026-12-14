<?php
/**
 * SecureDocs - User Profile & Password Management Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$pageTitle = 'My Profile & Account Security';
$pageSubtitle = 'Manage your password and inspect your assigned clearance permissions.';
$activeNav = 'profile';

$pwErrors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'change_password') {
    csrf_require_valid();

    $pwResult = change_own_password(
        $pdo,
        $currentUser,
        (string) ($_POST['current_password'] ?? ''),
        (string) ($_POST['new_password'] ?? ''),
        (string) ($_POST['confirm_password'] ?? '')
    );

    if ($pwResult['ok']) {
        flash_set('success', 'Your password has been updated securely.');
        redirect_to('profile.php');
    }
    $pwErrors = $pwResult['errors'];
}

$assignedPerms = fetch_user_assigned_permissions($pdo, (int) $currentUser['user_id']);

include APP_ROOT . '/includes/header.php';
?>

<div class="grid-two">
    <!-- Account Overview -->
    <section class="card">
        <div class="card-header">
            <h2 class="card-title">Account Identity &amp; Clearance</h2>
            <span class="badge <?= e(status_badge_class($currentUser['account_status'])) ?>">
                <?= e($currentUser['account_status']) ?>
            </span>
        </div>
        <dl class="meta-list">
            <div class="meta-item">
                <dt>Full Name</dt>
                <dd><?= e($currentUser['full_name']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Employee Code</dt>
                <dd class="mono"><?= e($currentUser['employee_code']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Username</dt>
                <dd class="mono"><?= e($currentUser['username']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Email Address</dt>
                <dd><?= e($currentUser['email']) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Assigned Role</dt>
                <dd><span class="badge badge-role"><?= e($currentUser['role']) ?></span></dd>
            </div>
            <div class="meta-item">
                <dt>Department</dt>
                <dd><?= e($currentUser['department_name']) ?> (<?= e($currentUser['department_code']) ?>)</dd>
            </div>
            <div class="meta-item">
                <dt>Last Successful Login</dt>
                <dd><?= e(format_datetime($currentUser['last_login_at'])) ?></dd>
            </div>
            <div class="meta-item">
                <dt>Last Login IP</dt>
                <dd class="mono"><?= e($currentUser['last_login_ip'] ?: '—') ?></dd>
            </div>
            <div class="meta-item">
                <dt>Password Last Changed</dt>
                <dd><?= e(format_datetime($currentUser['password_changed_at'])) ?></dd>
            </div>
        </dl>
    </section>

    <!-- Password Change Form -->
    <section class="card">
        <div class="card-header">
            <div>
                <h2 class="card-title">Change Password</h2>
                <p class="card-subtitle">Current password verification and strong complexity rules are enforced.</p>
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
                <input type="password" id="current_password" name="current_password" class="form-control" required>
            </div>

            <div class="form-group">
                <label class="form-label" for="new_password">New Password <span class="required-mark">*</span></label>
                <input type="password"
                       id="new_password"
                       name="new_password"
                       class="form-control"
                       data-strength-meter="pwStrengthBar"
                       data-pw-new
                       minlength="<?= e(PASSWORD_MIN_LENGTH) ?>"
                       required>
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
                <input type="password" id="confirm_password" name="confirm_password" class="form-control" data-pw-confirm required>
            </div>

            <button type="submit" class="btn btn-primary">
                <?= svg_icon('key', 'icon-xs') ?> Update Password Securely
            </button>
        </form>
    </section>
</div>

<!-- Explicit Restricted Permissions Table -->
<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Explicitly Assigned Document Clearances</h2>
            <p class="card-subtitle">Restricted or cross-departmental documents explicitly granted to your account.</p>
        </div>
    </div>
    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Document</th>
                    <th>Classification</th>
                    <th>Permissions</th>
                    <th>Granted By</th>
                    <th>Expires</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($assignedPerms)): ?>
                <tr><td colspan="6" class="empty-state">No explicit Restricted document permissions are assigned to your account.</td></tr>
            <?php else: ?>
                <?php foreach ($assignedPerms as $perm): ?>
                    <?php $expired = $perm['expires_at'] !== null && strtotime((string) $perm['expires_at']) <= time(); ?>
                    <tr>
                        <td>
                            <span class="doc-title-link"><?= e($perm['title']) ?></span>
                            <span class="cell-sub mono"><?= e($perm['document_code']) ?> &middot; <?= e($perm['department_code']) ?></span>
                        </td>
                        <td><span class="badge <?= e(classification_badge_class($perm['classification'])) ?>"><?= e($perm['classification']) ?></span></td>
                        <td>
                            <?= (int) $perm['can_view'] === 1 ? '<span class="badge badge-internal">View</span> ' : '' ?>
                            <?= (int) $perm['can_download'] === 1 ? '<span class="badge badge-public">Download</span>' : '' ?>
                        </td>
                        <td><?= e($perm['granted_by_name']) ?></td>
                        <td>
                            <?php if ($perm['expires_at'] === null): ?>
                                Never
                            <?php elseif ($expired): ?>
                                <span class="badge badge-compromised">Expired</span>
                            <?php else: ?>
                                <?= e(format_datetime($perm['expires_at'])) ?>
                            <?php endif; ?>
                        </td>
                        <td>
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

<?php include APP_ROOT . '/includes/footer.php'; ?>
