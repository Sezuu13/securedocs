<?php
/**
 * SecureDocs - Department Manager: Explicit Document Permissions (ACL) Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$rawId = $_GET['id'] ?? ($_GET['doc_id'] ?? ($_POST['document_id'] ?? ''));
if (!is_string($rawId) || !ctype_digit($rawId) || (int) $rawId <= 0) {
    flash_set('error', 'Invalid document reference.');
    redirect_to('documents/index.php');
}
$docId = (int) $rawId;

$doc = fetch_document_with_department($pdo, $docId);

if (!$doc) {
    http_response_code(404);
    render_access_denied('Document Not Found', 'The requested document does not exist.');
}

if (!can_manage_permissions($doc, $currentUser)) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        sprintf(
            'Blocked unauthorized ACL management attempt by %s (%s) on %s (dept #%d).',
            $currentUser['username'],
            $currentUser['role'],
            $doc['document_code'],
            (int) $doc['department_id']
        ),
        'CRITICAL',
        $docId
    );
    render_access_denied(
        'Permission Management Denied',
        'Only System Administrators or the owning Department Manager can assign or revoke Restricted document access.'
    );
}

$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'grant') {
        $targetUserId = isset($_POST['user_id']) && ctype_digit((string) $_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $canView      = 1;
        $canDownload  = isset($_POST['can_download']) ? 1 : 0;
        $notes        = trim((string) ($_POST['notes'] ?? ''));
        $expiresRaw   = trim((string) ($_POST['expires_at'] ?? ''));
        $expiresAt    = null;

        if ($expiresRaw !== '') {
            $ts = strtotime($expiresRaw);
            if ($ts === false || $ts <= time()) {
                $errors[] = 'Expiration date must be a valid future date/time.';
            } else {
                $expiresAt = date('Y-m-d H:i:s', $ts);
            }
        }

        $uStmt = $pdo->prepare('SELECT user_id, username, full_name, role, account_status FROM users WHERE user_id = :uid LIMIT 1');
        $uStmt->execute([':uid' => $targetUserId]);
        $targetUser = $uStmt->fetch();

        if (!$targetUser || $targetUser['account_status'] === 'Inactive') {
            $errors[] = 'Please select an active user account.';
        }

        if (empty($errors) && $targetUser) {
            $upsert = $pdo->prepare(
                'INSERT INTO document_permissions (
                    document_id, user_id, can_view, can_download, granted_by, notes, expires_at
                ) VALUES (
                    :doc_id, :uid, :can_view, :can_download, :granted_by, :notes, :expires_at
                ) ON DUPLICATE KEY UPDATE
                    can_view = VALUES(can_view),
                    can_download = VALUES(can_download),
                    granted_by = VALUES(granted_by),
                    notes = VALUES(notes),
                    expires_at = VALUES(expires_at),
                    created_at = NOW()'
            );
            $upsert->execute([
                ':doc_id'       => $docId,
                ':uid'          => $targetUserId,
                ':can_view'     => $canView,
                ':can_download' => $canDownload,
                ':granted_by'   => (int) $currentUser['user_id'],
                ':notes'        => mb_substr($notes, 0, 255),
                ':expires_at'   => $expiresAt,
            ]);

            audit_log(
                $pdo,
                'PERMISSION_GRANTED',
                sprintf(
                    'Granted access (view=%d, download=%d, expires=%s) on %s to %s (%s).',
                    $canView,
                    $canDownload,
                    $expiresAt ?? 'never',
                    $doc['document_code'],
                    $targetUser['username'],
                    $targetUser['role']
                ),
                'INFO',
                $docId,
                (int) $currentUser['user_id'],
                (string) $currentUser['username'],
                $targetUserId
            );

            flash_set('success', sprintf('Access permission granted to %s.', $targetUser['full_name']));
            redirect_to('documents/permissions.php?id=' . $docId);
        }
    } elseif ($action === 'revoke') {
        $permId = isset($_POST['permission_id']) && ctype_digit((string) $_POST['permission_id']) ? (int) $_POST['permission_id'] : 0;

        $pStmt = $pdo->prepare(
            'SELECT dp.permission_id, dp.user_id, u.username, u.full_name
             FROM document_permissions dp
             INNER JOIN users u ON u.user_id = dp.user_id
             WHERE dp.permission_id = :pid AND dp.document_id = :doc_id
             LIMIT 1'
        );
        $pStmt->execute([':pid' => $permId, ':doc_id' => $docId]);
        $permRow = $pStmt->fetch();

        if ($permRow) {
            $del = $pdo->prepare('DELETE FROM document_permissions WHERE permission_id = :pid AND document_id = :doc_id');
            $del->execute([':pid' => $permId, ':doc_id' => $docId]);

            audit_log(
                $pdo,
                'PERMISSION_REVOKED',
                sprintf('Revoked explicit access on %s from %s.', $doc['document_code'], $permRow['username']),
                'WARNING',
                $docId,
                (int) $currentUser['user_id'],
                (string) $currentUser['username'],
                (int) $permRow['user_id']
            );

            flash_set('success', sprintf('Access revoked for %s.', $permRow['full_name']));
        }
        redirect_to('documents/permissions.php?id=' . $docId);
    }
}

$permissions = fetch_document_permissions($pdo, $docId);
$usersList = fetch_assignable_users($pdo, false);

$pageTitle = 'Manage Access Control — ' . $doc['document_code'];
$pageSubtitle = 'Assign or revoke explicit user clearance in document_permissions.';
$activeNav = 'documents';

include APP_ROOT . '/includes/header.php';
?>

<div class="mb-3 btn-row">
    <?php if (can_view_document($pdo, $doc, $currentUser)): ?>
        <a href="<?= e(app_url('documents/view.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">&larr; Back to Document</a>
    <?php else: ?>
        <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">&larr; Back to Document Vault</a>
    <?php endif; ?>
    <span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span>
    <span class="badge badge-dept"><?= e($doc['department_code']) ?></span>
</div>

<?php if ($doc['classification'] !== 'Restricted'): ?>
<div class="callout">
    <strong>Classification Notice:</strong> This document is currently classified as <strong><?= e($doc['classification']) ?></strong>.
    Explicit entries in <code>document_permissions</code> are primarily required for <strong>Restricted</strong> records, though they may also grant cross-department exception access for <em>Internal</em> or <em>Confidential</em> files.
</div>
<?php endif; ?>

<div class="grid-main-side">
    <section class="card">
        <div class="card-header">
            <div>
                <h2 class="card-title">Current Explicit Assignments (<?= e(count($permissions)) ?>)</h2>
                <p class="card-subtitle">System Administrators retain oversight access. All other users require an active entry below for Restricted files.</p>
            </div>
        </div>

        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>User</th>
                        <th>Role / Dept</th>
                        <th>Permissions</th>
                        <th>Granted By</th>
                        <th>Expires</th>
                        <th>Notes</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                <?php if (empty($permissions)): ?>
                    <tr><td colspan="7" class="empty-state">No users have been explicitly granted access yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($permissions as $perm): ?>
                        <?php $expired = $perm['expires_at'] !== null && strtotime((string) $perm['expires_at']) <= time(); ?>
                        <tr>
                            <td>
                                <strong><?= e($perm['full_name']) ?></strong>
                                <span class="cell-sub mono"><?= e($perm['username']) ?></span>
                            </td>
                            <td>
                                <span class="text-xs"><?= e($perm['role']) ?></span>
                                <span class="cell-sub"><?= e($perm['department_code']) ?></span>
                            </td>
                            <td>
                                <div class="badge-group">
                                    <?= (int) $perm['can_view'] === 1 ? '<span class="badge badge-internal">View</span>' : '' ?>
                                    <?= (int) $perm['can_download'] === 1 ? '<span class="badge badge-public">Download</span>' : '' ?>
                                </div>
                            </td>
                            <td class="text-sm"><?= e($perm['granted_by_name']) ?></td>
                            <td class="text-xs">
                                <?php if ($perm['expires_at'] === null): ?>
                                    Never
                                <?php elseif ($expired): ?>
                                    <span class="badge badge-compromised">Expired</span>
                                <?php else: ?>
                                    <?= e(format_datetime($perm['expires_at'])) ?>
                                <?php endif; ?>
                            </td>
                            <td class="text-xs text-muted"><?= e($perm['notes'] ?: '—') ?></td>
                            <td>
                                <form method="post" action="<?= e(app_url('documents/permissions.php?id=' . $docId)) ?>"
                                      data-confirm="Revoke access for <?= e($perm['username']) ?>?">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="revoke">
                                    <input type="hidden" name="permission_id" value="<?= e($perm['permission_id']) ?>">
                                    <button type="submit" class="btn btn-danger btn-sm">Revoke</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>

    <section class="card">
        <div class="card-header">
            <h2 class="card-title">Grant User Access</h2>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" role="alert">
                <ul class="mb-0">
                    <?php foreach ($errors as $err): ?>
                        <li><?= e($err) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <form method="post" action="<?= e(app_url('documents/permissions.php?id=' . $docId)) ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="grant">
            <input type="hidden" name="document_id" value="<?= e($docId) ?>">

            <div class="form-group">
                <label class="form-label" for="user_id">Select User <span class="required-mark">*</span></label>
                <select id="user_id" name="user_id" class="form-control" required>
                    <option value="">Choose an active account...</option>
                    <?php foreach ($usersList as $u): ?>
                        <option value="<?= e($u['user_id']) ?>">
                            <?= e($u['full_name'] . ' (' . $u['username'] . ' — ' . $u['department_code'] . ', ' . $u['role'] . ')') ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="form-group">
                <label class="checkbox-row mb-2">
                    <input type="checkbox" name="can_view" value="1" checked disabled>
                    <span>Allow Metadata View (always enabled for assigned users)</span>
                </label>
                <label class="checkbox-row">
                    <input type="checkbox" name="can_download" value="1" checked>
                    <span>Allow File Download (<code>download.php</code>)</span>
                </label>
            </div>

            <div class="form-group">
                <label class="form-label" for="expires_at">Access Expiration (Optional)</label>
                <input type="datetime-local" id="expires_at" name="expires_at" class="form-control">
                <p class="form-hint">Leave blank for standing access until revoked.</p>
            </div>

            <div class="form-group">
                <label class="form-label" for="notes">Justification / Notes</label>
                <input type="text" id="notes" name="notes" class="form-control" maxlength="255" placeholder="e.g., Assigned to Q4 audit taskforce">
            </div>

            <button type="submit" class="btn btn-primary btn-full">
                <?= svg_icon('lock', 'icon-xs') ?> Grant / Update Permission
            </button>
        </form>
    </section>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
