<?php
/**
 * SecureDocs - Department Manager: Document Edit, Archive, Restore & Soft-Delete Controller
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

$canEdit    = can_edit_document($doc, $currentUser);
$canArchive = can_archive_document($doc, $currentUser);
$canDelete  = can_delete_document($doc, $currentUser);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();
    $action = (string) ($_POST['action'] ?? 'update');

    if ($action === 'archive') {
        if (!$canArchive) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Blocked unauthorized ARCHIVE attempt by %s (%s) on %s.', $currentUser['username'], $currentUser['role'], $doc['document_code']),
                'WARNING',
                $docId,
                (int) $currentUser['user_id'],
                (string) $currentUser['username']
            );
            render_access_denied('Archive Permission Denied', 'You are not authorized to archive this document.');
        }

        $upd = $pdo->prepare('UPDATE documents SET status = "Archived" WHERE document_id = :id');
        $upd->execute([':id' => $docId]);
        audit_log($pdo, 'DOC_ARCHIVE', sprintf('Archived document %s ("%s").', $doc['document_code'], $doc['title']), 'INFO', $docId);
        flash_set('success', 'Document archived. All version history and audit trails remain intact.');
        redirect_to('documents/view.php?id=' . $docId);
    }

    if ($action === 'restore') {
        if (!$canArchive && !($currentUser['role'] === 'System Administrator' && (int) $doc['is_soft_deleted'] === 1)) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Blocked unauthorized RESTORE attempt by %s (%s) on %s.', $currentUser['username'], $currentUser['role'], $doc['document_code']),
                'WARNING',
                $docId,
                (int) $currentUser['user_id'],
                (string) $currentUser['username']
            );
            render_access_denied('Restore Permission Denied', 'You are not authorized to restore this document.');
        }

        $upd = $pdo->prepare(
            'UPDATE documents SET status = "Active", is_soft_deleted = 0, deleted_at = NULL, deleted_by = NULL WHERE document_id = :id'
        );
        $upd->execute([':id' => $docId]);
        audit_log($pdo, 'DOC_RESTORE', sprintf('Restored document %s ("%s") to Active status.', $doc['document_code'], $doc['title']), 'INFO', $docId);
        flash_set('success', 'Document restored to Active status.');
        redirect_to('documents/view.php?id=' . $docId);
    }

    if ($action === 'delete') {
        if (!$canDelete) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf(
                    'Blocked unauthorized DELETE attempt by %s (%s, dept #%d) on %s (dept #%d, class=%s, owner=%d).',
                    $currentUser['username'],
                    $currentUser['role'],
                    (int) $currentUser['department_id'],
                    $doc['document_code'],
                    (int) $doc['department_id'],
                    $doc['classification'],
                    (int) $doc['owner_user_id']
                ),
                'CRITICAL',
                $docId,
                (int) $currentUser['user_id'],
                (string) $currentUser['username']
            );
            render_access_denied(
                'Deletion Denied — Ownership / Department Restriction',
                'You cannot delete documents owned by other departments, uploaded by other users, or outside your role permissions. This unauthorized deletion attempt has been logged.'
            );
        }

        $upd = $pdo->prepare(
            'UPDATE documents
             SET status = "Deleted", is_soft_deleted = 1, deleted_at = NOW(), deleted_by = :by
             WHERE document_id = :id'
        );
        $upd->execute([
            ':by' => (int) $currentUser['user_id'],
            ':id' => $docId,
        ]);
        audit_log(
            $pdo,
            'DOC_DELETE',
            sprintf('Soft-deleted document %s ("%s"). Physical version history and audit logs retained.', $doc['document_code'], $doc['title']),
            'WARNING',
            $docId,
            (int) $currentUser['user_id'],
            (string) $currentUser['username']
        );
        flash_set('success', sprintf('Document %s has been removed from active circulation. Audit history remains preserved.', $doc['document_code']));
        redirect_to('documents/index.php');
    }

    if (!$canEdit) {
        audit_log(
            $pdo,
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf('Blocked unauthorized UPDATE attempt by %s (%s) on %s.', $currentUser['username'], $currentUser['role'], $doc['document_code']),
            'WARNING',
            $docId,
            (int) $currentUser['user_id'],
            (string) $currentUser['username']
        );
        render_access_denied('Edit Permission Denied', 'You are not authorized to modify metadata for this document.');
    }

    $title       = trim((string) ($_POST['title'] ?? ''));
    $description = trim((string) ($_POST['description'] ?? ''));
    $category    = (string) ($_POST['category'] ?? $doc['category']);
    $newClass    = (string) ($_POST['classification'] ?? $doc['classification']);
    $newDeptId   = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id'])
        ? (int) $_POST['department_id'] : (int) $doc['department_id'];
    $newOwnerId  = isset($_POST['owner_user_id']) && ctype_digit((string) $_POST['owner_user_id'])
        ? (int) $_POST['owner_user_id'] : (int) $doc['owner_user_id'];

    $errors = [];
    if ($title === '' || mb_strlen($title) < 3 || mb_strlen($title) > 180) {
        $errors[] = 'Title must be between 3 and 180 characters.';
    }
    if ($description === '' || mb_strlen($description) > 3000) {
        $errors[] = 'Description must not be empty (max 3,000 characters).';
    }
    if (!in_array($category, CATEGORIES, true)) {
        $errors[] = 'Invalid category selected.';
    }
    if (!in_array($newClass, CLASSIFICATIONS, true)) {
        $errors[] = 'Invalid classification selected.';
    }

    if (!in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Auditor'], true)) {
        $newDeptId = (int) $doc['department_id'];
        $newOwnerId = $currentUser['role'] === 'Department Manager' ? $newOwnerId : (int) $doc['owner_user_id'];
        if ($currentUser['role'] === 'Employee' && !in_array($newClass, ['Public', 'Internal'], true)) {
            $errors[] = 'Employees cannot elevate document classification to Confidential or Restricted.';
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Employee %s attempted to elevate %s to %s.', $currentUser['username'], $doc['document_code'], $newClass),
                'WARNING',
                $docId
            );
        }
    }

    if (empty($errors)) {
        $upd = $pdo->prepare(
            'UPDATE documents
             SET title = :title,
                 description = :description,
                 category = :category,
                 classification = :classification,
                 department_id = :dept_id,
                 owner_user_id = :owner_id
             WHERE document_id = :id'
        );
        $upd->execute([
            ':title'          => $title,
            ':description'    => $description,
            ':category'       => $category,
            ':classification' => $newClass,
            ':dept_id'        => $newDeptId,
            ':owner_id'       => $newOwnerId,
            ':id'             => $docId,
        ]);

        if ($newClass === 'Restricted' && $doc['classification'] !== 'Restricted') {
            $pIns = $pdo->prepare(
                'INSERT IGNORE INTO document_permissions (document_id, user_id, can_view, can_download, granted_by, notes)
                 VALUES (:doc_id, :uid, 1, 1, :by, "Retained owner access upon reclassification to Restricted.")'
            );
            $pIns->execute([
                ':doc_id' => $docId,
                ':uid'    => $newOwnerId,
                ':by'     => (int) $currentUser['user_id'],
            ]);
        }

        audit_log(
            $pdo,
            'DOC_UPDATE',
            sprintf(
                'Updated metadata for %s (Title: "%s", Category: %s, Classification: %s -> %s).',
                $doc['document_code'],
                $title,
                $category,
                $doc['classification'],
                $newClass
            ),
            'INFO',
            $docId
        );

        flash_set('success', 'Document metadata updated successfully.');
        redirect_to('documents/view.php?id=' . $docId);
    }
}

if (!$canEdit && !$canArchive && !$canDelete && !($currentUser['role'] === 'System Administrator')) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        sprintf('Blocked unauthorized access to edit page for %s by %s (%s).', $doc['document_code'], $currentUser['username'], $currentUser['role']),
        'WARNING',
        $docId
    );
    render_access_denied('Management Access Denied', 'You do not have permission to edit, archive, or delete this document.');
}

$departments = fetch_departments($pdo);
$usersList = fetch_assignable_users($pdo, false);
$allowedClasses = $currentUser['role'] === 'Employee'
    ? ['Public', 'Internal']
    : allowed_upload_classifications($currentUser);
$canReassignDept = in_array($currentUser['role'], ['System Administrator', 'Document Officer'], true);

$pageTitle = 'Manage ' . $doc['document_code'];
$pageSubtitle = 'Update metadata, archive outdated files, or perform authorized soft-deletion.';
$activeNav = 'documents';

include APP_ROOT . '/includes/header.php';
?>

<div class="grid-main-side">
    <section class="card">
        <div class="card-header">
            <h2 class="card-title">Edit Document Metadata</h2>
            <a href="<?= e(app_url('documents/view.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">&larr; Back to Document</a>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" role="alert">
                <div>
                    <ul class="mb-0">
                        <?php foreach ($errors as $err): ?>
                            <li><?= e($err) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        <?php endif; ?>

        <?php if ($canEdit): ?>
        <form method="post" action="<?= e(app_url('documents/edit.php?id=' . $docId)) ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="update">
            <input type="hidden" name="document_id" value="<?= e($docId) ?>">

            <div class="form-grid">
                <div class="form-group form-group-full">
                    <label class="form-label" for="title">Document Title <span class="required-mark">*</span></label>
                    <input type="text" id="title" name="title" class="form-control" maxlength="180" value="<?= e($_POST['title'] ?? $doc['title']) ?>" required>
                </div>

                <div class="form-group form-group-full">
                    <label class="form-label" for="description">Description <span class="required-mark">*</span></label>
                    <textarea id="description" name="description" class="form-control" maxlength="3000" required><?= e($_POST['description'] ?? $doc['description']) ?></textarea>
                </div>

                <div class="form-group">
                    <label class="form-label" for="category">Category</label>
                    <select id="category" name="category" class="form-control">
                        <?php foreach (CATEGORIES as $cat): ?>
                            <option value="<?= e($cat) ?>" <?= ($doc['category'] === $cat) ? 'selected' : '' ?>><?= e($cat) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="form-group">
                    <label class="form-label" for="classification">Classification</label>
                    <select id="classification" name="classification" class="form-control">
                        <?php foreach ($allowedClasses as $cls): ?>
                            <option value="<?= e($cls) ?>" <?= ($doc['classification'] === $cls) ? 'selected' : '' ?>><?= e($cls) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="form-group">
                    <label class="form-label" for="department_id">Owning Department</label>
                    <?php if ($canReassignDept): ?>
                        <select id="department_id" name="department_id" class="form-control">
                            <?php foreach ($departments as $dept): ?>
                                <option value="<?= e($dept['department_id']) ?>" <?= (int) $doc['department_id'] === (int) $dept['department_id'] ? 'selected' : '' ?>>
                                    <?= e($dept['department_code'] . ' — ' . $dept['department_name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    <?php else: ?>
                        <input type="text" class="form-control" value="<?= e($doc['department_code'] . ' — ' . $doc['department_name']) ?>" disabled>
                    <?php endif; ?>
                </div>

                <div class="form-group">
                    <label class="form-label" for="owner_user_id">Document Owner</label>
                    <?php if (in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true)): ?>
                        <select id="owner_user_id" name="owner_user_id" class="form-control">
                            <?php foreach ($usersList as $u): ?>
                                <option value="<?= e($u['user_id']) ?>" <?= (int) $doc['owner_user_id'] === (int) $u['user_id'] ? 'selected' : '' ?>>
                                    <?= e($u['full_name'] . ' (' . $u['username'] . ')') ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    <?php else: ?>
                        <input type="text" class="form-control" value="<?= e($currentUser['full_name']) ?>" disabled>
                    <?php endif; ?>
                </div>
            </div>

            <div class="btn-row">
                <button type="submit" class="btn btn-primary">Save Metadata Changes</button>
                <a href="<?= e(app_url('documents/versions.php?id=' . $docId)) ?>" class="btn btn-secondary">Upload New Version Instead</a>
            </div>
        </form>
        <?php else: ?>
            <p class="text-muted">You do not have edit permissions on this record's metadata.</p>
        <?php endif; ?>
    </section>

    <aside>
        <section class="card">
            <h2 class="card-title mb-2">Lifecycle Controls</h2>
            <p class="text-sm text-muted">Status: <span class="badge <?= e(status_badge_class($doc['status'])) ?>"><?= e($doc['status']) ?></span></p>

            <?php if ($canArchive && $doc['status'] === 'Active'): ?>
                <form method="post" action="<?= e(app_url('documents/edit.php?id=' . $docId)) ?>" class="mb-2"
                      data-confirm="Archive this document? It will remain readable to authorized users and keep all audit history.">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="archive">
                    <button type="submit" class="btn btn-warning btn-full">
                        <?= svg_icon('archive', 'icon-xs') ?> Archive Document
                    </button>
                </form>
            <?php endif; ?>

            <?php if (($canArchive || $currentUser['role'] === 'System Administrator') && in_array($doc['status'], ['Archived', 'Deleted'], true)): ?>
                <form method="post" action="<?= e(app_url('documents/edit.php?id=' . $docId)) ?>" class="mb-2">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="restore">
                    <button type="submit" class="btn btn-success btn-full">Restore to Active</button>
                </form>
            <?php endif; ?>

            <?php if ($canDelete): ?>
                <hr style="border:none;border-top:1px solid var(--border-color);margin:16px 0;">
                <p class="text-xs text-muted mb-2">
                    Deletion is implemented as a <strong>soft delete</strong> to satisfy IAS audit immutability. Version files and SHA-256 history remain preserved.
                </p>
                <form method="post" action="<?= e(app_url('documents/edit.php?id=' . $docId)) ?>"
                      data-confirm="Soft-delete <?= e($doc['document_code']) ?>? It will be removed from active circulation while preserving audit trails.">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="delete">
                    <button type="submit" class="btn btn-danger btn-full">
                        <?= svg_icon('trash', 'icon-xs') ?> Soft-Delete Document
                    </button>
                </form>
            <?php elseif ($currentUser['role'] === 'Document Officer'): ?>
                <p class="form-hint">Document Officers may archive outdated records but cannot delete documents.</p>
            <?php endif; ?>
        </section>
    </aside>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
