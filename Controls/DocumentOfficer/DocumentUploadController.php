<?php
/**
 * SecureDocs - Document Officer: Secure Document Upload Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
require_not_auditor($currentUser, null, 'upload documents');

$pdo = get_db();

$pageTitle = 'Upload New Document';
$pageSubtitle = 'Files are MIME-verified, stored with randomized names in protected storage, and SHA-256 hashed.';
$activeNav = 'upload';

$allowedClasses = allowed_upload_classifications($currentUser);
$canChooseAnyDept = in_array($currentUser['role'], ['System Administrator', 'Document Officer'], true);

$departments = fetch_departments($pdo);
$usersList = fetch_assignable_users($pdo, true);

$errors = [];
$form = [
    'title'          => '',
    'description'    => '',
    'category'       => 'Policies',
    'department_id'  => (int) $currentUser['department_id'],
    'owner_user_id'  => (int) $currentUser['user_id'],
    'classification' => in_array('Internal', $allowedClasses, true) ? 'Internal' : ($allowedClasses[0] ?? 'Public'),
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();

    $form['title']          = trim((string) ($_POST['title'] ?? ''));
    $form['description']    = trim((string) ($_POST['description'] ?? ''));
    $form['category']       = (string) ($_POST['category'] ?? '');
    $form['department_id']  = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id'])
        ? (int) $_POST['department_id'] : (int) $currentUser['department_id'];
    $form['owner_user_id']  = isset($_POST['owner_user_id']) && ctype_digit((string) $_POST['owner_user_id'])
        ? (int) $_POST['owner_user_id'] : (int) $currentUser['user_id'];
    $form['classification'] = (string) ($_POST['classification'] ?? '');

    if ($form['title'] === '' || mb_strlen($form['title']) < 3 || mb_strlen($form['title']) > 180) {
        $errors[] = 'Document title must be between 3 and 180 characters.';
    }
    if ($form['description'] === '' || mb_strlen($form['description']) > 3000) {
        $errors[] = 'Please provide a document description (max 3,000 characters).';
    }
    if (!in_array($form['category'], CATEGORIES, true)) {
        $errors[] = 'Invalid document category selected.';
    }
    if (!in_array($form['classification'], CLASSIFICATIONS, true)) {
        $errors[] = 'Invalid document classification selected.';
    }

    $deptChk = $pdo->prepare('SELECT department_id FROM departments WHERE department_id = :id LIMIT 1');
    $deptChk->execute([':id' => $form['department_id']]);
    if (!$deptChk->fetchColumn()) {
        $errors[] = 'Selected department does not exist.';
    }

    $ownerChk = $pdo->prepare('SELECT user_id FROM users WHERE user_id = :id AND account_status != "Inactive" LIMIT 1');
    $ownerChk->execute([':id' => $form['owner_user_id']]);
    if (!$ownerChk->fetchColumn()) {
        $form['owner_user_id'] = (int) $currentUser['user_id'];
    }

    if (!can_upload_with_scope($currentUser, $form['classification'], $form['department_id'])) {
        audit_log(
            $pdo,
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf(
                'User %s (%s) attempted unauthorized upload scope (dept=%d, classification=%s).',
                $currentUser['username'],
                $currentUser['role'],
                $form['department_id'],
                $form['classification']
            ),
            'WARNING',
            null,
            (int) $currentUser['user_id'],
            (string) $currentUser['username']
        );
        $errors[] = 'Your role is not authorized to upload documents with the selected department or classification level.';
    }

    if (!in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true)) {
        $form['owner_user_id'] = (int) $currentUser['user_id'];
    }

    if (empty($errors)) {
        if (!isset($_FILES['document_file'])) {
            $errors[] = 'Please select a file to attach.';
        } else {
            $uploadResult = validate_and_store_upload($_FILES['document_file']);
            if (!$uploadResult['ok']) {
                $errors[] = $uploadResult['error'] ?? 'File validation failed.';
                audit_log(
                    $pdo,
                    'DOC_UPLOAD_REJECTED',
                    sprintf(
                        'Rejected upload by %s: %s (Submitted name: %s)',
                        $currentUser['username'],
                        $uploadResult['error'] ?? 'validation failure',
                        mb_substr((string) ($_FILES['document_file']['name'] ?? 'unknown'), 0, 120)
                    ),
                    'WARNING',
                    null,
                    (int) $currentUser['user_id'],
                    (string) $currentUser['username']
                );
            } else {
                $created = create_document_record($pdo, $form, $uploadResult, $currentUser);
                if ($created['ok']) {
                    flash_set('success', sprintf('Document %s uploaded and SHA-256 baseline recorded successfully.', $created['document_code']));
                    redirect_to('documents/view.php?id=' . $created['document_id']);
                }
                $errors[] = $created['error'] ?? 'Upload persistence failed.';
            }
        }
    }
}

include APP_ROOT . '/includes/header.php';
?>

<div class="grid-main-side">
    <section class="card">
        <div class="card-header">
            <div>
                <h2 class="card-title">Document Submission Form</h2>
                <p class="card-subtitle">All fields and attached files undergo strict server-side verification.</p>
            </div>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" role="alert">
                <div>
                    <strong>Upload could not be completed:</strong>
                    <ul class="mt-2 mb-0">
                        <?php foreach ($errors as $err): ?>
                            <li><?= e($err) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        <?php endif; ?>

        <form method="post" action="<?= e(app_url('documents/upload.php')) ?>" enctype="multipart/form-data">
            <?= csrf_field() ?>
            <input type="hidden" name="MAX_FILE_SIZE" value="<?= e(MAX_UPLOAD_BYTES) ?>">

            <div class="form-grid">
                <div class="form-group form-group-full">
                    <label class="form-label" for="title">Document Title <span class="required-mark">*</span></label>
                    <input type="text" id="title" name="title" class="form-control" maxlength="180" value="<?= e($form['title']) ?>" required placeholder="e.g., Q1 Vendor Risk Assessment Report">
                </div>

                <div class="form-group form-group-full">
                    <label class="form-label" for="description">Description &amp; Handling Summary <span class="required-mark">*</span></label>
                    <textarea id="description" name="description" class="form-control" maxlength="3000" required placeholder="Describe the document's scope, purpose, and handling notes..."><?= e($form['description']) ?></textarea>
                </div>

                <div class="form-group">
                    <label class="form-label" for="category">Category <span class="required-mark">*</span></label>
                    <select id="category" name="category" class="form-control" required>
                        <?php foreach (CATEGORIES as $cat): ?>
                            <option value="<?= e($cat) ?>" <?= $form['category'] === $cat ? 'selected' : '' ?>><?= e($cat) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="form-group">
                    <label class="form-label" for="classification">Security Classification <span class="required-mark">*</span></label>
                    <select id="classification" name="classification" class="form-control" required>
                        <?php foreach ($allowedClasses as $cls): ?>
                            <option value="<?= e($cls) ?>" <?= $form['classification'] === $cls ? 'selected' : '' ?>><?= e($cls) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <?php if ($currentUser['role'] === 'Employee'): ?>
                        <p class="form-hint">Employees may upload Public or Internal documents only.</p>
                    <?php endif; ?>
                </div>

                <div class="form-group">
                    <label class="form-label" for="department_id">Owning Department <span class="required-mark">*</span></label>
                    <?php if ($canChooseAnyDept): ?>
                        <select id="department_id" name="department_id" class="form-control" required>
                            <?php foreach ($departments as $dept): ?>
                                <option value="<?= e($dept['department_id']) ?>" <?= $form['department_id'] === (int) $dept['department_id'] ? 'selected' : '' ?>>
                                    <?= e($dept['department_code'] . ' — ' . $dept['department_name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    <?php else: ?>
                        <input type="text" class="form-control" value="<?= e($currentUser['department_code'] . ' — ' . $currentUser['department_name']) ?>" readonly disabled>
                        <input type="hidden" name="department_id" value="<?= e($currentUser['department_id']) ?>">
                        <p class="form-hint">Scoped to your assigned department.</p>
                    <?php endif; ?>
                </div>

                <div class="form-group">
                    <label class="form-label" for="owner_user_id">Document Owner</label>
                    <?php if (in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true)): ?>
                        <select id="owner_user_id" name="owner_user_id" class="form-control">
                            <?php foreach ($usersList as $u): ?>
                                <option value="<?= e($u['user_id']) ?>" <?= $form['owner_user_id'] === (int) $u['user_id'] ? 'selected' : '' ?>>
                                    <?= e($u['full_name'] . ' (' . $u['username'] . ' — ' . $u['role'] . ')') ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    <?php else: ?>
                        <input type="text" class="form-control" value="<?= e($currentUser['full_name'] . ' (' . $currentUser['username'] . ')') ?>" readonly disabled>
                        <input type="hidden" name="owner_user_id" value="<?= e($currentUser['user_id']) ?>">
                    <?php endif; ?>
                </div>

                <div class="form-group form-group-full">
                    <label class="form-label" for="document_file">File Attachment <span class="required-mark">*</span></label>
                    <div class="dropzone" data-dropzone>
                        <div class="dropzone-title">Drag &amp; drop a file here, or choose from your computer</div>
                        <div class="dropzone-info">Allowed formats: <?= e(allowed_formats_summary()) ?> &middot; Maximum size: 10 MB</div>
                        <input type="file"
                               id="document_file"
                               name="document_file"
                               class="form-control"
                               accept="<?= e(allowed_accept_attribute()) ?>"
                               data-allowed-extensions="<?= e(implode(',', allowed_file_extensions())) ?>"
                               data-validate-upload
                               required>
                        <div class="dropzone-file-name" data-file-name></div>
                        <div class="form-error" data-file-error></div>
                    </div>
                </div>
            </div>

            <div class="btn-row">
                <button type="submit" class="btn btn-primary">
                    <?= svg_icon('upload', 'icon-xs') ?> Validate, Hash &amp; Upload
                </button>
                <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary">Cancel</a>
            </div>
        </form>
    </section>

    <aside>
        <section class="card">
            <h2 class="card-title mb-2">Upload Security Pipeline</h2>
            <p class="text-sm text-muted">Every submitted file passes 6 mandatory controls before storage:</p>
            <ul class="auth-features text-sm">
                <li style="color:var(--text-secondary);"><?= svg_icon('check', 'icon-xs') ?><span>Size verification (&le; 10 MB server-side)</span></li>
                <li style="color:var(--text-secondary);"><?= svg_icon('check', 'icon-xs') ?><span>Allowlist &amp; double-extension blocking</span></li>
                <li style="color:var(--text-secondary);"><?= svg_icon('check', 'icon-xs') ?><span>True MIME detection via <code>finfo_file()</code></span></li>
                <li style="color:var(--text-secondary);"><?= svg_icon('check', 'icon-xs') ?><span>Binary magic-byte signature validation</span></li>
                <li style="color:var(--text-secondary);"><?= svg_icon('check', 'icon-xs') ?><span>Randomized <code>.sdoc</code> name in <code>protected_storage/</code></span></li>
                <li style="color:var(--text-secondary);"><?= svg_icon('check', 'icon-xs') ?><span>Baseline SHA-256 hash stored in MariaDB</span></li>
            </ul>
        </section>

        <section class="card">
            <h2 class="card-title mb-2">4-Tier Classification Guide</h2>
            <p class="text-sm mb-2"><span class="badge badge-public">Public</span> All authenticated users.</p>
            <p class="text-sm mb-2"><span class="badge badge-internal">Internal</span> Assigned department personnel only.</p>
            <p class="text-sm mb-2"><span class="badge badge-confidential">Confidential</span> Dept Managers, authorized Officers &amp; SysAdmins.</p>
            <p class="text-sm mb-0"><span class="badge badge-restricted">Restricted</span> Explicitly mapped users in <code>document_permissions</code> &amp; SysAdmins.</p>
        </section>
    </aside>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
