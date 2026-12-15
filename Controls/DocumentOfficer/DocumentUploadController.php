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
$pdo = get_db();

if (!can_upload_document($currentUser)) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        sprintf('Role "%s" attempted to access document upload (%s).', $currentUser['role'], $_SERVER['REQUEST_URI'] ?? 'unknown'),
        'WARNING',
        null,
        (int) $currentUser['user_id'],
        (string) $currentUser['username']
    );
    render_access_denied(
        'Upload Permission Required',
        'Your account role (' . $currentUser['role'] . ') is not permitted to upload new documents. This attempt has been logged.'
    );
}

$pageTitle = 'Upload New Document';
$pageSubtitle = 'Files are MIME-verified, stored with randomized names in protected storage, and SHA-256 hashed.';
$activeNav = 'upload';

$allowedClasses = allowed_upload_classifications($currentUser);
$canChooseAnyDept = in_array($currentUser['role'], ['System Administrator', 'Document Officer'], true);

$departments = fetch_departments($pdo);
$usersList = fetch_assignable_users($pdo, true);

$errors = [];
$fieldErrors = [];
$form = [
    'title'          => '',
    'description'    => '',
    'category'       => '',
    'department_id'  => $canChooseAnyDept ? 0 : (int) $currentUser['department_id'],
    'owner_user_id'  => in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true) ? 0 : (int) $currentUser['user_id'],
    'classification' => '',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();

    $form['title']          = trim((string) ($_POST['title'] ?? ''));
    $form['description']    = trim((string) ($_POST['description'] ?? ''));
    $form['category']       = (string) ($_POST['category'] ?? '');
    $form['department_id']  = isset($_POST['department_id']) && ctype_digit((string) $_POST['department_id'])
        ? (int) $_POST['department_id'] : ($canChooseAnyDept ? 0 : (int) $currentUser['department_id']);
    $form['owner_user_id']  = isset($_POST['owner_user_id']) && ctype_digit((string) $_POST['owner_user_id'])
        ? (int) $_POST['owner_user_id'] : 0;
    $form['classification'] = (string) ($_POST['classification'] ?? '');

    if ($form['title'] === '' || mb_strlen($form['title']) < 3 || mb_strlen($form['title']) > 180) {
        $fieldErrors['title'] = 'Document title must be between 3 and 180 characters.';
        $errors[] = $fieldErrors['title'];
    }
    if ($form['description'] === '' || mb_strlen($form['description']) > 3000) {
        $fieldErrors['description'] = 'Please provide a document description (max 3,000 characters).';
        $errors[] = $fieldErrors['description'];
    }
    if ($form['category'] === '') {
        $fieldErrors['category'] = 'Please select a document category.';
        $errors[] = $fieldErrors['category'];
    } elseif (!in_array($form['category'], CATEGORIES, true)) {
        $fieldErrors['category'] = 'Invalid document category selected.';
        $errors[] = $fieldErrors['category'];
    }
    if ($form['classification'] === '') {
        $fieldErrors['classification'] = 'Please select a security classification.';
        $errors[] = $fieldErrors['classification'];
    } elseif (!in_array($form['classification'], CLASSIFICATIONS, true)) {
        $fieldErrors['classification'] = 'Invalid document classification selected.';
        $errors[] = $fieldErrors['classification'];
    }

    if ($form['department_id'] <= 0) {
        $fieldErrors['department_id'] = 'Please select an owning department.';
        $errors[] = $fieldErrors['department_id'];
    } else {
        $deptChk = $pdo->prepare('SELECT department_id FROM departments WHERE department_id = :id LIMIT 1');
        $deptChk->execute([':id' => $form['department_id']]);
        if (!$deptChk->fetchColumn()) {
            $fieldErrors['department_id'] = 'Selected department does not exist.';
            $errors[] = $fieldErrors['department_id'];
        }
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
        $scopeErr = 'Your role is not authorized to upload documents with the selected department or classification level.';
        $fieldErrors['classification'] = $fieldErrors['classification'] ?? $scopeErr;
        $errors[] = $scopeErr;
    }

    if (!in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true)) {
        $form['owner_user_id'] = (int) $currentUser['user_id'];
    }

    if (empty($errors)) {
        if (!isset($_FILES['document_file'])) {
            $fieldErrors['document_file'] = 'Please select a file to attach.';
            $errors[] = $fieldErrors['document_file'];
        } else {
            $uploadResult = validate_and_store_upload($_FILES['document_file']);
            if (!$uploadResult['ok']) {
                $fileErr = $uploadResult['error'] ?? 'File validation failed.';
                $fieldErrors['document_file'] = $fileErr;
                $errors[] = $fileErr;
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

$titleLen = mb_strlen($form['title']);
$descLen  = mb_strlen($form['description']);
$pageStyles = ['assets/css/pages/upload.css'];

include APP_ROOT . '/includes/header.php';
?>

<div class="grid-main-side upload-layout">
    <section class="card card-brand-top">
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

        <form method="post" action="<?= e(app_url('documents/upload.php')) ?>" enctype="multipart/form-data" class="upload-form" data-upload-form novalidate>
            <?= csrf_field() ?>
            <input type="hidden" name="MAX_FILE_SIZE" value="<?= e(MAX_UPLOAD_BYTES) ?>">

            <!-- Section 1: Details -->
            <fieldset class="upload-section">
                <legend class="upload-section-header">
                    <span class="upload-section-num" aria-hidden="true">1</span>
                    <span class="upload-section-title">Details</span>
                </legend>

                <div class="form-grid">
                    <div class="form-group form-group-full">
                        <label class="form-label" for="title">Document Title <span class="required-mark">*</span></label>
                        <input type="text"
                               id="title"
                               name="title"
                               class="form-control<?= isset($fieldErrors['title']) ? ' is-invalid' : '' ?>"
                               maxlength="180"
                               value="<?= e($form['title']) ?>"
                               required
                               aria-invalid="<?= isset($fieldErrors['title']) ? 'true' : 'false' ?>"
                               aria-describedby="title-hint title-counter<?= isset($fieldErrors['title']) ? ' title-error' : '' ?>"
                               placeholder="e.g., Q1 Vendor Risk Assessment Report">
                        <div class="field-meta-row">
                            <span id="title-hint" class="form-hint">3&ndash;180 characters. Use a clear, searchable document title.</span>
                            <span id="title-counter" class="char-counter" data-char-counter-for="title" data-max="180" aria-live="polite"><?= e((string) $titleLen) ?> / 180</span>
                        </div>
                        <div id="title-error" class="form-error" data-field-error="title" role="alert"><?= e($fieldErrors['title'] ?? '') ?></div>
                    </div>

                    <div class="form-group form-group-full mb-0">
                        <label class="form-label" for="description">Description &amp; Handling Summary <span class="required-mark">*</span></label>
                        <textarea id="description"
                                  name="description"
                                  class="form-control<?= isset($fieldErrors['description']) ? ' is-invalid' : '' ?>"
                                  maxlength="3000"
                                  required
                                  aria-invalid="<?= isset($fieldErrors['description']) ? 'true' : 'false' ?>"
                                  aria-describedby="description-hint description-counter<?= isset($fieldErrors['description']) ? ' description-error' : '' ?>"
                                  placeholder="Describe the document's scope, purpose, and handling notes..."><?= e($form['description']) ?></textarea>
                        <div class="field-meta-row">
                            <span id="description-hint" class="form-hint">Summarize purpose, audience, and any special handling instructions.</span>
                            <span id="description-counter" class="char-counter" data-char-counter-for="description" data-max="3000" aria-live="polite"><?= e(number_format($descLen)) ?> / 3,000</span>
                        </div>
                        <div id="description-error" class="form-error" data-field-error="description" role="alert"><?= e($fieldErrors['description'] ?? '') ?></div>
                    </div>
                </div>
            </fieldset>

            <!-- Section 2: Classification & Ownership -->
            <fieldset class="upload-section">
                <legend class="upload-section-header">
                    <span class="upload-section-num" aria-hidden="true">2</span>
                    <span class="upload-section-title">Classification &amp; Ownership</span>
                </legend>

                <div class="form-grid">
                    <div class="form-group">
                        <label class="form-label" for="category">Category <span class="required-mark">*</span></label>
                        <select id="category"
                                name="category"
                                class="form-control<?= isset($fieldErrors['category']) ? ' is-invalid' : '' ?>"
                                aria-invalid="<?= isset($fieldErrors['category']) ? 'true' : 'false' ?>"
                                aria-describedby="<?= isset($fieldErrors['category']) ? 'category-error' : '' ?>"
                                required>
                            <option value="" <?= $form['category'] === '' ? 'selected' : '' ?>>Select category...</option>
                            <?php foreach (CATEGORIES as $cat): ?>
                                <option value="<?= e($cat) ?>" <?= $form['category'] === $cat ? 'selected' : '' ?>><?= e($cat) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <div id="category-error" class="form-error" data-field-error="category" role="alert"><?= e($fieldErrors['category'] ?? '') ?></div>
                    </div>

                    <div class="form-group">
                        <label class="form-label" for="classification">Security Classification <span class="required-mark">*</span></label>
                        <select id="classification"
                                name="classification"
                                class="form-control<?= isset($fieldErrors['classification']) ? ' is-invalid' : '' ?>"
                                aria-invalid="<?= isset($fieldErrors['classification']) ? 'true' : 'false' ?>"
                                aria-describedby="<?= $currentUser['role'] === 'Employee' ? 'classification-hint ' : '' ?><?= isset($fieldErrors['classification']) ? 'classification-error' : '' ?>"
                                required>
                            <option value="" <?= $form['classification'] === '' ? 'selected' : '' ?>>Select classification...</option>
                            <?php foreach ($allowedClasses as $cls): ?>
                                <option value="<?= e($cls) ?>" <?= $form['classification'] === $cls ? 'selected' : '' ?>><?= e($cls) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <?php if ($currentUser['role'] === 'Employee'): ?>
                            <p id="classification-hint" class="form-hint">Employees may upload Public or Internal documents only.</p>
                        <?php endif; ?>
                        <div id="classification-error" class="form-error" data-field-error="classification" role="alert"><?= e($fieldErrors['classification'] ?? '') ?></div>
                    </div>

                    <div class="form-group mb-0">
                        <label class="form-label" for="department_id">Owning Department <span class="required-mark">*</span></label>
                        <?php if ($canChooseAnyDept): ?>
                            <select id="department_id"
                                    name="department_id"
                                    class="form-control<?= isset($fieldErrors['department_id']) ? ' is-invalid' : '' ?>"
                                    aria-invalid="<?= isset($fieldErrors['department_id']) ? 'true' : 'false' ?>"
                                    aria-describedby="<?= isset($fieldErrors['department_id']) ? 'department-error' : '' ?>"
                                    required>
                                <option value="" <?= $form['department_id'] === 0 ? 'selected' : '' ?>>Select department...</option>
                                <?php foreach ($departments as $dept): ?>
                                    <option value="<?= e($dept['department_id']) ?>" <?= $form['department_id'] === (int) $dept['department_id'] ? 'selected' : '' ?>>
                                        <?= e($dept['department_code'] . ' — ' . $dept['department_name']) ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        <?php else: ?>
                            <input type="text" id="department_id_display" class="form-control" value="<?= e($currentUser['department_code'] . ' — ' . $currentUser['department_name']) ?>" readonly disabled>
                            <input type="hidden" name="department_id" value="<?= e($currentUser['department_id']) ?>">
                            <p class="form-hint">Scoped to your assigned department.</p>
                        <?php endif; ?>
                        <div id="department-error" class="form-error" data-field-error="department_id" role="alert"><?= e($fieldErrors['department_id'] ?? '') ?></div>
                    </div>

                    <div class="form-group mb-0">
                        <label class="form-label" for="owner_user_id">Document Owner</label>
                        <?php if (in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true)): ?>
                            <select id="owner_user_id"
                                    name="owner_user_id"
                                    class="form-control<?= isset($fieldErrors['owner_user_id']) ? ' is-invalid' : '' ?>">
                                <option value="" <?= $form['owner_user_id'] === 0 ? 'selected' : '' ?>>Select document owner (defaults to you)...</option>
                                <?php foreach ($usersList as $u): ?>
                                    <option value="<?= e($u['user_id']) ?>" <?= $form['owner_user_id'] === (int) $u['user_id'] ? 'selected' : '' ?>>
                                        <?= e($u['full_name'] . ' (' . $u['username'] . ' — ' . $u['role'] . ')') ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        <?php else: ?>
                            <input type="text" id="owner_user_id_display" class="form-control" value="<?= e($currentUser['full_name'] . ' (' . $currentUser['username'] . ')') ?>" readonly disabled>
                            <input type="hidden" name="owner_user_id" value="<?= e($currentUser['user_id']) ?>">
                        <?php endif; ?>
                        <div id="owner-error" class="form-error" data-field-error="owner_user_id" role="alert"><?= e($fieldErrors['owner_user_id'] ?? '') ?></div>
                    </div>
                </div>
            </fieldset>

            <!-- Section 3: File -->
            <fieldset class="upload-section">
                <legend class="upload-section-header">
                    <span class="upload-section-num" aria-hidden="true">3</span>
                    <span class="upload-section-title">File</span>
                </legend>

                <div class="form-group form-group-full mb-0">
                    <label class="form-label" for="document_file">File Attachment <span class="required-mark">*</span></label>
                    <div class="dropzone<?= isset($fieldErrors['document_file']) ? ' is-invalid' : '' ?>"
                         data-dropzone
                         role="button"
                         tabindex="0"
                         aria-label="Choose a file or drag and drop it here. Maximum size 10 MB."
                         aria-describedby="file-error">
                        <input type="file"
                               id="document_file"
                               name="document_file"
                               class="visually-hidden-input"
                               accept="<?= e(allowed_accept_attribute()) ?>"
                               data-allowed-extensions="<?= e(implode(',', allowed_file_extensions())) ?>"
                               data-validate-upload
                               required>

                        <div class="dropzone-prompt" data-dropzone-prompt>
                            <div class="dropzone-icon-wrap" aria-hidden="true">
                                <?= svg_icon('upload', 'icon-md') ?>
                            </div>
                            <div class="dropzone-title">Drag &amp; drop your file here, or <span class="dropzone-browse-link">browse computer</span></div>
                            <p class="dropzone-info">Maximum file size: <strong>10 MB</strong> &middot; Double extensions (e.g., <code>.php.pdf</code>) are blocked</p>
                        </div>

                        <div class="dropzone-file-card is-hidden" data-file-card aria-live="polite">
                            <div class="dropzone-file-icon" aria-hidden="true">
                                <?= svg_icon('file', 'icon-md') ?>
                            </div>
                            <div class="dropzone-file-meta">
                                <div class="dropzone-file-name" data-file-name></div>
                                <div class="dropzone-file-sub" data-file-meta></div>
                            </div>
                            <button type="button" class="btn btn-secondary btn-sm dropzone-remove-btn" data-file-remove aria-label="Remove selected file">
                                <?= svg_icon('trash', 'icon-xs') ?>
                                <span>Remove</span>
                            </button>
                        </div>
                    </div>

                    <div id="file-error" class="form-error" data-file-error role="alert"><?= e($fieldErrors['document_file'] ?? '') ?></div>
                </div>
            </fieldset>

            <div class="upload-progress is-hidden" data-upload-progress role="status" aria-live="polite">
                <div class="upload-progress-header">
                    <span class="upload-spinner" aria-hidden="true"></span>
                    <span class="upload-progress-text">Uploading document&hellip;</span>
                </div>
                <div class="upload-progress-track">
                    <div class="upload-progress-bar"></div>
                </div>
            </div>

            <div class="btn-row upload-actions">
                <button type="submit" class="btn btn-primary" data-submit-btn>
                    <?= svg_icon('upload', 'icon-xs') ?>
                    <span data-submit-label>Upload</span>
                </button>
                <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary">Cancel</a>
            </div>
        </form>
    </section>

    <aside class="upload-guides-sticky" aria-label="Submission Checklist and Classification Guides">
        <section class="card card-brand-top" data-submission-checklist>
            <div class="checklist-header">
                <h2 class="card-title mb-0">Submission Checklist</h2>
                <span class="checklist-progress-pill" data-checklist-progress aria-live="polite">0 / 3</span>
            </div>
            <div class="checklist-progress-track" aria-hidden="true">
                <div class="checklist-progress-bar" data-checklist-bar></div>
            </div>
            <p class="guide-lead">Updates automatically as you complete each input:</p>
            <ol class="security-timeline">
                <li class="security-timeline-item is-active" data-checklist-step="details">
                    <span class="security-timeline-icon" aria-hidden="true">
                        <span class="step-num">1</span>
                        <span class="step-check">&#10003;</span>
                    </span>
                    <div class="security-timeline-body">
                        <div class="security-timeline-title">Document Details</div>
                        <div class="security-timeline-desc">Enter a title (3&ndash;180 chars) and summary.</div>
                        <ul class="checklist-subitems">
                            <li class="checklist-subitem" data-checklist-item="title">Document Title (3&ndash;180 chars)</li>
                            <li class="checklist-subitem" data-checklist-item="description">Description &amp; Handling Summary</li>
                        </ul>
                    </div>
                </li>
                <li class="security-timeline-item" data-checklist-step="classification">
                    <span class="security-timeline-icon" aria-hidden="true">
                        <span class="step-num">2</span>
                        <span class="step-check">&#10003;</span>
                    </span>
                    <div class="security-timeline-body">
                        <div class="security-timeline-title">Classification &amp; Ownership</div>
                        <div class="security-timeline-desc">Confirm category, sensitivity tier, and department.</div>
                        <ul class="checklist-subitems">
                            <li class="checklist-subitem" data-checklist-item="category">Category</li>
                            <li class="checklist-subitem" data-checklist-item="classification">Security Classification</li>
                            <li class="checklist-subitem" data-checklist-item="department">Owning Department<?= $canChooseAnyDept ? '' : ' (Assigned)' ?></li>
                        </ul>
                    </div>
                </li>
                <li class="security-timeline-item" data-checklist-step="file">
                    <span class="security-timeline-icon" aria-hidden="true">
                        <span class="step-num">3</span>
                        <span class="step-check">&#10003;</span>
                    </span>
                    <div class="security-timeline-body">
                        <div class="security-timeline-title">File Attachment</div>
                        <div class="security-timeline-desc">Attach a valid file up to 10 MB.</div>
                        <ul class="checklist-subitems">
                            <li class="checklist-subitem" data-checklist-item="file">Valid file attached (&le; 10 MB)</li>
                        </ul>
                    </div>
                </li>
            </ol>
        </section>

        <section class="card card-brand-top">
            <h2 class="card-title mb-1">4-Tier Classification Guide</h2>
            <p class="guide-lead">Access is enforced server-side based on the selected tier:</p>
            <div class="classification-guide-list" data-classification-guide>
                <div class="classification-tier<?= $form['classification'] === 'Public' ? ' is-active' : '' ?>" data-classification-tier="Public">
                    <?= render_badge('classification', 'Public') ?>
                    <p class="classification-tier-desc">All authenticated users.</p>
                </div>
                <div class="classification-tier<?= $form['classification'] === 'Internal' ? ' is-active' : '' ?>" data-classification-tier="Internal">
                    <?= render_badge('classification', 'Internal') ?>
                    <p class="classification-tier-desc">Assigned department personnel only.</p>
                </div>
                <div class="classification-tier<?= $form['classification'] === 'Confidential' ? ' is-active' : '' ?>" data-classification-tier="Confidential">
                    <?= render_badge('classification', 'Confidential') ?>
                    <p class="classification-tier-desc">Dept Managers, authorized Officers &amp; SysAdmins.</p>
                </div>
                <div class="classification-tier<?= $form['classification'] === 'Restricted' ? ' is-active' : '' ?>" data-classification-tier="Restricted">
                    <?= render_badge('classification', 'Restricted') ?>
                    <p class="classification-tier-desc">Only specifically authorized users and SysAdmins.</p>
                </div>
            </div>
        </section>
    </aside>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
