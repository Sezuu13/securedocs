<?php
/**
 * SecureDocs - Document Officer: Document Version Management Controller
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

if (!can_view_document($pdo, $doc, $currentUser)) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        sprintf('Blocked unauthorized version history view by %s on %s.', $currentUser['username'], $doc['document_code']),
        'WARNING',
        $docId
    );
    render_access_denied('Access Denied', 'You are not authorized to inspect version history for this document.');
}

$canUploadVer = can_upload_version($pdo, $doc, $currentUser);
$canDownload  = can_download_document($pdo, $doc, $currentUser);
$canVerify    = can_verify_integrity($pdo, $doc, $currentUser);
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'upload_version') {
    csrf_require_valid();

    if (!$canUploadVer) {
        audit_log(
            $pdo,
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf('Blocked unauthorized new-version upload by %s (%s) on %s.', $currentUser['username'], $currentUser['role'], $doc['document_code']),
            'WARNING',
            $docId
        );
        render_access_denied('Version Upload Denied', 'Your role does not have permission to upload revised versions for this document.');
    }

    $bumpType = (string) ($_POST['bump_type'] ?? 'major');
    $summary  = trim((string) ($_POST['change_summary'] ?? ''));

    if (!in_array($bumpType, ['major', 'minor'], true)) {
        $bumpType = 'major';
    }
    if ($summary === '' || mb_strlen($summary) < 5 || mb_strlen($summary) > 500) {
        $errors[] = 'Please provide a concise change summary (5 to 500 characters).';
    }

    if (empty($errors)) {
        if (!isset($_FILES['version_file'])) {
            $errors[] = 'Please attach the revised document file.';
        } else {
            $uploadResult = validate_and_store_upload($_FILES['version_file']);
            if (!$uploadResult['ok']) {
                $errors[] = $uploadResult['error'] ?? 'File validation failed.';
                audit_log(
                    $pdo,
                    'DOC_UPLOAD_REJECTED',
                    sprintf('Rejected new version upload for %s by %s: %s', $doc['document_code'], $currentUser['username'], $uploadResult['error'] ?? 'invalid file'),
                    'WARNING',
                    $docId
                );
            } else {
                $verRes = create_document_version($pdo, $doc, $bumpType, $summary, $uploadResult, $currentUser);
                if ($verRes['ok']) {
                    flash_set('success', sprintf('New version %s uploaded. All prior versions and SHA-256 hashes remain preserved.', $verRes['version_label']));
                    redirect_to('documents/versions.php?id=' . $docId);
                }
                $errors[] = $verRes['error'] ?? 'Failed to save new version.';
            }
        }
    }
}

$versions = fetch_document_versions($pdo, $docId);

$pageTitle = 'Version History — ' . $doc['document_code'];
$pageSubtitle = $doc['title'] . ' (' . $doc['department_code'] . ' · ' . $doc['classification'] . ')';
$activeNav = 'documents';

include APP_ROOT . '/includes/header.php';
?>

<div class="mb-3 btn-row">
    <a href="<?= e(app_url('documents/view.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">&larr; Back to Document Details</a>
    <span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span>
    <span class="badge badge-internal"><?= e(count($versions)) ?> Retained Revision(s)</span>
</div>

<?php if ($canUploadVer): ?>
<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Upload Revised Version</h2>
            <p class="card-subtitle">Previous physical files, hashes, timestamps, and uploaders are permanently retained.</p>
        </div>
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

    <form method="post" action="<?= e(app_url('documents/versions.php?id=' . $docId)) ?>" enctype="multipart/form-data">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="upload_version">
        <input type="hidden" name="document_id" value="<?= e($docId) ?>">
        <input type="hidden" name="MAX_FILE_SIZE" value="<?= e(MAX_UPLOAD_BYTES) ?>">

        <div class="form-grid">
            <div class="form-group">
                <label class="form-label" for="bump_type">Version Increment</label>
                <select id="bump_type" name="bump_type" class="form-control">
                    <option value="major">Major Revision (e.g., v1.0 &rarr; v2.0)</option>
                    <option value="minor">Minor Revision (e.g., v1.0 &rarr; v1.1)</option>
                </select>
            </div>

            <div class="form-group">
                <label class="form-label" for="change_summary">Change Summary <span class="required-mark">*</span></label>
                <input type="text" id="change_summary" name="change_summary" class="form-control" maxlength="500" required placeholder="Summarize what changed in this revision...">
            </div>

            <div class="form-group form-group-full">
                <div class="dropzone" data-dropzone>
                    <div class="dropzone-title">Attach Revised File &middot; Maximum size: 10 MB</div>
                    <div class="dropzone-info">Allowed formats: <?= e(allowed_formats_summary()) ?></div>
                    <input type="file"
                           id="version_file"
                           name="version_file"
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

        <button type="submit" class="btn btn-primary">
            <?= svg_icon('upload', 'icon-xs') ?> Upload New Version
        </button>
    </form>
</section>
<?php endif; ?>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Preserved Version Timeline</h2>
            <p class="card-subtitle">Each revision stores its own immutable SHA-256 digest and independent protected file on disk.</p>
        </div>
    </div>

    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Version</th>
                    <th>Original File</th>
                    <th>Change Summary</th>
                    <th>Uploaded By</th>
                    <th>Size</th>
                    <th>SHA-256 Digest</th>
                    <th>Integrity</th>
                    <th>Timestamp</th>
                    <th>Actions</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($versions as $ver): ?>
                <tr class="<?= $ver['integrity_status'] === 'Compromised' ? 'row-compromised' : '' ?>">
                    <td>
                        <strong class="mono"><?= e($ver['version_number']) ?></strong>
                        <?php if ((int) $ver['is_latest'] === 1): ?>
                            <span class="cell-sub"><span class="badge badge-internal">Latest</span></span>
                        <?php else: ?>
                            <span class="cell-sub text-xs">Prior</span>
                        <?php endif; ?>
                    </td>
                    <td class="mono text-xs"><?= e($ver['original_filename']) ?></td>
                    <td class="text-sm"><?= e($ver['change_summary']) ?></td>
                    <td>
                        <?= e($ver['uploader_name']) ?>
                        <span class="cell-sub mono"><?= e($ver['uploader_username']) ?></span>
                    </td>
                    <td class="mono text-xs"><?= e(format_bytes((int) $ver['file_size_bytes'])) ?></td>
                    <td class="mono text-xs" title="<?= e($ver['file_hash']) ?>">
                        <?= e(substr($ver['file_hash'], 0, 16)) ?>&hellip;
                        <button type="button" class="btn btn-ghost btn-sm" data-copy-text="<?= e($ver['file_hash']) ?>" title="Copy full SHA-256 hash">
                            <?= svg_icon('copy', 'icon-xs') ?>
                        </button>
                    </td>
                    <td>
                        <span class="badge <?= e(integrity_badge_class($ver['integrity_status'])) ?>">
                            <?= e($ver['integrity_status']) ?>
                        </span>
                    </td>
                    <td class="text-xs"><?= e(format_datetime($ver['created_at'])) ?></td>
                    <td>
                        <div class="table-actions">
                            <?php if ($canDownload): ?>
                                <a href="<?= e(app_url('documents/download.php?doc_id=' . $docId . '&version_id=' . $ver['version_id'])) ?>" class="btn btn-primary btn-sm">
                                    Download
                                </a>
                            <?php endif; ?>
                            <?php if ($canVerify): ?>
                                <form method="post" action="<?= e(app_url('documents/verify_integrity.php')) ?>" class="inline-form">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="document_id" value="<?= e($docId) ?>">
                                    <input type="hidden" name="version_id" value="<?= e($ver['version_id']) ?>">
                                    <button type="submit" class="btn btn-success btn-sm">Verify</button>
                                </form>
                            <?php endif; ?>
                        </div>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
