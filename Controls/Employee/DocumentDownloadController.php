<?php
/**
 * SecureDocs - Employee: Gated Secure File Download Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$rawDocId = $_GET['doc_id'] ?? ($_GET['id'] ?? '');
$rawVerId = $_GET['version_id'] ?? '';

if (!is_string($rawDocId) || !ctype_digit($rawDocId) || (int) $rawDocId <= 0) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_DOWNLOAD_ATTEMPT',
        sprintf('Invalid or tampered doc_id parameter ("%s") supplied to download.php by %s.', mb_substr((string) $rawDocId, 0, 50), $currentUser['username']),
        'WARNING',
        null,
        (int) $currentUser['user_id'],
        (string) $currentUser['username']
    );
    render_access_denied('Invalid Download Request', 'The document identifier supplied in the URL is invalid.');
}
$docId = (int) $rawDocId;

$docStmt = $pdo->prepare('SELECT * FROM documents WHERE document_id = :id LIMIT 1');
$docStmt->execute([':id' => $docId]);
$doc = $docStmt->fetch();

if (!$doc) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_DOWNLOAD_ATTEMPT',
        sprintf('Attempted download of non-existent document ID %d by %s (possible IDOR enumeration).', $docId, $currentUser['username']),
        'WARNING',
        null,
        (int) $currentUser['user_id'],
        (string) $currentUser['username']
    );
    http_response_code(404);
    render_access_denied('Document Not Found', 'The requested document does not exist or has been removed.');
}

if (!can_download_document($pdo, $doc, $currentUser)) {
    $severity = in_array($doc['classification'], ['Restricted', 'Confidential'], true) ? 'CRITICAL' : 'WARNING';
    audit_log(
        $pdo,
        'UNAUTHORIZED_DOWNLOAD_ATTEMPT',
        sprintf(
            'Blocked unauthorized download attempt by %s (%s, dept #%d) for %s [doc_id=%d, %s, dept #%d].',
            $currentUser['username'],
            $currentUser['role'],
            (int) $currentUser['department_id'],
            $doc['document_code'],
            $docId,
            $doc['classification'],
            (int) $doc['department_id']
        ),
        $severity,
        $docId,
        (int) $currentUser['user_id'],
        (string) $currentUser['username']
    );

    render_access_denied(
        'Unauthorized Download Blocked',
        sprintf(
            'Access Denied: Your role (%s) does not have download clearance for this %s document (%s). This unauthorized download attempt has been logged for security review.',
            $currentUser['role'],
            $doc['classification'],
            $doc['document_code']
        )
    );
}

if ($rawVerId !== '') {
    if (!is_string($rawVerId) || !ctype_digit($rawVerId) || (int) $rawVerId <= 0) {
        render_access_denied('Invalid Version Parameter', 'The specified version identifier is invalid.');
    }
    $verStmt = $pdo->prepare(
        'SELECT * FROM document_versions WHERE version_id = :vid AND document_id = :doc_id LIMIT 1'
    );
    $verStmt->execute([
        ':vid'    => (int) $rawVerId,
        ':doc_id' => $docId,
    ]);
} else {
    $verStmt = $pdo->prepare(
        'SELECT * FROM document_versions WHERE document_id = :doc_id AND is_latest = 1 LIMIT 1'
    );
    $verStmt->execute([':doc_id' => $docId]);
}

$version = $verStmt->fetch();
if (!$version) {
    render_access_denied('Version Not Found', 'The requested document version could not be located.');
}

$check = verify_version_integrity($pdo, $doc, $version, $currentUser, 'pre-download');
if (!$check['ok']) {
    record_integrity_run(
        $pdo,
        'Pre-Download',
        (int) $currentUser['user_id'],
        1,
        0,
        1,
        sprintf('Halted download of %s (%s): SHA-256 mismatch.', $doc['document_code'], $version['version_number'])
    );
    http_response_code(409);
    $pageTitle = 'Download Blocked — Integrity Violation';
    $pageSubtitle = $doc['document_code'] . ' (' . $version['version_number'] . ')';
    $activeNav = 'integrity';
    include APP_ROOT . '/includes/header.php';
    ?>
    <div class="card card-narrow card-danger-top">
        <div class="state-panel">
            <div class="state-icon state-icon-danger">
                <?= svg_icon('alert', 'icon-lg') ?>
            </div>
            <span class="badge badge-compromised">COMPROMISED / TAMPERED — DOWNLOAD HALTED</span>
            <h2>SHA-256 Integrity Verification Failed</h2>
            <p class="text-muted">
                SecureDocs halted the download of <strong><?= e($doc['title']) ?></strong> (<?= e($version['version_number']) ?>)
                because the file on disk no longer matches its recorded cryptographic digest.
            </p>
        </div>

        <div class="form-group">
            <div class="form-label">Expected Baseline SHA-256 Hash (Database)</div>
            <div class="hash-box"><?= e($check['stored_hash']) ?></div>
        </div>
        <div class="form-group">
            <div class="form-label">Computed Live SHA-256 Hash (Disk File)</div>
            <div class="hash-box hash-box-danger"><?= e($check['current_hash'] ?? 'FILE MISSING OR UNREADABLE') ?></div>
        </div>

        <p class="security-note security-note-full">
            A <strong>CRITICAL</strong> <code>INTEGRITY_TAMPER_DETECTED</code> alert has been written to the immutable audit trail and the document has been flagged as <strong>Compromised</strong>. Please notify the System Administrator and Auditor immediately.
        </p>
        <div class="btn-row mt-2">
            <a href="<?= e(app_url('documents/verify_integrity.php?id=' . $docId)) ?>" class="btn btn-danger">Open Integrity Report</a>
            <a href="<?= e(app_url('documents/view.php?id=' . $docId)) ?>" class="btn btn-secondary">Back to Document</a>
        </div>
    </div>
    <?php
    include APP_ROOT . '/includes/footer.php';
    exit;
}

$resolvedPath = resolve_protected_file_path((string) $version['stored_filename']);
if ($resolvedPath === null) {
    http_response_code(500);
    render_access_denied('Storage Error', 'The protected file could not be retrieved securely.');
}

audit_log(
    $pdo,
    'DOC_DOWNLOAD',
    sprintf(
        'Downloaded %s ("%s", %s) [%s] after passing RBAC and SHA-256 verification.',
        $doc['document_code'],
        $doc['title'],
        $version['version_number'],
        $doc['classification']
    ),
    'INFO',
    $docId,
    (int) $currentUser['user_id'],
    (string) $currentUser['username']
);

$safeDownloadName = sanitize_original_filename((string) $version['original_filename']);
$asciiFallback = preg_replace('/[^A-Za-z0-9._-]/', '_', $safeDownloadName) ?: 'securedocs_file';
$mimeType = (string) $version['mime_type'];
$allowedDownloadMimes = allowed_download_mimes();
if (!in_array($mimeType, $allowedDownloadMimes, true)) {
    $ext = strtolower((string) ($version['file_extension'] ?? ''));
    $mimeType = array_key_exists($ext, ALLOWED_FILE_TYPES)
        ? canonical_mime_for_extension($ext)
        : 'application/octet-stream';
}

while (ob_get_level() > 0) {
    ob_end_clean();
}

$fileSize = filesize($resolvedPath);
header('Content-Description: File Transfer');
header('Content-Type: ' . $mimeType);
header('Content-Disposition: attachment; filename="' . $asciiFallback . '"; filename*=UTF-8\'\'' . rawurlencode($safeDownloadName));
header('Content-Transfer-Encoding: binary');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
if ($fileSize !== false) {
    header('Content-Length: ' . $fileSize);
}

readfile($resolvedPath);
exit;
