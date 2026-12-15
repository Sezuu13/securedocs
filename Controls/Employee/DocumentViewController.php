<?php
/**
 * SecureDocs - Employee: Document Detail View Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$rawId = $_GET['id'] ?? ($_GET['doc_id'] ?? '');
if (!is_string($rawId) || !ctype_digit($rawId) || (int) $rawId <= 0) {
    flash_set('error', 'Invalid document reference specified.');
    redirect_to('documents/index.php');
}
$docId = (int) $rawId;

$doc = fetch_document_detail($pdo, $docId);

if (!$doc) {
    http_response_code(404);
    render_access_denied('Document Not Found', 'The requested document record does not exist.');
}

if (!can_view_document($pdo, $doc, $currentUser)) {
    $severity = in_array($doc['classification'], ['Restricted', 'Confidential'], true) ? 'CRITICAL' : 'WARNING';
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        sprintf(
            'Blocked unauthorized view attempt by %s (%s, dept #%d) on %s [%s, dept #%d].',
            $currentUser['username'],
            $currentUser['role'],
            (int) $currentUser['department_id'],
            $doc['document_code'],
            $doc['classification'],
            (int) $doc['department_id']
        ),
        $severity,
        $docId,
        (int) $currentUser['user_id'],
        (string) $currentUser['username']
    );
    render_access_denied(
        'Clearance Denied — ' . $doc['classification'] . ' Document',
        'You are not authorized to view this ' . $doc['classification'] . ' document. This unauthorized access attempt has been recorded in the security audit trail.'
    );
}

audit_log(
    $pdo,
    'DOC_VIEW',
    sprintf('Viewed metadata for %s (%s) [%s].', $doc['document_code'], $doc['current_version_label'], $doc['classification']),
    'INFO',
    $docId,
    (int) $currentUser['user_id'],
    (string) $currentUser['username']
);

$versions = fetch_document_versions($pdo, $docId);

$canManageAcl = can_manage_permissions($doc, $currentUser);
$permissionsList = $canManageAcl ? fetch_document_permissions($pdo, $docId) : [];

$showDocAudit = in_array($currentUser['role'], ['System Administrator', 'Auditor'], true)
    || ($currentUser['role'] === 'Department Manager' && (int) $doc['department_id'] === (int) $currentUser['department_id']);
$docLogs = $showDocAudit ? fetch_document_audit_trail($pdo, $docId, 12) : [];

$canDownload = can_download_document($pdo, $doc, $currentUser);
$canEdit     = can_edit_document($doc, $currentUser);
$canArchive  = can_archive_document($doc, $currentUser);
$canDelete   = can_delete_document($doc, $currentUser);
$canNewVer   = can_upload_version($pdo, $doc, $currentUser);
$canVerify   = can_verify_integrity($pdo, $doc, $currentUser);

$pageTitle = $doc['title'];
$pageSubtitle = $doc['document_code'] . ' — ' . $doc['department_name'] . ' (' . $doc['category'] . ')';
$activeNav = 'documents';

include APP_ROOT . '/includes/header.php';
?>

<?php if ($doc['integrity_status'] === 'Compromised'): ?>
<div class="callout callout-danger">
    <strong>COMPROMISED / TAMPERED ALERT:</strong>
    The physical file stored for this document failed cryptographic SHA-256 verification. Downloads are automatically blocked until investigated by IT Security.
</div>
<?php endif; ?>

<?php if ((int) $doc['is_soft_deleted'] === 1): ?>
<div class="callout callout-warning">
    <strong>Soft-Deleted Record:</strong> This document has been soft-deleted on <?= e(format_datetime($doc['deleted_at'])) ?>. Audit history and version digests remain preserved.
</div>
<?php endif; ?>

<div class="card card-brand-top doc-hero-card">
    <div class="doc-hero-top">
        <div class="btn-row">
            <span class="badge badge-neutral mono"><?= e($doc['document_code']) ?></span>
            <span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span>
            <span class="badge badge-dept"><?= e($doc['department_code']) ?></span>
            <span class="badge <?= e(status_badge_class($doc['status'])) ?>"><?= e($doc['status']) ?></span>
            <span class="badge <?= e(integrity_badge_class($doc['integrity_status'])) ?>">
                <?= $doc['integrity_status'] === 'Verified' ? 'VERIFIED (Intact)' : ($doc['integrity_status'] === 'Compromised' ? 'COMPROMISED / TAMPERED' : 'Unverified') ?>
            </span>
        </div>

        <div class="btn-row">
            <?php if ($canDownload): ?>
                <a href="<?= e(app_url('documents/download.php?doc_id=' . $docId)) ?>" class="btn btn-primary btn-sm">
                    <?= svg_icon('download', 'icon-xs') ?> Download (<?= e($doc['current_version_label']) ?>)
                </a>
            <?php endif; ?>
            <?php if ($canVerify): ?>
                <form method="post" action="<?= e(app_url('documents/verify_integrity.php')) ?>" class="inline-form">
                    <?= csrf_field() ?>
                    <input type="hidden" name="document_id" value="<?= e($docId) ?>">
                    <button type="submit" class="btn btn-success btn-sm">
                        <?= svg_icon('check', 'icon-xs') ?> Verify Integrity
                    </button>
                </form>
            <?php endif; ?>
            <a href="<?= e(app_url('documents/versions.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">
                <?= svg_icon('history', 'icon-xs') ?> Versions (<?= e(count($versions)) ?>)
            </a>
            <?php if ($canManageAcl && (int) $doc['is_soft_deleted'] === 0): ?>
                <a href="<?= e(app_url('documents/permissions.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">
                    <?= svg_icon('lock', 'icon-xs') ?> Permissions
                </a>
            <?php endif; ?>
            <?php if ($canEdit || $canArchive || $canDelete): ?>
                <a href="<?= e(app_url('documents/edit.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">
                    <?= svg_icon('edit', 'icon-xs') ?> Manage
                </a>
            <?php endif; ?>
        </div>
    </div>

    <div class="doc-description-box">
        <div class="doc-section-kicker">Description &amp; Handling Summary</div>
        <p class="doc-description-text"><?= nl2br(e($doc['description'])) ?></p>
    </div>

    <div class="doc-file-strip">
        <div class="doc-file-strip-icon" aria-hidden="true">
            <?= svg_icon('file', 'icon-md') ?>
        </div>
        <div class="doc-file-strip-main">
            <div class="doc-file-strip-name mono"><?= e($doc['original_filename']) ?></div>
            <div class="doc-file-strip-meta">
                <span>Version <strong class="mono"><?= e($doc['current_version_label']) ?></strong></span>
                <span aria-hidden="true">&middot;</span>
                <span class="mono"><?= e(format_bytes((int) $doc['file_size_bytes'])) ?></span>
                <span aria-hidden="true">&middot;</span>
                <span><?= e($doc['category']) ?></span>
            </div>
        </div>
    </div>

    <?php if (!$canDownload && $currentUser['role'] === 'Auditor'): ?>
        <p class="form-hint mt-2 mb-0">Note: Auditor accounts retain read-only metadata and audit oversight; direct file downloads are restricted to Public documents.</p>
    <?php endif; ?>
</div>

<div class="grid-main-side">
    <div class="doc-main-col">
        <section class="card card-brand-top">
            <div class="card-header">
                <h2 class="card-title mb-0">Version History</h2>
                <a href="<?= e(app_url('documents/versions.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">
                    <?= $canNewVer ? 'Manage / Upload New Version' : 'Full History' ?>
                </a>
            </div>
            <div class="table-wrap">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Version</th>
                            <th>Uploader</th>
                            <th>Integrity</th>
                            <th>Date</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php foreach (array_slice($versions, 0, 5) as $ver): ?>
                        <tr>
                            <td>
                                <span class="mono"><?= e($ver['version_number']) ?></span>
                                <?= (int) $ver['is_latest'] === 1 ? '<span class="badge badge-internal">Latest</span>' : '' ?>
                            </td>
                            <td class="text-sm"><?= e($ver['uploader_name']) ?></td>
                            <td><span class="badge <?= e(integrity_badge_class($ver['integrity_status'])) ?>"><?= e($ver['integrity_status']) ?></span></td>
                            <td class="text-xs"><?= e(format_datetime($ver['created_at'])) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </section>

        <?php if ($showDocAudit): ?>
        <section class="card card-brand-top">
            <div class="card-header">
                <div>
                    <h2 class="card-title">Document Security &amp; Access Trail</h2>
                    <p class="card-subtitle">Most recent immutable events associated with <?= e($doc['document_code']) ?>.</p>
                </div>
            </div>
            <div class="table-wrap">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>User</th>
                            <th>Event</th>
                            <th>Severity</th>
                            <th>IP</th>
                            <th>Description</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($docLogs)): ?>
                        <tr><td colspan="6" class="empty-state">No logged events for this document yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($docLogs as $log): ?>
                            <tr>
                                <td class="mono text-xs"><?= e(format_datetime($log['created_at'])) ?></td>
                                <td class="mono"><?= e($log['username_snapshot'] ?: 'system') ?></td>
                                <td class="mono text-xs"><?= e($log['action_type']) ?></td>
                                <td><span class="badge <?= e(severity_badge_class($log['severity'])) ?>"><?= e($log['severity']) ?></span></td>
                                <td class="mono text-xs"><?= e($log['ip_address']) ?></td>
                                <td class="text-sm"><?= e($log['description']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
        <?php endif; ?>
    </div>

    <aside class="doc-side-col">
        <section class="card card-brand-top">
            <div class="card-header">
                <h2 class="card-title mb-0">Document Details</h2>
            </div>
            <dl class="doc-meta-grid">
                <div class="meta-item">
                    <dt>Document Code</dt>
                    <dd class="mono"><?= e($doc['document_code']) ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Category</dt>
                    <dd><?= e($doc['category']) ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Document Owner</dt>
                    <dd><?= e($doc['owner_name']) ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Uploaded By</dt>
                    <dd><?= e($doc['uploader_name']) ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Created</dt>
                    <dd><?= e(format_datetime($doc['created_at'])) ?></dd>
                </div>
                <div class="meta-item">
                    <dt>Last Updated</dt>
                    <dd><?= e(format_datetime($doc['updated_at'])) ?></dd>
                </div>
                <?php if (in_array($currentUser['role'], ['System Administrator', 'Auditor'], true)): ?>
                <div class="meta-item doc-meta-full">
                    <dt>Protected Storage Key</dt>
                    <dd class="mono text-xs"><?= e($doc['stored_filename']) ?></dd>
                </div>
                <?php endif; ?>
            </dl>
        </section>

        <?php if ($canManageAcl): ?>
        <section class="card card-brand-top">
            <div class="card-header">
                <h2 class="card-title mb-0">Explicit User Permissions (ACL)</h2>
                <?php if ((int) $doc['is_soft_deleted'] === 0): ?>
                    <a href="<?= e(app_url('documents/permissions.php?id=' . $docId)) ?>" class="btn btn-secondary btn-sm">Edit ACL</a>
                <?php endif; ?>
            </div>
            <div class="table-wrap">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>User</th>
                            <th>Access</th>
                            <th>Expires</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($permissionsList)): ?>
                        <tr><td colspan="3" class="empty-state">No explicit per-user grants configured.</td></tr>
                    <?php else: ?>
                        <?php foreach ($permissionsList as $perm): ?>
                            <tr>
                                <td>
                                    <?= e($perm['full_name']) ?>
                                    <span class="cell-sub mono"><?= e($perm['username']) ?></span>
                                </td>
                                <td>
                                    <div class="badge-group">
                                        <?= (int) $perm['can_view'] === 1 ? '<span class="badge badge-internal">View</span>' : '' ?>
                                        <?= (int) $perm['can_download'] === 1 ? '<span class="badge badge-public">Download</span>' : '' ?>
                                    </div>
                                </td>
                                <td class="text-xs"><?= e($perm['expires_at'] ? format_datetime($perm['expires_at']) : 'Never') ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
        <?php else: ?>
        <section class="card card-brand-top">
            <div class="card-header">
                <h2 class="card-title mb-0">Access Control Notice</h2>
            </div>
            <p class="text-sm text-muted">
                Your access to this document is governed by the <strong><?= e($doc['classification']) ?></strong> classification policy.
                All view, verification, and download events are permanently recorded in the audit log.
            </p>
            <?php if ($canDelete): ?>
                <form method="post"
                      action="<?= e(app_url('documents/edit.php?id=' . $docId)) ?>"
                      data-confirm="Soft-delete this document? Audit history and version hashes will remain preserved.">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="delete">
                    <button type="submit" class="btn btn-danger btn-sm">
                        <?= svg_icon('trash', 'icon-xs') ?> Delete Document
                    </button>
                </form>
            <?php endif; ?>
        </section>
        <?php endif; ?>
    </aside>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
