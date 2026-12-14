<?php
/**
 * SecureDocs - Document Officer: SHA-256 Integrity Verification Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$pageTitle = 'SHA-256 Integrity Verification';
$pageSubtitle = 'Recalculate physical file hashes on disk and compare against recorded SHA-256 baselines.';
$activeNav = 'integrity';

$results = [];
$canSeeStorageKeys = in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Auditor'], true);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();

    $mode = (string) ($_POST['mode'] ?? 'single');

    if ($mode === 'batch') {
        $selectedIds = $_POST['doc_ids'] ?? [];
        if (!is_array($selectedIds)) {
            $selectedIds = [];
        }
        $selectedIds = array_values(array_unique(array_filter(array_map('intval', $selectedIds), static fn(int $id): bool => $id > 0)));

        $sql = 'SELECT d.*, dv.version_id, dv.version_number, dv.stored_filename AS ver_stored_filename,
                       dv.file_hash AS ver_file_hash, dv.is_latest AS ver_is_latest
                FROM documents d
                INNER JOIN document_versions dv ON dv.document_id = d.document_id AND dv.is_latest = 1
                WHERE d.is_soft_deleted = 0';
        $params = [];
        if (!empty($selectedIds)) {
            $placeholders = implode(',', array_fill(0, count($selectedIds), '?'));
            $sql .= ' AND d.document_id IN (' . $placeholders . ')';
            $params = $selectedIds;
        }
        $sql .= ' ORDER BY d.document_id ASC';

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll();

        foreach ($rows as $row) {
            if (!can_verify_integrity($pdo, $row, $currentUser)) {
                continue;
            }
            $version = [
                'version_id'      => $row['version_id'],
                'version_number'  => $row['version_number'],
                'stored_filename' => $row['ver_stored_filename'],
                'file_hash'       => $row['ver_file_hash'],
                'is_latest'       => $row['ver_is_latest'],
            ];
            $check = verify_version_integrity($pdo, $row, $version, $currentUser, 'batch');
            $results[] = [
                'document_id'     => (int) $row['document_id'],
                'document_code'   => $row['document_code'],
                'title'           => $row['title'],
                'version_number'  => $row['version_number'],
                'stored_filename' => $row['ver_stored_filename'],
                'expected_size'   => (int) $row['file_size_bytes'],
                'check'           => $check,
            ];
        }

        if (empty($results)) {
            flash_set('warning', 'No authorized documents were selected for verification.');
        }
    } else {
        $docId = isset($_POST['document_id']) && ctype_digit((string) $_POST['document_id']) ? (int) $_POST['document_id'] : 0;
        $verId = isset($_POST['version_id']) && ctype_digit((string) $_POST['version_id']) ? (int) $_POST['version_id'] : 0;

        $dStmt = $pdo->prepare('SELECT * FROM documents WHERE document_id = :id LIMIT 1');
        $dStmt->execute([':id' => $docId]);
        $doc = $dStmt->fetch();

        if (!$doc) {
            flash_set('error', 'Document not found.');
            redirect_to('documents/verify_integrity.php');
        }

        if (!can_verify_integrity($pdo, $doc, $currentUser)) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Blocked unauthorized integrity verification attempt by %s on %s.', $currentUser['username'], $doc['document_code']),
                'WARNING',
                $docId
            );
            render_access_denied('Verification Denied', 'You are not authorized to verify integrity on this document.');
        }

        if ($verId > 0) {
            $vStmt = $pdo->prepare('SELECT * FROM document_versions WHERE version_id = :vid AND document_id = :doc_id LIMIT 1');
            $vStmt->execute([':vid' => $verId, ':doc_id' => $docId]);
        } else {
            $vStmt = $pdo->prepare('SELECT * FROM document_versions WHERE document_id = :doc_id AND is_latest = 1 LIMIT 1');
            $vStmt->execute([':doc_id' => $docId]);
        }
        $version = $vStmt->fetch();

        if (!$version) {
            flash_set('error', 'Target document version not found.');
            redirect_to('documents/verify_integrity.php');
        }

        $check = verify_version_integrity($pdo, $doc, $version, $currentUser, 'on-demand');
        $results[] = [
            'document_id'     => $docId,
            'document_code'   => $doc['document_code'],
            'title'           => $doc['title'],
            'version_number'  => $version['version_number'],
            'stored_filename' => $version['stored_filename'],
            'expected_size'   => (int) $version['file_size_bytes'],
            'check'           => $check,
        ];
    }
}

$focusDocId = isset($_GET['id']) && ctype_digit((string) $_GET['id']) ? (int) $_GET['id'] : 0;
$statusFilter = (string) ($_GET['status'] ?? '');
if (!in_array($statusFilter, ['Verified', 'Compromised', 'Unverified'], true)) {
    $statusFilter = '';
}

$listStmt = $pdo->query(
    'SELECT d.*, dept.department_code,
            verifier.full_name AS verifier_name
     FROM documents d
     INNER JOIN departments dept ON dept.department_id = d.department_id
     LEFT JOIN users verifier ON verifier.user_id = d.last_verified_by
     WHERE d.is_soft_deleted = 0
     ORDER BY (d.integrity_status = "Compromised") DESC, d.document_id ASC'
);
$allDocs = $listStmt->fetchAll();

$verifiableDocs = [];
foreach ($allDocs as $d) {
    if (can_verify_integrity($pdo, $d, $currentUser)) {
        if ($focusDocId > 0 && (int) $d['document_id'] !== $focusDocId) {
            continue;
        }
        if ($statusFilter !== '' && $d['integrity_status'] !== $statusFilter) {
            continue;
        }
        $verifiableDocs[] = $d;
    }
}

$passedCount = 0;
$failedCount = 0;
foreach ($results as $res) {
    if ($res['check']['ok']) {
        $passedCount++;
    } else {
        $failedCount++;
    }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($results)) {
    $runType = (($_POST['mode'] ?? 'single') === 'batch') ? 'Batch' : 'On-Demand';
    record_integrity_run(
        $pdo,
        $runType,
        (int) $currentUser['user_id'],
        count($results),
        $passedCount,
        $failedCount,
        sprintf('%s SHA-256 verification (%d intact, %d failed).', $runType, $passedCount, $failedCount)
    );
}

include APP_ROOT . '/includes/header.php';
?>

<?php if (!empty($results)): ?>
<section class="card <?= $failedCount > 0 ? 'card-danger-top' : '' ?>">
    <div class="card-header">
        <div>
            <h2 class="card-title">Live Verification Results</h2>
            <p class="card-subtitle">
                Checked <?= e(count($results)) ?> item(s):
                <strong class="text-success"><?= e($passedCount) ?> Intact</strong> &middot;
                <strong class="<?= $failedCount > 0 ? 'text-danger' : 'text-muted' ?>"><?= e($failedCount) ?> Compromised / Tampered</strong>
            </p>
        </div>
        <span class="badge <?= $failedCount > 0 ? 'badge-compromised' : 'badge-verified' ?>">
            <?= $failedCount > 0 ? 'INTEGRITY VIOLATION DETECTED' : 'ALL CHECKS VERIFIED (Intact)' ?>
        </span>
    </div>

    <?php foreach ($results as $res): ?>
        <?php $ok = $res['check']['ok']; ?>
        <div class="callout <?= $ok ? 'callout-success' : 'callout-danger' ?>">
            <div class="card-header mb-2">
                <div>
                    <strong><?= e($res['document_code']) ?> — <?= e($res['title']) ?> (<?= e($res['version_number']) ?>)</strong>
                    <?php if ($canSeeStorageKeys): ?>
                        <span class="cell-sub mono">Storage file: protected_storage/<?= e($res['stored_filename']) ?></span>
                    <?php endif; ?>
                </div>
                <span class="badge <?= $ok ? 'badge-verified' : 'badge-compromised' ?>">
                    <?= $ok ? 'VERIFIED (Intact)' : 'COMPROMISED / TAMPERED' ?>
                </span>
            </div>
            <p class="text-sm mb-2"><?= e($res['check']['reason']) ?></p>

            <div class="form-grid">
                <div>
                    <div class="form-label">Stored Baseline SHA-256</div>
                    <div class="hash-box"><?= e($res['check']['stored_hash']) ?></div>
                </div>
                <div>
                    <div class="form-label">Recalculated Disk SHA-256</div>
                    <div class="hash-box <?= $ok ? 'hash-box-success' : 'hash-box-danger' ?>">
                        <?= e($res['check']['current_hash'] ?? 'MISSING / UNREADABLE') ?>
                    </div>
                </div>
            </div>
            <p class="text-xs mt-2 mb-0">
                Expected size: <span class="mono"><?= e(format_bytes($res['expected_size'])) ?></span> &middot;
                Actual disk size: <span class="mono"><?= e($res['check']['file_size_actual'] !== null ? format_bytes($res['check']['file_size_actual']) : 'N/A') ?></span> &middot;
                Checked: <?= e(format_datetime($res['check']['verified_at'])) ?>
            </p>
        </div>
    <?php endforeach; ?>
</section>
<?php endif; ?>

<section class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Repository Integrity Console</h2>
            <p class="card-subtitle">
                Every check reads the physical file from <code>protected_storage/</code>, computes <code>hash_file('sha256')</code>, and compares via constant-time <code>hash_equals()</code>.
            </p>
        </div>
        <?php if ($focusDocId > 0 || $statusFilter !== ''): ?>
            <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">Show All Documents</a>
        <?php endif; ?>
    </div>

    <div class="filter-pills">
        <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="pill-link <?= $statusFilter === '' ? 'is-active' : '' ?>">All Visible</a>
        <a href="<?= e(app_url('documents/verify_integrity.php?status=Compromised')) ?>" class="pill-link <?= $statusFilter === 'Compromised' ? 'is-active' : '' ?>">Compromised Only</a>
        <a href="<?= e(app_url('documents/verify_integrity.php?status=Verified')) ?>" class="pill-link <?= $statusFilter === 'Verified' ? 'is-active' : '' ?>">Verified Only</a>
    </div>

    <form method="post" action="<?= e(app_url('documents/verify_integrity.php')) ?>" id="batchVerifyForm">
        <?= csrf_field() ?>
        <input type="hidden" name="mode" value="batch">

        <div class="btn-row mb-3">
            <button type="submit" class="btn btn-primary btn-sm">
                <?= svg_icon('check', 'icon-xs') ?> Verify Selected / All Visible Documents
            </button>
            <span class="text-xs text-muted">Tip: Leave checkboxes blank to verify all listed documents at once.</span>
        </div>

        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th><input type="checkbox" data-select-all=".verify-cb" aria-label="Select all documents"></th>
                        <th>Document</th>
                        <th>Dept / Tier</th>
                        <th>Version</th>
                        <th>Stored SHA-256 Prefix</th>
                        <?php if ($canSeeStorageKeys): ?>
                            <th>Storage Filename</th>
                        <?php endif; ?>
                        <th>Status</th>
                        <th>Last Checked</th>
                        <th>Quick Action</th>
                    </tr>
                </thead>
                <tbody>
                <?php if (empty($verifiableDocs)): ?>
                    <tr><td colspan="<?= $canSeeStorageKeys ? '9' : '8' ?>" class="empty-state">No documents available for verification.</td></tr>
                <?php else: ?>
                    <?php foreach ($verifiableDocs as $doc): ?>
                        <tr class="<?= $doc['integrity_status'] === 'Compromised' ? 'row-compromised' : '' ?>">
                            <td><input type="checkbox" name="doc_ids[]" value="<?= e($doc['document_id']) ?>" class="verify-cb" aria-label="Select <?= e($doc['document_code']) ?>"></td>
                            <td>
                                <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="doc-title-link"><?= e($doc['title']) ?></a>
                                <span class="cell-sub mono"><?= e($doc['document_code']) ?></span>
                            </td>
                            <td>
                                <span class="badge badge-dept"><?= e($doc['department_code']) ?></span>
                                <span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span>
                            </td>
                            <td class="mono"><?= e($doc['current_version_label']) ?></td>
                            <td class="mono text-xs" title="<?= e($doc['file_hash']) ?>"><?= e(substr($doc['file_hash'], 0, 18)) ?>&hellip;</td>
                            <?php if ($canSeeStorageKeys): ?>
                                <td class="mono text-xs"><?= e($doc['stored_filename']) ?></td>
                            <?php endif; ?>
                            <td>
                                <span class="badge <?= e(integrity_badge_class($doc['integrity_status'])) ?>">
                                    <?= $doc['integrity_status'] === 'Compromised' ? 'COMPROMISED / TAMPERED' : ($doc['integrity_status'] === 'Verified' ? 'VERIFIED (Intact)' : 'Unverified') ?>
                                </span>
                            </td>
                            <td class="text-xs">
                                <?= e(format_datetime($doc['last_verified_at'])) ?>
                                <?php if ($doc['verifier_name']): ?>
                                    <span class="cell-sub">by <?= e($doc['verifier_name']) ?></span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <a href="<?= e(app_url('documents/versions.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">Versions</a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </form>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
