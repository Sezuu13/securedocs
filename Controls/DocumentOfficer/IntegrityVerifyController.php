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

$pageTitle = 'Integrity Verification';
$pageSubtitle = 'Recalculate cryptographic file digests and compare against recorded baselines.';
$activeNav = 'integrity';

$results = [];
$isAdmin = ($currentUser['role'] === 'System Administrator');
$canSeeFullHash = in_array($currentUser['role'], ['System Administrator', 'Auditor'], true);
$canQuarantine = in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require_valid();

    $mode = (string) ($_POST['mode'] ?? '');
    if ($mode === '' && (string) ($_POST['action'] ?? '') === 'verify_selected') {
        $mode = 'batch';
    }
    if ($mode === '') {
        $mode = 'single';
    }

    if ($mode === 'quarantine') {
        $docId = isset($_POST['document_id']) && ctype_digit((string) $_POST['document_id']) ? (int) $_POST['document_id'] : 0;
        $dStmt = $pdo->prepare('SELECT * FROM documents WHERE document_id = :id LIMIT 1');
        $dStmt->execute([':id' => $docId]);
        $doc = $dStmt->fetch();
        if (!$doc || !$canQuarantine || !can_verify_integrity($pdo, $doc, $currentUser)) {
            audit_log($pdo, 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Blocked unauthorized quarantine attempt.', 'WARNING', $docId ?: null);
            render_access_denied('Action Denied', 'You are not authorized to quarantine this document.');
        }

        $qStmt = $pdo->prepare('UPDATE documents SET status = "Archived", updated_at = NOW() WHERE document_id = :id');
        $qStmt->execute([':id' => $docId]);
        audit_log(
            $pdo,
            'DOCUMENT_QUARANTINED',
            sprintf('Quarantined compromised document %s (%s) to prevent downloads.', $doc['document_code'], $doc['title']),
            'CRITICAL',
            $docId
        );
        flash_set('warning', sprintf('Document %s has been quarantined and downloads remain blocked.', $doc['document_code']));
        redirect_to('documents/verify_integrity.php');
    }

    // Rate-limit integrity verification runs
    $rate = rate_limit_check($pdo, 'integrity:' . (int) $currentUser['user_id'], 30, 60);
    if (!$rate['allowed']) {
        if (!empty($_POST['ajax'])) {
            header('Content-Type: application/json; charset=utf-8');
            http_response_code(429);
            echo json_encode(['ok' => false, 'error' => 'Rate limit exceeded. Please wait before running more checks.']);
            exit;
        }
        flash_set('error', 'Verification rate limit reached. Please wait a minute and try again.');
        redirect_to('documents/verify_integrity.php');
    }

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
            if (!empty($_POST['ajax'])) {
                header('Content-Type: application/json; charset=utf-8');
                http_response_code(404);
                echo json_encode(['ok' => false, 'error' => 'Document not found.']);
                exit;
            }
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
        if (!empty($_POST['ajax'])) {
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode([
                'ok'            => true,
                'intact'        => (bool) $check['ok'],
                'document_id'   => $docId,
                'document_code' => $doc['document_code'],
            ]);
            exit;
        }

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

// Summary metrics across all visible/authorized documents
$summaryTotal = 0;
$summaryVerified = 0;
$summaryCompromised = 0;
$summaryUnverified = 0;
$verifiableDocs = [];
foreach ($allDocs as $d) {
    if (!can_verify_integrity($pdo, $d, $currentUser)) {
        continue;
    }
    $summaryTotal++;
    if ($d['integrity_status'] === 'Verified') {
        $summaryVerified++;
    } elseif ($d['integrity_status'] === 'Compromised') {
        $summaryCompromised++;
    } else {
        $summaryUnverified++;
    }

    if ($focusDocId > 0 && (int) $d['document_id'] !== $focusDocId) {
        continue;
    }
    if ($statusFilter !== '' && $d['integrity_status'] !== $statusFilter) {
        continue;
    }
    $verifiableDocs[] = $d;
}

$lastRunRow = $pdo->query('SELECT ran_at, run_type, total_checked FROM integrity_runs ORDER BY run_id DESC LIMIT 1')->fetch();
$lastFullRunAt = $lastRunRow ? format_datetime((string) $lastRunRow['ran_at']) : 'Never';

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
    $runType = ($mode === 'batch') ? 'Batch' : 'On-Demand';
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

$pctVerified = $summaryTotal > 0 ? round(($summaryVerified / $summaryTotal) * 100, 1) : 0;
$pctCompromised = $summaryTotal > 0 ? round(($summaryCompromised / $summaryTotal) * 100, 1) : 0;
$pctUnverified = max(0, 100 - $pctVerified - $pctCompromised);
$pageStyles = ['assets/css/pages/integrity.css'];

include APP_ROOT . '/includes/header.php';
?>

<!-- Integrity KPI Summary Grid -->
<section class="integrity-kpi-grid" aria-label="Integrity Summary">
    <div class="integrity-kpi-card integrity-kpi-card--brand">
        <div class="integrity-kpi-top">
            <span class="integrity-kpi-label">Total Documents</span>
            <span class="integrity-kpi-icon" aria-hidden="true"><?= svg_icon('file', 'icon-xs') ?></span>
        </div>
        <div class="integrity-kpi-value mono"><?= e($summaryTotal) ?></div>
    </div>

    <div class="integrity-kpi-card integrity-kpi-card--success">
        <div class="integrity-kpi-top">
            <span class="integrity-kpi-label">Verified</span>
            <span class="integrity-kpi-icon" aria-hidden="true"><?= svg_icon('check', 'icon-xs') ?></span>
        </div>
        <div class="integrity-kpi-value mono text-success"><?= e($summaryVerified) ?></div>
    </div>

    <div class="integrity-kpi-card integrity-kpi-card--danger">
        <div class="integrity-kpi-top">
            <span class="integrity-kpi-label">Compromised</span>
            <span class="integrity-kpi-icon" aria-hidden="true"><?= svg_icon('alert', 'icon-xs') ?></span>
        </div>
        <div class="integrity-kpi-value mono">
            <a href="<?= e(app_url('documents/verify_integrity.php?status=Compromised')) ?>"
               class="summary-metric-link"
               title="Filter table to compromised documents">
                <?= e($summaryCompromised) ?>
                <?php if ($summaryCompromised > 0): ?>
                    <span class="integrity-kpi-filter-tag">Filter</span>
                <?php endif; ?>
            </a>
        </div>
    </div>

    <div class="integrity-kpi-card integrity-kpi-card--neutral">
        <div class="integrity-kpi-top">
            <span class="integrity-kpi-label">Never Checked</span>
            <span class="integrity-kpi-icon" aria-hidden="true"><?= svg_icon('clock', 'icon-xs') ?></span>
        </div>
        <div class="integrity-kpi-value mono text-muted"><?= e($summaryUnverified) ?></div>
    </div>

    <div class="integrity-kpi-card integrity-kpi-card--run">
        <div class="integrity-kpi-top">
            <span class="integrity-kpi-label">Last Full Run</span>
            <span class="integrity-kpi-icon" aria-hidden="true"><?= svg_icon('shield', 'icon-xs') ?></span>
        </div>
        <div class="integrity-kpi-run-ts ts-mono"><?= e($lastFullRunAt) ?></div>
        <div class="stacked-bar mt-2" aria-label="Integrity distribution bar">
            <span class="stacked-bar-seg--verified" data-bar-width="<?= e($pctVerified) ?>"></span>
            <span class="stacked-bar-seg--compromised" data-bar-width="<?= e($pctCompromised) ?>"></span>
            <span class="stacked-bar-seg--unverified" data-bar-width="<?= e($pctUnverified) ?>"></span>
        </div>
    </div>
</section>

<?php if (!empty($results)): ?>
<section class="card <?= $failedCount > 0 ? 'card-danger-top' : 'card-brand-top' ?>">
    <div class="card-header">
        <div>
            <h2 class="card-title">Live Verification Results</h2>
            <p class="card-subtitle">
                Checked <?= e(count($results)) ?> item(s):
                <strong class="text-success"><?= e($passedCount) ?> Intact</strong> &middot;
                <strong class="<?= $failedCount > 0 ? 'text-danger' : 'text-muted' ?>"><?= e($failedCount) ?> Compromised / Tampered</strong>
            </p>
        </div>
        <?= render_badge('integrity', $failedCount > 0 ? 'Compromised' : 'Verified', $failedCount > 0 ? 'INTEGRITY VIOLATION DETECTED' : 'ALL CHECKS VERIFIED') ?>
    </div>

    <?php foreach ($results as $res): ?>
        <?php $ok = $res['check']['ok']; ?>
        <div class="callout <?= $ok ? 'callout-success' : 'callout-danger' ?>">
            <div class="card-header mb-2">
                <div>
                    <strong><span class="doc-code-nowrap"><?= e($res['document_code']) ?></span> — <?= e($res['title']) ?> (<?= e($res['version_number']) ?>)</strong>
                    <?php if ($isAdmin): ?>
                        <span class="cell-sub mono">Storage key: <?= e($res['stored_filename']) ?></span>
                    <?php endif; ?>
                </div>
                <?= render_badge('integrity', $ok ? 'Verified' : 'Compromised', $ok ? 'VERIFIED' : 'COMPROMISED') ?>
            </div>
            <p class="text-sm mb-2"><?= e($res['check']['reason']) ?></p>

            <div class="form-grid">
                <div>
                    <div class="form-label">Stored Baseline SHA-256</div>
                    <div class="hash-box"><?= e($res['check']['stored_hash']) ?></div>
                </div>
                <div>
                    <div class="form-label">Recalculated SHA-256</div>
                    <div class="hash-box <?= $ok ? 'hash-box-success' : 'hash-box-danger' ?>">
                        <?= e($res['check']['current_hash'] ?? 'MISSING / UNREADABLE') ?>
                    </div>
                </div>
            </div>
            <p class="text-xs mt-2 mb-0">
                Expected size: <span class="mono"><?= e(format_bytes($res['expected_size'])) ?></span> &middot;
                Actual size: <span class="mono"><?= e($res['check']['file_size_actual'] !== null ? format_bytes($res['check']['file_size_actual']) : 'N/A') ?></span> &middot;
                Checked: <?= format_timestamp_html($res['check']['verified_at']) ?>
            </p>
        </div>
    <?php endforeach; ?>
</section>
<?php endif; ?>

<section class="card card-brand-top">
    <div class="card-header">
        <div>
            <h2 class="card-title mb-0">Repository Integrity Console</h2>
        </div>
        <?php if ($focusDocId > 0 || $statusFilter !== ''): ?>
            <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">Show All Documents</a>
        <?php endif; ?>
    </div>

    <form method="post" action="<?= e(app_url('documents/verify_integrity.php')) ?>" id="batchVerifyForm">
        <?= csrf_field() ?>
        <input type="hidden" name="mode" value="batch">

        <div class="integrity-toolbar">
            <div class="filter-pills" role="navigation" aria-label="Filter documents by integrity status">
                <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="pill-link <?= $statusFilter === '' ? 'is-active' : '' ?>">
                    <span>All Visible</span>
                    <span class="pill-count"><?= e($summaryTotal) ?></span>
                </a>
                <a href="<?= e(app_url('documents/verify_integrity.php?status=Compromised')) ?>" class="pill-link <?= $statusFilter === 'Compromised' ? 'is-active' : '' ?>">
                    <span>Compromised Only</span>
                    <span class="pill-count"><?= e($summaryCompromised) ?></span>
                </a>
                <a href="<?= e(app_url('documents/verify_integrity.php?status=Verified')) ?>" class="pill-link <?= $statusFilter === 'Verified' ? 'is-active' : '' ?>">
                    <span>Verified Only</span>
                    <span class="pill-count"><?= e($summaryVerified) ?></span>
                </a>
                <a href="<?= e(app_url('documents/verify_integrity.php?status=Unverified')) ?>" class="pill-link <?= $statusFilter === 'Unverified' ? 'is-active' : '' ?>">
                    <span>Never Checked</span>
                    <span class="pill-count"><?= e($summaryUnverified) ?></span>
                </a>
            </div>

            <div class="integrity-toolbar-actions">
                <div id="verifyProgressWrap" class="btn-row is-hidden" aria-live="polite">
                    <span id="verifyProgressText" class="text-xs mono">0 of 0</span>
                    <button type="button" class="btn btn-secondary btn-sm" id="verifyCancelBtn">Cancel</button>
                </div>
                <button type="submit"
                        class="btn btn-primary btn-sm"
                        id="verifyActionBtn"
                        data-selection-label
                        data-empty-label="Verify all visible"
                        data-selected-label="Verify {n} selected"
                        data-verify-url="<?= e(app_url('documents/verify_integrity.php')) ?>"
                        <?= empty($verifiableDocs) ? 'disabled aria-disabled="true"' : '' ?>>
                    <?= svg_icon('check', 'icon-xs') ?> Verify all visible
                </button>
            </div>
        </div>

        <div class="table-wrap table-wrap--sticky-first">
            <table class="data-table data-table--responsive data-table--sticky">
                <thead>
                    <tr>
                        <th scope="col" class="col-check">
                            <input type="checkbox" data-select-all=".verify-cb" aria-label="Select all documents">
                        </th>
                        <th scope="col">Document</th>
                        <th scope="col">Department</th>
                        <th scope="col">Classification</th>
                        <th scope="col" style="width:90px;">Version</th>
                        <th scope="col" style="width:185px;">SHA-256 Digest</th>
                        <?php if ($isAdmin): ?>
                            <th scope="col">Storage Key</th>
                        <?php endif; ?>
                        <th scope="col" style="width:130px;">Status</th>
                        <th scope="col" style="width:190px;">Last Checked</th>
                        <th scope="col" class="col-actions-fixed">Actions</th>
                    </tr>
                </thead>
                <tbody>
                <?php if (empty($verifiableDocs)): ?>
                    <tr>
                        <td colspan="<?= $isAdmin ? '10' : '9' ?>" class="integrity-empty-cell">
                            <div class="integrity-empty-state">
                                <div class="integrity-empty-icon" aria-hidden="true">
                                    <?= svg_icon('shield', 'icon-md') ?>
                                </div>
                                <div class="integrity-empty-title">No documents available for verification</div>
                                <p class="integrity-empty-desc">
                                    <?php if ($statusFilter !== '' || $focusDocId > 0): ?>
                                        No authorized documents match the current filter. Try clearing the filter to view all documents.
                                    <?php else: ?>
                                        Documents you are authorized to verify will appear here once uploaded to the vault.
                                    <?php endif; ?>
                                </p>
                            </div>
                        </td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($verifiableDocs as $doc): ?>
                        <?php
                        $isComp = $doc['integrity_status'] === 'Compromised';
                        $auditLink = can_view_audit_logs($currentUser)
                            ? app_url('admin/audit_logs.php?q=' . urlencode($doc['document_code']))
                            : app_url('documents/activity.php?q=' . urlencode($doc['document_code']));
                        ?>
                        <tr class="<?= $isComp ? 'row-compromised' : '' ?>">
                            <td class="col-check" data-label="Select">
                                <input type="checkbox" name="doc_ids[]" value="<?= e($doc['document_id']) ?>" class="verify-cb" aria-label="Select <?= e($doc['document_code']) ?>">
                            </td>
                            <td data-label="Document">
                                <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="doc-title-link"><?= e($doc['title']) ?></a>
                                <span class="cell-sub doc-code-nowrap"><?= e($doc['document_code']) ?></span>
                            </td>
                            <td data-label="Department"><?= render_badge('dept', (string) $doc['department_code']) ?></td>
                            <td data-label="Classification"><?= render_badge('classification', (string) $doc['classification']) ?></td>
                            <td data-label="Version" class="ts-mono"><?= e($doc['current_version_label']) ?></td>
                            <td data-label="SHA-256 Digest">
                                <div class="btn-row" style="gap:4px;">
                                    <span class="ts-mono text-xs"
                                          <?= $canSeeFullHash ? 'title="' . e($doc['file_hash']) . '"' : '' ?>>
                                        <?= e(substr($doc['file_hash'], 0, 12)) ?>&hellip;
                                    </span>
                                    <?php if ($canSeeFullHash): ?>
                                        <button type="button"
                                                class="btn btn-ghost btn-sm btn-icon"
                                                data-copy-text="<?= e($doc['file_hash']) ?>"
                                                title="Copy full SHA-256 digest"
                                                aria-label="Copy SHA-256 digest for <?= e($doc['document_code']) ?>">
                                            <?= svg_icon('copy', 'icon-xs') ?>
                                        </button>
                                    <?php endif; ?>
                                </div>
                            </td>
                            <?php if ($isAdmin): ?>
                                <td data-label="Storage Key" class="ts-mono text-xs"><?= e($doc['stored_filename']) ?></td>
                            <?php endif; ?>
                            <td data-label="Status">
                                <?= render_badge('integrity', (string) $doc['integrity_status'], $isComp ? 'COMPROMISED' : ($doc['integrity_status'] === 'Verified' ? 'VERIFIED' : 'Unverified')) ?>
                            </td>
                            <td data-label="Last Checked">
                                <?= format_timestamp_html($doc['last_verified_at']) ?>
                                <span class="cell-sub">
                                    <?= $doc['verifier_name'] ? 'by ' . e($doc['verifier_name']) : '—' ?>
                                </span>
                            </td>
                            <td data-label="Actions" class="col-actions-fixed">
                                <div class="table-actions" style="justify-content:flex-end;">
                                    <?php if ($isComp): ?>
                                        <?php if ($canQuarantine && $doc['status'] !== 'Archived'): ?>
                                            <button type="submit"
                                                    form="quarantineForm_<?= e($doc['document_id']) ?>"
                                                    class="btn btn-danger btn-sm">
                                                Quarantine
                                            </button>
                                        <?php endif; ?>
                                        <a href="<?= e($auditLink) ?>" class="btn btn-secondary btn-sm">Audit Trail</a>
                                    <?php else: ?>
                                        <a href="<?= e(app_url('documents/versions.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">Versions</a>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </form>

    <?php foreach ($verifiableDocs as $doc): if ($doc['integrity_status'] === 'Compromised' && $canQuarantine && $doc['status'] !== 'Archived'): ?>
        <form method="post" action="<?= e(app_url('documents/verify_integrity.php')) ?>" id="quarantineForm_<?= e($doc['document_id']) ?>" data-confirm="Quarantine <?= e($doc['document_code']) ?>? Downloads will remain blocked until a clean version is restored.">
            <?= csrf_field() ?>
            <input type="hidden" name="mode" value="quarantine">
            <input type="hidden" name="document_id" value="<?= e($doc['document_id']) ?>">
        </form>
    <?php endif; endforeach; ?>
</section>

<?php include APP_ROOT . '/includes/footer.php'; ?>
