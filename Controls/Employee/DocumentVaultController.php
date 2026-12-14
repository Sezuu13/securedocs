<?php
/**
 * SecureDocs - Employee: Document Vault (Search, Filter & Clearance-Aware Catalog) Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_login();
$pdo = get_db();

$pageTitle = 'Document Vault';
$pageSubtitle = 'Search, filter, and access confidential organizational records by clearance level.';
$activeNav = 'documents';

$search         = trim((string) ($_GET['q'] ?? ''));
$category       = (string) ($_GET['category'] ?? '');
$classification = (string) ($_GET['classification'] ?? '');
$departmentId   = isset($_GET['department_id']) && ctype_digit((string) $_GET['department_id']) ? (int) $_GET['department_id'] : 0;
$fileType       = strtolower(ltrim(trim((string) ($_GET['file_type'] ?? '')), '.'));
$statusFilter   = (string) ($_GET['status'] ?? 'Active');
$tab            = (string) ($_GET['tab'] ?? 'authorized');

if (!in_array($category, CATEGORIES, true)) {
    $category = '';
}
if (!in_array($classification, CLASSIFICATIONS, true)) {
    $classification = '';
}
if (!in_array($fileType, allowed_file_extensions(), true)) {
    $fileType = '';
}
$allowedStatuses = table_vault_allowed_statuses((string) $currentUser['role']);
if (!in_array($statusFilter, $allowedStatuses, true)) {
    $statusFilter = 'Active';
}
if (!in_array($tab, ['authorized', 'locked'], true)) {
    $tab = 'authorized';
}

$departments = fetch_departments($pdo);
$catalog = fetch_vault_catalog($pdo, [
    'search'         => $search,
    'category'       => $category,
    'classification' => $classification,
    'department_id'  => $departmentId,
    'file_type'      => $fileType,
    'status'         => $statusFilter,
], $currentUser);

$authorizedDocs        = $catalog['authorized'];
$lockedDocs            = $catalog['locked'];
$deptManagedRestricted = $catalog['dept_managed_restricted'];

include APP_ROOT . '/includes/header.php';
?>

<div class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Repository Search &amp; Filters</h2>
            <p class="card-subtitle">Results are dynamically gated according to your role, department, and explicit document ACL.</p>
        </div>
        <div class="btn-row">
            <?php if ($currentUser['role'] !== 'Auditor'): ?>
                <a href="<?= e(app_url('documents/upload.php')) ?>" class="btn btn-primary btn-sm">
                    <?= svg_icon('upload', 'icon-xs') ?> Upload Document
                </a>
            <?php endif; ?>
            <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">
                <?= svg_icon('check', 'icon-xs') ?> Integrity Checks
            </a>
        </div>
    </div>

    <form method="get" action="<?= e(app_url('documents/index.php')) ?>" class="filter-bar">
        <input type="hidden" name="tab" value="<?= e($tab) ?>">

        <div class="filter-field filter-field-lg">
            <label for="filter_q">Search Title, Code, Owner, or File</label>
            <input type="text" id="filter_q" name="q" class="form-control" value="<?= e($search) ?>" placeholder="e.g., Policy, DOC-2026-0001, .xlsx, .csv">
        </div>

        <div class="filter-field">
            <label for="filter_category">Category</label>
            <select id="filter_category" name="category" class="form-control">
                <option value="">All Categories</option>
                <?php foreach (CATEGORIES as $cat): ?>
                    <option value="<?= e($cat) ?>" <?= $category === $cat ? 'selected' : '' ?>><?= e($cat) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="filter_classification">Classification</label>
            <select id="filter_classification" name="classification" class="form-control">
                <option value="">All Tiers</option>
                <?php foreach (CLASSIFICATIONS as $cls): ?>
                    <option value="<?= e($cls) ?>" <?= $classification === $cls ? 'selected' : '' ?>><?= e($cls) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="filter_department">Department</label>
            <select id="filter_department" name="department_id" class="form-control">
                <option value="0">All Departments</option>
                <?php foreach ($departments as $dept): ?>
                    <option value="<?= e($dept['department_id']) ?>" <?= $departmentId === (int) $dept['department_id'] ? 'selected' : '' ?>>
                        <?= e($dept['department_code'] . ' — ' . $dept['department_name']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="filter_file_type">File Type</label>
            <select id="filter_file_type" name="file_type" class="form-control">
                <option value="">All File Types</option>
                <?php foreach (allowed_file_extensions() as $ext): ?>
                    <option value="<?= e($ext) ?>" <?= $fileType === $ext ? 'selected' : '' ?>>.<?= e(strtoupper($ext)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="filter-field">
            <label for="filter_status">Status</label>
            <select id="filter_status" name="status" class="form-control">
                <?php foreach ($allowedStatuses as $st): ?>
                    <option value="<?= e($st) ?>" <?= $statusFilter === $st ? 'selected' : '' ?>><?= e($st) ?></option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="btn-row">
            <button type="submit" class="btn btn-primary btn-sm"><?= svg_icon('search', 'icon-xs') ?> Apply</button>
            <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">Reset</a>
        </div>
    </form>

    <?php if ($currentUser['role'] !== 'System Administrator' && $currentUser['role'] !== 'Auditor'): ?>
    <nav class="tabs" aria-label="Catalog View Tabs">
        <?php
        $baseQuery = [
            'q'              => $search,
            'category'       => $category,
            'classification' => $classification,
            'department_id'  => $departmentId ?: '',
            'file_type'      => $fileType,
            'status'         => $statusFilter,
        ];
        ?>
        <a href="<?= e(app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['tab' => 'authorized'])))) ?>"
           class="tab-link <?= $tab === 'authorized' ? 'is-active' : '' ?>">
            Authorized Documents (<?= e(count($authorizedDocs)) ?>)
        </a>
        <a href="<?= e(app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['tab' => 'locked'])))) ?>"
           class="tab-link <?= $tab === 'locked' ? 'is-active' : '' ?>">
            <?= svg_icon('lock', 'icon-xs') ?> Clearance-Locked Records (<?= e(count($lockedDocs)) ?>)
        </a>
    </nav>
    <?php endif; ?>

    <?php if ($tab === 'authorized' || in_array($currentUser['role'], ['System Administrator', 'Auditor'], true)): ?>
        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Document</th>
                        <th>Department</th>
                        <th>Classification</th>
                        <th>Owner</th>
                        <th>Version</th>
                        <th>Size</th>
                        <th>Status</th>
                        <th>Integrity</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                <?php if (empty($authorizedDocs)): ?>
                    <tr><td colspan="9" class="empty-state">No authorized documents matched your filter criteria.</td></tr>
                <?php else: ?>
                    <?php foreach ($authorizedDocs as $doc): ?>
                        <tr class="<?= $doc['integrity_status'] === 'Compromised' ? 'row-compromised' : '' ?>">
                            <td>
                                <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="doc-title-link">
                                    <?= e($doc['title']) ?>
                                </a>
                                <span class="cell-sub mono"><?= e($doc['document_code']) ?> &middot; <?= e($doc['category']) ?> &middot; .<?= e(strtoupper($doc['file_extension'])) ?></span>
                            </td>
                            <td><span class="badge badge-dept"><?= e($doc['department_code']) ?></span></td>
                            <td><span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span></td>
                            <td class="text-sm"><?= e($doc['owner_name']) ?></td>
                            <td>
                                <a href="<?= e(app_url('documents/versions.php?id=' . $doc['document_id'])) ?>" class="mono text-sm">
                                    <?= e($doc['current_version_label']) ?>
                                </a>
                                <span class="cell-sub"><?= e($doc['version_count']) ?> rev</span>
                            </td>
                            <td class="mono text-xs"><?= e(format_bytes((int) $doc['file_size_bytes'])) ?></td>
                            <td><span class="badge <?= e(status_badge_class($doc['status'])) ?>"><?= e($doc['status']) ?></span></td>
                            <td>
                                <span class="badge <?= e(integrity_badge_class($doc['integrity_status'])) ?>">
                                    <?= e($doc['integrity_status'] === 'Compromised' ? 'TAMPERED' : $doc['integrity_status']) ?>
                                </span>
                            </td>
                            <td>
                                <div class="table-actions">
                                    <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">View</a>
                                    <?php if (can_download_document($pdo, $doc, $currentUser)): ?>
                                        <a href="<?= e(app_url('documents/download.php?doc_id=' . $doc['document_id'])) ?>" class="btn btn-primary btn-sm">Download</a>
                                    <?php endif; ?>
                                    <?php if (can_manage_permissions($doc, $currentUser) && $doc['classification'] === 'Restricted' && (int) $doc['is_soft_deleted'] === 0): ?>
                                        <a href="<?= e(app_url('documents/permissions.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">ACL</a>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <div class="callout callout-warning">
            <strong>Zero-Disclosure Protection:</strong>
            Sensitive titles and descriptions for records outside your clearance remain redacted. Only Document Code, Department, Category, and Classification lock indicators are displayed. Any direct URL attempt to access or download locked records is blocked (HTTP 403) and logged.
        </div>

        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Reference ID</th>
                        <th>Title (Redacted)</th>
                        <th>Department</th>
                        <th>Category</th>
                        <th>Classification</th>
                        <th>Access State</th>
                    </tr>
                </thead>
                <tbody>
                <?php if (empty($lockedDocs)): ?>
                    <tr><td colspan="6" class="empty-state">There are no locked records matching the current filter.</td></tr>
                <?php else: ?>
                    <?php foreach ($lockedDocs as $doc): ?>
                        <?php
                        $canManageThisAcl = ($currentUser['role'] === 'Department Manager'
                            && $doc['classification'] === 'Restricted'
                            && (int) $doc['department_id'] === (int) $currentUser['department_id']
                            && (int) $doc['is_soft_deleted'] === 0);
                        ?>
                        <tr class="row-locked">
                            <td class="mono"><?= e($doc['document_code']) ?></td>
                            <td>
                                <?= svg_icon('lock', 'icon-xs') ?>
                                <em>Protected Record — Clearance Required</em>
                            </td>
                            <td><span class="badge badge-neutral"><?= e($doc['department_code']) ?></span></td>
                            <td><?= e($doc['category']) ?></td>
                            <td><span class="badge <?= e(classification_badge_class($doc['classification'])) ?>"><?= e($doc['classification']) ?></span></td>
                            <td>
                                <?php if ($canManageThisAcl): ?>
                                    <a href="<?= e(app_url('documents/permissions.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">Manage ACL</a>
                                <?php else: ?>
                                    <span class="badge badge-neutral">Locked</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>

<?php if (!empty($deptManagedRestricted) && $tab === 'authorized'): ?>
<div class="card">
    <div class="card-header">
        <div>
            <h2 class="card-title">Department Restricted Records — Access Assignment</h2>
            <p class="card-subtitle">As Department Manager, you may assign explicit user permissions on Restricted records owned by your department.</p>
        </div>
    </div>
    <div class="table-wrap">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Document Code</th>
                    <th>Category</th>
                    <th>Classification</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($deptManagedRestricted as $doc): ?>
                <tr>
                    <td class="mono"><?= e($doc['document_code']) ?></td>
                    <td><?= e($doc['category']) ?></td>
                    <td><span class="badge badge-restricted">Restricted</span></td>
                    <td>
                        <a href="<?= e(app_url('documents/permissions.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">
                            Manage Permissions
                        </a>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>

<?php include APP_ROOT . '/includes/footer.php'; ?>
