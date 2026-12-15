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
$pageSubtitle = 'Search, filter, and access organizational records by clearance level.';
$activeNav = 'documents';

$search         = trim((string) ($_GET['q'] ?? ''));
$category       = (string) ($_GET['category'] ?? '');
$classification = (string) ($_GET['classification'] ?? '');
$departmentId   = isset($_GET['department_id']) && ctype_digit((string) $_GET['department_id']) ? (int) $_GET['department_id'] : 0;
$fileType       = strtolower(ltrim(trim((string) ($_GET['file_type'] ?? '')), '.'));
$statusFilter   = (string) ($_GET['status'] ?? 'Active');
$tab            = (string) ($_GET['tab'] ?? 'authorized');
$sort           = (string) ($_GET['sort'] ?? 'updated');
$dir            = strtolower((string) ($_GET['dir'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';
$perPage        = isset($_GET['per_page']) && in_array((int) $_GET['per_page'], [25, 50, 100], true) ? (int) $_GET['per_page'] : 25;
$page           = isset($_GET['page']) && ctype_digit((string) $_GET['page']) ? max(1, (int) $_GET['page']) : 1;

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
if (!in_array($sort, ['title', 'dept', 'classification', 'owner', 'size', 'status', 'integrity', 'updated'], true)) {
    $sort = 'updated';
}

$departments = fetch_departments($pdo);
$deptNamesById = [];
foreach ($departments as $d) {
    $deptNamesById[(int) $d['department_id']] = $d['department_code'] . ' — ' . $d['department_name'];
}

$catalog = fetch_vault_catalog($pdo, [
    'search'         => $search,
    'category'       => $category,
    'classification' => $classification,
    'department_id'  => $departmentId,
    'file_type'      => $fileType,
    'status'         => $statusFilter,
    'sort'           => $sort,
    'dir'            => $dir,
], $currentUser);

$authorizedDocs        = $catalog['authorized'];
$lockedDocs            = $catalog['locked'];
$deptManagedRestricted = $catalog['dept_managed_restricted'];

// Audited, rate-limited, CSRF-protected CSV / XLSX / PDF export for bulk-selected or filtered authorized documents
if ($_SERVER['REQUEST_METHOD'] === 'POST' && in_array(($_POST['action'] ?? ''), ['export_vault_csv', 'export_vault'], true)) {
    csrf_require_valid();
    $rate = rate_limit_check($pdo, 'export:' . (int) $currentUser['user_id'], 10, 60);
    if (!$rate['allowed']) {
        flash_set('error', 'Export rate limit reached. Please wait a moment before exporting again.');
        redirect_to('documents/index.php');
    }

    $exportFormat = normalize_export_format((string) ($_POST['export_format'] ?? 'csv'));

    $selectedIds = array_map('intval', (array) ($_POST['doc_ids'] ?? []));
    $exportRows = $authorizedDocs;
    if (!empty($selectedIds)) {
        $exportRows = array_values(array_filter(
            $authorizedDocs,
            static fn(array $d): bool => in_array((int) $d['document_id'], $selectedIds, true)
        ));
    }

    audit_log(
        $pdo,
        'REPORT_EXPORTED',
        sprintf('Exported Document Vault catalog %s (%d records).', strtoupper($exportFormat), count($exportRows)),
        'INFO',
        null,
        null,
        (string) $currentUser['username']
    );

    $exportData = [];
    foreach ($exportRows as $r) {
        $effStatus = $r['integrity_status'] === 'Compromised' ? 'Quarantined' : $r['status'];
        $exportData[] = [
            $r['document_code'],
            $r['title'],
            $r['department_code'],
            $r['classification'],
            $r['owner_name'],
            $r['current_version_label'] . ' - ' . $r['version_count'] . ' rev',
            format_bytes((int) $r['file_size_bytes']),
            $effStatus,
            $r['integrity_status'],
            format_datetime($r['updated_at'] ?? null),
        ];
    }

    stream_tabular_export(
        $exportFormat,
        'securedocs_vault_' . date('Ymd_His'),
        'SecureDocs — Document Vault Catalog',
        sprintf('Exported by: %s (%s) | Records: %d', $currentUser['full_name'], $currentUser['role'], count($exportData)),
        ['Document Code', 'Title', 'Department', 'Classification', 'Owner', 'Version', 'Size', 'Status', 'Integrity', 'Updated'],
        $exportData,
        [1.1, 2.2, 0.9, 1.0, 1.3, 0.9, 0.7, 0.9, 0.9, 1.3]
    );
}

$totalAuth = count($authorizedDocs);
$verifiedCount = 0;
$compromisedCount = 0;
$totalVaultBytes = 0;
foreach ($authorizedDocs as $authDoc) {
    $totalVaultBytes += (int) ($authDoc['file_size_bytes'] ?? 0);
    if (($authDoc['integrity_status'] ?? '') === 'Compromised') {
        $compromisedCount++;
    } elseif (($authDoc['integrity_status'] ?? '') === 'Verified') {
        $verifiedCount++;
    }
}
$lockedCount = count($lockedDocs);
$totalPages = max(1, (int) ceil($totalAuth / $perPage));
if ($page > $totalPages) {
    $page = $totalPages;
}
$offset = ($page - 1) * $perPage;
$pagedAuthorized = array_slice($authorizedDocs, $offset, $perPage);

$baseQuery = [
    'q'              => $search,
    'category'       => $category,
    'classification' => $classification,
    'department_id'  => $departmentId ?: '',
    'file_type'      => $fileType,
    'status'         => $statusFilter,
    'tab'            => $tab,
    'sort'           => $sort,
    'dir'            => $dir,
    'per_page'       => $perPage,
];

$sortLink = static function (string $col) use ($baseQuery, $sort, $dir): string {
    $nextDir = ($sort === $col && $dir === 'asc') ? 'desc' : 'asc';
    return app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['sort' => $col, 'dir' => $nextDir, 'page' => 1])));
};
$sortArrow = static function (string $col) use ($sort, $dir): string {
    if ($sort !== $col) {
        return '';
    }
    return $dir === 'asc' ? ' ▲' : ' ▼';
};

// Active filter chips
$activeChips = [];
if ($search !== '') {
    $activeChips[] = ['label' => 'Search: "' . $search . '"', 'url' => app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['q' => '', 'page' => 1])))];
}
if ($category !== '') {
    $activeChips[] = ['label' => 'Category: ' . $category, 'url' => app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['category' => '', 'page' => 1])))];
}
if ($classification !== '') {
    $activeChips[] = ['label' => 'Classification: ' . $classification, 'url' => app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['classification' => '', 'page' => 1])))];
}
if ($departmentId > 0 && isset($deptNamesById[$departmentId])) {
    $activeChips[] = ['label' => 'Department: ' . $deptNamesById[$departmentId], 'url' => app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['department_id' => 0, 'page' => 1])))];
}
if ($fileType !== '') {
    $activeChips[] = ['label' => 'Type: .' . strtoupper($fileType), 'url' => app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['file_type' => '', 'page' => 1])))];
}
if ($statusFilter !== 'Active') {
    $activeChips[] = ['label' => 'Status: ' . $statusFilter, 'url' => app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['status' => 'Active', 'page' => 1])))];
}

$canBatchVerify = in_array($currentUser['role'], ['System Administrator', 'Document Officer', 'Department Manager'], true);
$pageStyles = ['assets/css/pages/vault.css'];

include APP_ROOT . '/includes/header.php';
?>

<section class="vault-stats" aria-label="Document Vault Summary">
    <div class="vault-stat-card">
        <div class="vault-stat-icon vault-stat-icon--primary"><?= svg_icon('file', 'icon-sm') ?></div>
        <div class="vault-stat-body">
            <span class="vault-stat-label">Authorized Records</span>
            <strong class="vault-stat-value"><?= e($totalAuth) ?></strong>
        </div>
    </div>
    <div class="vault-stat-card">
        <div class="vault-stat-icon vault-stat-icon--success"><?= svg_icon('check', 'icon-sm') ?></div>
        <div class="vault-stat-body">
            <span class="vault-stat-label">Verified Integrity</span>
            <strong class="vault-stat-value"><?= e($verifiedCount) ?></strong>
        </div>
    </div>
    <div class="vault-stat-card <?= $compromisedCount > 0 ? 'is-alert' : '' ?>">
        <div class="vault-stat-icon <?= $compromisedCount > 0 ? 'vault-stat-icon--danger' : 'vault-stat-icon--neutral' ?>"><?= svg_icon('alert', 'icon-sm') ?></div>
        <div class="vault-stat-body">
            <span class="vault-stat-label">Quarantined</span>
            <strong class="vault-stat-value"><?= e($compromisedCount) ?></strong>
        </div>
    </div>
    <div class="vault-stat-card">
        <div class="vault-stat-icon vault-stat-icon--neutral"><?= svg_icon($currentUser['role'] === 'System Administrator' || $currentUser['role'] === 'Auditor' ? 'archive' : 'lock', 'icon-sm') ?></div>
        <div class="vault-stat-body">
            <?php if ($currentUser['role'] === 'System Administrator' || $currentUser['role'] === 'Auditor'): ?>
                <span class="vault-stat-label">Catalog Footprint</span>
                <strong class="vault-stat-value"><?= e(format_bytes($totalVaultBytes)) ?></strong>
            <?php else: ?>
                <span class="vault-stat-label">Clearance-Locked</span>
                <strong class="vault-stat-value"><?= e($lockedCount) ?></strong>
            <?php endif; ?>
        </div>
    </div>
</section>

<div class="card card-brand-top vault-card">
    <div class="card-header vault-card-header">
        <div>
            <h2 class="card-title">Repository Search &amp; Filters</h2>
            <p class="card-subtitle">All downloads are cryptographically verified and logged to the immutable audit trail.</p>
        </div>
        <div class="btn-row">
            <a href="<?= e(app_url('documents/verify_integrity.php')) ?>" class="btn btn-secondary btn-sm">
                <?= svg_icon('check', 'icon-xs') ?> Integrity Checks
            </a>
        </div>
    </div>

    <form method="get" action="<?= e(app_url('documents/index.php')) ?>" class="filter-bar vault-filter-bar" id="vaultFilterForm">
        <input type="hidden" name="tab" value="<?= e($tab) ?>">
        <input type="hidden" name="sort" value="<?= e($sort) ?>">
        <input type="hidden" name="dir" value="<?= e($dir) ?>">
        <input type="hidden" name="per_page" value="<?= e($perPage) ?>">

        <div class="vault-filter-search-row">
            <div class="filter-field vault-search-field">
                <label for="filter_q">Search Title, Code, Owner, or File</label>
                <div class="vault-search-input-wrap">
                    <?= svg_icon('search', 'icon-xs') ?>
                    <input type="text" id="filter_q" name="q" class="form-control" value="<?= e($search) ?>"
                           placeholder="Search by document title, code (e.g. DOC-2026-0001), owner, or extension..." data-debounced-search>
                </div>
            </div>

            <div class="btn-row vault-filter-actions">
                <button type="submit" class="btn btn-primary btn-sm"><?= svg_icon('search', 'icon-xs') ?> Apply</button>
                <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">Reset</a>
                <button type="button" class="btn btn-secondary btn-sm" id="saveVaultFilterBtn" data-save-filter-key="securedocs_vault_saved_filters">
                    Save Filter
                </button>
            </div>
        </div>

        <div class="vault-filter-grid">
            <div class="filter-field">
                <label for="filter_category">Category</label>
                <select id="filter_category" name="category" class="form-control" data-auto-submit>
                    <option value="">All Categories</option>
                    <?php foreach (CATEGORIES as $cat): ?>
                        <option value="<?= e($cat) ?>" <?= $category === $cat ? 'selected' : '' ?>><?= e($cat) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="filter-field">
                <label for="filter_classification">Classification</label>
                <select id="filter_classification" name="classification" class="form-control" data-auto-submit>
                    <option value="">All Tiers</option>
                    <?php foreach (CLASSIFICATIONS as $cls): ?>
                        <option value="<?= e($cls) ?>" <?= $classification === $cls ? 'selected' : '' ?>><?= e($cls) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="filter-field">
                <label for="filter_department">Department</label>
                <select id="filter_department" name="department_id" class="form-control" data-auto-submit>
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
                <select id="filter_file_type" name="file_type" class="form-control" data-auto-submit>
                    <option value="">All File Types</option>
                    <?php foreach (allowed_file_extensions() as $ext): ?>
                        <option value="<?= e($ext) ?>" <?= $fileType === $ext ? 'selected' : '' ?>>.<?= e(strtoupper($ext)) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="filter-field">
                <label for="filter_status">Status</label>
                <select id="filter_status" name="status" class="form-control" data-auto-submit>
                    <?php foreach ($allowedStatuses as $st): ?>
                        <option value="<?= e($st) ?>" <?= $statusFilter === $st ? 'selected' : '' ?>><?= e($st) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>
    </form>

    <div id="savedFiltersBar" class="filter-chips is-hidden" aria-label="Saved Filters"></div>

    <?php if (!empty($activeChips)): ?>
        <div class="filter-chips" aria-label="Active Filters" aria-live="polite">
            <span class="text-xs text-muted">Active filters:</span>
            <?php foreach ($activeChips as $chip): ?>
                <span class="filter-chip">
                    <span><?= e($chip['label']) ?></span>
                    <a href="<?= e($chip['url']) ?>" class="filter-chip-remove" aria-label="Remove <?= e($chip['label']) ?>">&times;</a>
                </span>
            <?php endforeach; ?>
            <a href="<?= e(app_url('documents/index.php')) ?>" class="text-xs">Clear all</a>
        </div>
    <?php endif; ?>

    <?php if ($currentUser['role'] !== 'System Administrator' && $currentUser['role'] !== 'Auditor'): ?>
    <nav class="tabs" aria-label="Catalog View Tabs">
        <a href="<?= e(app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['tab' => 'authorized', 'page' => 1])))) ?>"
           class="tab-link <?= $tab === 'authorized' ? 'is-active' : '' ?>">
            Authorized Documents (<?= e($totalAuth) ?>)
        </a>
        <a href="<?= e(app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['tab' => 'locked', 'page' => 1])))) ?>"
           class="tab-link <?= $tab === 'locked' ? 'is-active' : '' ?>">
            <?= svg_icon('lock', 'icon-xs') ?> Clearance-Locked Records (<?= e(count($lockedDocs)) ?>)
        </a>
    </nav>
    <?php endif; ?>

    <?php if ($tab === 'authorized' || in_array($currentUser['role'], ['System Administrator', 'Auditor'], true)): ?>
        <div class="table-toolbar vault-toolbar">
            <div class="vault-result-summary text-xs text-muted" aria-live="polite">
                <?php if ($totalAuth > 0): ?>
                    Showing <strong class="mono"><?= e($offset + 1) ?>–<?= e(min($offset + $perPage, $totalAuth)) ?></strong> of <strong class="mono"><?= e($totalAuth) ?></strong> authorized documents
                <?php else: ?>
                    <strong>0</strong> documents found
                <?php endif; ?>
            </div>
            <div class="vault-toolbar-controls">
                <form method="get" action="<?= e(app_url('documents/index.php')) ?>" class="vault-rows-form">
                    <?php foreach ($baseQuery as $k => $v): if ($k === 'per_page' || $k === 'page') continue; ?>
                        <input type="hidden" name="<?= e($k) ?>" value="<?= e($v) ?>">
                    <?php endforeach; ?>
                    <label for="vault_per_page" class="text-xs text-muted">Rows per page</label>
                    <select id="vault_per_page" name="per_page" class="form-select form-select-sm" data-auto-submit>
                        <?php foreach ([25, 50, 100] as $pp): ?>
                            <option value="<?= e($pp) ?>" <?= $perPage === $pp ? 'selected' : '' ?>><?= e($pp) ?></option>
                        <?php endforeach; ?>
                    </select>
                </form>
            </div>
        </div>

        <form method="post" action="<?= e(app_url('documents/index.php?' . http_build_query($baseQuery))) ?>" id="vaultBulkForm">
            <?= csrf_field() ?>
            <div class="callout is-hidden" data-bulk-bar>
                <div class="btn-row" style="justify-content:space-between;width:100%;">
                    <span><strong>Bulk Actions</strong> — apply to selected documents</span>
                    <div class="btn-row">
                        <?php if ($canBatchVerify): ?>
                            <button type="submit"
                                    formaction="<?= e(app_url('documents/verify_integrity.php')) ?>"
                                    name="action"
                                    value="verify_selected"
                                    class="btn btn-secondary btn-sm">
                                <?= svg_icon('check', 'icon-xs') ?> Verify Integrity
                            </button>
                        <?php endif; ?>
                        <div class="btn-row" style="gap:6px;flex-wrap:nowrap;">
                            <select name="export_format" class="form-control" aria-label="Export format" style="width:auto;min-width:110px;height:32px;padding:4px 8px;font-size:12px;">
                                <option value="csv">CSV (.csv)</option>
                                <option value="xlsx">Excel (.xlsx)</option>
                                <option value="pdf">PDF (.pdf)</option>
                            </select>
                            <button type="submit" name="action" value="export_vault" class="btn btn-secondary btn-sm">
                                <?= svg_icon('download', 'icon-xs') ?> Export List
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            <div class="table-wrap table-wrap--sticky-first">
                <table class="data-table data-table--responsive data-table--sticky">
                    <thead>
                        <tr>
                            <th scope="col" class="col-check">
                                <input type="checkbox" id="vaultSelectAll" data-select-all=".vault-doc-cb" aria-label="Select all visible documents">
                            </th>
                            <th scope="col"><a href="<?= e($sortLink('title')) ?>" class="sort-btn <?= $sort === 'title' ? 'is-sorted' : '' ?>">Document<?= e($sortArrow('title')) ?></a></th>
                            <th scope="col"><a href="<?= e($sortLink('dept')) ?>" class="sort-btn <?= $sort === 'dept' ? 'is-sorted' : '' ?>">Department<?= e($sortArrow('dept')) ?></a></th>
                            <th scope="col"><a href="<?= e($sortLink('classification')) ?>" class="sort-btn <?= $sort === 'classification' ? 'is-sorted' : '' ?>">Classification<?= e($sortArrow('classification')) ?></a></th>
                            <th scope="col"><a href="<?= e($sortLink('owner')) ?>" class="sort-btn <?= $sort === 'owner' ? 'is-sorted' : '' ?>">Owner<?= e($sortArrow('owner')) ?></a></th>
                            <th scope="col">Version</th>
                            <th scope="col"><a href="<?= e($sortLink('size')) ?>" class="sort-btn <?= $sort === 'size' ? 'is-sorted' : '' ?>">Size<?= e($sortArrow('size')) ?></a></th>
                            <th scope="col"><a href="<?= e($sortLink('status')) ?>" class="sort-btn <?= $sort === 'status' ? 'is-sorted' : '' ?>">Status<?= e($sortArrow('status')) ?></a></th>
                            <th scope="col"><a href="<?= e($sortLink('integrity')) ?>" class="sort-btn <?= $sort === 'integrity' ? 'is-sorted' : '' ?>">Integrity<?= e($sortArrow('integrity')) ?></a></th>
                            <th scope="col" class="col-actions-fixed">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($pagedAuthorized)): ?>
                        <tr>
                            <td colspan="10" class="empty-cell">
                                <div class="empty-panel empty-panel--vault">
                                    <div class="empty-panel-icon" aria-hidden="true">
                                        <?= svg_icon('search', 'icon-md') ?>
                                    </div>
                                    <h3 class="empty-panel-title">No authorized documents matched your filter criteria</h3>
                                    <p class="empty-panel-desc">Try clearing active filters, broadening your search terms, or uploading a new record to the vault.</p>
                                    <div class="btn-row">
                                        <a href="<?= e(app_url('documents/index.php')) ?>" class="btn btn-secondary btn-sm">Reset Filters</a>
                                        <?php if ($currentUser['role'] !== 'Auditor'): ?>
                                            <a href="<?= e(app_url('documents/upload.php')) ?>" class="btn btn-primary btn-sm">
                                                <?= svg_icon('upload', 'icon-xs') ?> Upload Document
                                            </a>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($pagedAuthorized as $doc): ?>
                            <?php
                            $isCompromised = $doc['integrity_status'] === 'Compromised';
                            $canDownload = can_download_document($pdo, $doc, $currentUser);
                            $canManageAcl = can_manage_permissions($doc, $currentUser) && $doc['classification'] === 'Restricted' && (int) $doc['is_soft_deleted'] === 0;
                            $isRestricted = $doc['classification'] === 'Restricted';
                            ?>
                            <tr class="<?= $isCompromised ? 'row-compromised' : '' ?>">
                                <td class="col-check" data-label="Select">
                                    <input type="checkbox"
                                           class="vault-doc-cb"
                                           name="doc_ids[]"
                                           value="<?= e($doc['document_id']) ?>"
                                           aria-label="Select <?= e($doc['document_code']) ?>">
                                </td>
                                <td data-label="Document">
                                    <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="doc-title-link">
                                        <?= e($doc['title']) ?>
                                    </a>
                                    <span class="cell-sub">
                                        <span class="doc-code-nowrap"><?= e($doc['document_code']) ?></span>
                                        &middot; <?= e($doc['category']) ?>
                                        &middot; .<?= e(strtoupper($doc['file_extension'])) ?>
                                    </span>
                                </td>
                                <td data-label="Department"><?= render_badge('dept', (string) $doc['department_code']) ?></td>
                                <td data-label="Classification"><?= render_badge('classification', (string) $doc['classification']) ?></td>
                                <td data-label="Owner" class="text-sm"><?= e($doc['owner_name']) ?></td>
                                <td data-label="Version">
                                    <a href="<?= e(app_url('documents/versions.php?id=' . $doc['document_id'])) ?>" class="ts-mono text-sm">
                                        <?= e($doc['current_version_label']) ?> - <?= e($doc['version_count']) ?> rev
                                    </a>
                                </td>
                                <td data-label="Size" class="ts-mono text-xs"><?= e(format_bytes((int) $doc['file_size_bytes'])) ?></td>
                                <td data-label="Status">
                                    <?= $isCompromised ? render_badge('status', 'Quarantined') : render_badge('status', (string) $doc['status']) ?>
                                </td>
                                <td data-label="Integrity">
                                    <?= render_badge('integrity', (string) $doc['integrity_status'], $isCompromised ? 'TAMPERED' : (string) $doc['integrity_status']) ?>
                                </td>
                                <td data-label="Actions" class="col-actions-fixed">
                                    <div class="table-actions" style="justify-content:flex-end;">
                                        <a href="<?= e(app_url('documents/view.php?id=' . $doc['document_id'])) ?>" class="btn btn-primary btn-sm">View</a>

                                        <?php if ($isCompromised): ?>
                                            <button type="button"
                                                    class="btn btn-secondary btn-sm btn-icon"
                                                    disabled
                                                    title="Download blocked: integrity verification failed (Quarantined)"
                                                    aria-label="Download disabled for quarantined document <?= e($doc['document_code']) ?>">
                                                <?= svg_icon('download', 'icon-xs') ?>
                                            </button>
                                        <?php elseif ($canDownload): ?>
                                            <a href="<?= e(app_url('documents/download.php?doc_id=' . $doc['document_id'])) ?>"
                                               class="btn btn-secondary btn-sm btn-icon"
                                               title="Download (logged to audit trail)"
                                               aria-label="Download <?= e($doc['document_code']) ?>"
                                               <?= $isRestricted ? 'data-confirm-link="This document is classified as Restricted. Your download will be logged to the immutable audit trail. Proceed?"' : '' ?>>
                                                <?= svg_icon('download', 'icon-xs') ?>
                                            </a>
                                        <?php else: ?>
                                            <span class="action-spacer" aria-hidden="true"></span>
                                        <?php endif; ?>

                                        <?php if ($canManageAcl): ?>
                                            <a href="<?= e(app_url('documents/permissions.php?id=' . $doc['document_id'])) ?>"
                                               class="btn btn-secondary btn-sm btn-icon"
                                               title="Manage ACL permissions"
                                               aria-label="Manage ACL for <?= e($doc['document_code']) ?>">
                                                <?= svg_icon('key', 'icon-xs') ?>
                                            </a>
                                        <?php else: ?>
                                            <span class="action-spacer" aria-hidden="true"></span>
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

        <?php if ($totalPages > 1): ?>
            <div class="table-footer">
                <span class="table-meta">Page <?= e($page) ?> of <?= e($totalPages) ?></span>
                <div class="pagination-controls">
                    <?php if ($page > 1): ?>
                        <a href="<?= e(app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['page' => $page - 1])))) ?>" class="btn btn-secondary btn-sm">Previous</a>
                    <?php endif; ?>
                    <?php if ($page < $totalPages): ?>
                        <a href="<?= e(app_url('documents/index.php?' . http_build_query(array_merge($baseQuery, ['page' => $page + 1])))) ?>" class="btn btn-secondary btn-sm">Next</a>
                    <?php endif; ?>
                </div>
            </div>
        <?php endif; ?>
    <?php else: ?>
        <div class="callout callout-warning">
            <strong>Zero-Disclosure Protection:</strong>
            Sensitive titles and descriptions for records outside your clearance remain redacted. Only Document Code, Department, Category, and Classification lock indicators are displayed. Any direct URL attempt to access or download locked records is blocked (HTTP 403) and logged.
        </div>

        <div class="table-wrap table-wrap--sticky-first">
            <table class="data-table data-table--responsive">
                <thead>
                    <tr>
                        <th scope="col">Reference ID</th>
                        <th scope="col">Title (Redacted)</th>
                        <th scope="col">Department</th>
                        <th scope="col">Category</th>
                        <th scope="col">Classification</th>
                        <th scope="col">Access State</th>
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
                            <td data-label="Reference ID" class="doc-code-nowrap"><?= e($doc['document_code']) ?></td>
                            <td data-label="Title">
                                <?= svg_icon('lock', 'icon-xs') ?>
                                <em>Protected Record — Clearance Required</em>
                            </td>
                            <td data-label="Department"><?= render_badge('dept', (string) $doc['department_code']) ?></td>
                            <td data-label="Category"><?= e($doc['category']) ?></td>
                            <td data-label="Classification"><?= render_badge('classification', (string) $doc['classification']) ?></td>
                            <td data-label="Access State">
                                <?php if ($canManageThisAcl): ?>
                                    <a href="<?= e(app_url('documents/permissions.php?id=' . $doc['document_id'])) ?>" class="btn btn-secondary btn-sm">Manage ACL</a>
                                <?php else: ?>
                                    <?= render_badge('status', 'Locked') ?>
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
        <table class="data-table data-table--responsive">
            <thead>
                <tr>
                    <th scope="col">Document Code</th>
                    <th scope="col">Category</th>
                    <th scope="col">Classification</th>
                    <th scope="col">Action</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($deptManagedRestricted as $doc): ?>
                <tr>
                    <td data-label="Document Code" class="doc-code-nowrap"><?= e($doc['document_code']) ?></td>
                    <td data-label="Category"><?= e($doc['category']) ?></td>
                    <td data-label="Classification"><?= render_badge('classification', 'Restricted') ?></td>
                    <td data-label="Action">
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
