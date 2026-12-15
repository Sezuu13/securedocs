<?php
/**
 * SecureDocs - Document Repository, Versioning, Lifecycle & ACL Service
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Fetches all departments ordered alphabetically.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_departments(PDO $pdo): array
{
    return $pdo->query('SELECT department_id, department_code, department_name FROM departments ORDER BY department_name')->fetchAll();
}

/**
 * Fetches users eligible for ownership or permission assignment.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_assignable_users(PDO $pdo, bool $activeOnly = true): array
{
    $sql = $activeOnly
        ? 'SELECT u.user_id, u.full_name, u.username, u.role, u.department_id, d.department_code
           FROM users u
           INNER JOIN departments d ON d.department_id = u.department_id
           WHERE u.account_status = "Active"
           ORDER BY u.full_name'
        : 'SELECT u.user_id, u.full_name, u.username, u.role, u.department_id, d.department_code
           FROM users u
           INNER JOIN departments d ON d.department_id = u.department_id
           WHERE u.account_status != "Inactive"
           ORDER BY u.full_name';
    return $pdo->query($sql)->fetchAll();
}

/**
 * Fetches a document joined with department metadata.
 *
 * @return array<string, mixed>|null
 */
function fetch_document_with_department(PDO $pdo, int $docId): ?array
{
    $stmt = $pdo->prepare(
        'SELECT d.*, dept.department_code, dept.department_name
         FROM documents d
         INNER JOIN departments dept ON dept.department_id = d.department_id
         WHERE d.document_id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $docId]);
    $row = $stmt->fetch();
    return $row ?: null;
}

/**
 * Fetches full document details including owner, uploader, and verifier names.
 *
 * @return array<string, mixed>|null
 */
function fetch_document_detail(PDO $pdo, int $docId): ?array
{
    $stmt = $pdo->prepare(
        'SELECT d.*, dept.department_code, dept.department_name,
                owner.full_name AS owner_name, owner.username AS owner_username,
                uploader.full_name AS uploader_name,
                verifier.full_name AS verifier_name
         FROM documents d
         INNER JOIN departments dept ON dept.department_id = d.department_id
         INNER JOIN users owner ON owner.user_id = d.owner_user_id
         INNER JOIN users uploader ON uploader.user_id = d.uploaded_by
         LEFT JOIN users verifier ON verifier.user_id = d.last_verified_by
         WHERE d.document_id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $docId]);
    $row = $stmt->fetch();
    return $row ?: null;
}

/**
 * Fetches all preserved version rows for a document, newest first.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_document_versions(PDO $pdo, int $docId): array
{
    $stmt = $pdo->prepare(
        'SELECT dv.*, u.full_name AS uploader_name, u.username AS uploader_username
         FROM document_versions dv
         INNER JOIN users u ON u.user_id = dv.uploaded_by
         WHERE dv.document_id = :id
         ORDER BY dv.version_major DESC, dv.version_minor DESC, dv.version_id DESC'
    );
    $stmt->execute([':id' => $docId]);
    return $stmt->fetchAll();
}

/**
 * Fetches explicit per-user ACL grants for a document.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_document_permissions(PDO $pdo, int $docId): array
{
    $stmt = $pdo->prepare(
        'SELECT dp.*, u.full_name, u.username, u.role, d.department_code,
                g.full_name AS granted_by_name
         FROM document_permissions dp
         INNER JOIN users u ON u.user_id = dp.user_id
         INNER JOIN departments d ON d.department_id = u.department_id
         INNER JOIN users g ON g.user_id = dp.granted_by
         WHERE dp.document_id = :doc_id
         ORDER BY dp.created_at DESC'
    );
    $stmt->execute([':doc_id' => $docId]);
    return $stmt->fetchAll();
}

/**
 * Fetches recent audit events targeting a single document.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_document_audit_trail(PDO $pdo, int $docId, int $limit = 12): array
{
    $stmt = $pdo->prepare(
        'SELECT username_snapshot, action_type, description, severity, ip_address, created_at
         FROM audit_logs
         WHERE target_document_id = :id
         ORDER BY log_id DESC
         LIMIT :lim'
    );
    $stmt->bindValue(':id', $docId, PDO::PARAM_INT);
    $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
    $stmt->execute();
    return $stmt->fetchAll();
}

/**
 * Queries and partitions Document Vault catalog rows according to clearance.
 *
 * @param array{
 *     search: string,
 *     category: string,
 *     classification: string,
 *     department_id: int,
 *     file_type: string,
 *     status: string
 * } $filters
 * @param array<string, mixed> $user
 * @return array{authorized: array<int, array<string, mixed>>, locked: array<int, array<string, mixed>>, dept_managed_restricted: array<int, array<string, mixed>>}
 */
function fetch_vault_catalog(PDO $pdo, array $filters, array $user): array
{
    $where = [];
    $params = [];

    if (!in_array($user['role'], ['System Administrator', 'Auditor'], true)) {
        $where[] = 'd.is_soft_deleted = 0';
    }
    if ($filters['status'] !== 'All') {
        $where[] = 'd.status = :status';
        $params[':status'] = $filters['status'];
    }
    if ($filters['category'] !== '') {
        $where[] = 'd.category = :category';
        $params[':category'] = $filters['category'];
    }
    if ($filters['classification'] !== '') {
        $where[] = 'd.classification = :classification';
        $params[':classification'] = $filters['classification'];
    }
    if ($filters['department_id'] > 0) {
        $where[] = 'd.department_id = :dept_id';
        $params[':dept_id'] = $filters['department_id'];
    }
    if ($filters['file_type'] !== '') {
        $where[] = 'd.file_extension = :file_type';
        $params[':file_type'] = $filters['file_type'];
    }
    if ($filters['search'] !== '') {
        $where[] = '(d.title LIKE :q OR d.document_code LIKE :q2 OR owner.full_name LIKE :q3 OR d.original_filename LIKE :q4 OR d.file_extension LIKE :q5)';
        $like = '%' . $filters['search'] . '%';
        $params[':q']  = $like;
        $params[':q2'] = $like;
        $params[':q3'] = $like;
        $params[':q4'] = $like;
        $params[':q5'] = $like;
    }

    $sql = 'SELECT d.*, dept.department_code, dept.department_name,
                   owner.full_name AS owner_name, uploader.full_name AS uploader_name,
                   (SELECT COUNT(*) FROM document_versions dv WHERE dv.document_id = d.document_id) AS version_count
            FROM documents d
            INNER JOIN departments dept ON dept.department_id = d.department_id
            INNER JOIN users owner ON owner.user_id = d.owner_user_id
            INNER JOIN users uploader ON uploader.user_id = d.uploaded_by';

    $sortMap = [
        'title'          => 'd.title',
        'dept'           => 'dept.department_code',
        'classification' => 'd.classification',
        'owner'          => 'owner.full_name',
        'size'           => 'd.file_size_bytes',
        'status'         => 'd.status',
        'integrity'      => 'd.integrity_status',
        'updated'        => 'd.updated_at',
    ];
    $sortKey = (string) ($filters['sort'] ?? 'updated');
    $sortCol = $sortMap[$sortKey] ?? 'd.updated_at';
    $sortDir = strtoupper((string) ($filters['dir'] ?? 'DESC')) === 'ASC' ? 'ASC' : 'DESC';

    if (!empty($where)) {
        $sql .= ' WHERE ' . implode(' AND ', $where);
    }
    $sql .= " ORDER BY {$sortCol} {$sortDir}, d.document_id DESC";

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $allMatching = $stmt->fetchAll();

    $authorizedDocs = [];
    $lockedDocs = [];
    $deptManagedRestricted = [];

    foreach ($allMatching as $doc) {
        if (can_view_document($pdo, $doc, $user)) {
            $authorizedDocs[] = $doc;
        } else {
            // Zero-disclosure protection: exclude locked records when filtering by search text or file type
            if ($filters['search'] === '' && $filters['file_type'] === '') {
                $lockedDocs[] = $doc;
            }
            if ($user['role'] === 'Department Manager'
                && $doc['classification'] === 'Restricted'
                && (int) $doc['department_id'] === (int) $user['department_id']
                && (int) $doc['is_soft_deleted'] === 0
            ) {
                $deptManagedRestricted[] = $doc;
            }
        }
    }

    return [
        'authorized'              => $authorizedDocs,
        'locked'                  => $lockedDocs,
        'dept_managed_restricted' => $deptManagedRestricted,
    ];
}

/**
 * Persists a newly uploaded document, its v1.0 version record, and Restricted creator ACL atomically.
 *
 * @param array<string, mixed> $form
 * @param array<string, mixed> $uploadResult
 * @param array<string, mixed> $currentUser
 * @return array{ok: bool, document_id?: int, document_code?: string, error?: string}
 */
function create_document_record(PDO $pdo, array $form, array $uploadResult, array $currentUser): array
{
    $storedPath = STORAGE_PATH . DIRECTORY_SEPARATOR . $uploadResult['stored_filename'];
    try {
        $pdo->beginTransaction();

        $docCode = generate_document_code($pdo);
        $retMap = [
            'Public'       => ['RET-PUB-3Y', 3, 365, 0],
            'Internal'     => ['RET-INT-5Y', 5, 180, 0],
            'Confidential' => ['RET-CONF-7Y', 7, 90, 0],
            'Restricted'   => ['RET-REST-10Y', 10, 60, 1],
        ];
        [$retCode, $retYears, $reviewDays, $legalHold] = $retMap[$form['classification']] ?? ['RET-INT-5Y', 5, 180, 0];
        $retUntil = date('Y-m-d', strtotime('+' . $retYears . ' years'));
        $reviewDue = date('Y-m-d H:i:s', strtotime('+' . $reviewDays . ' days'));

        $insertDoc = $pdo->prepare(
            'INSERT INTO documents (
                document_code, title, description, category, department_id,
                owner_user_id, uploaded_by, classification, status, integrity_status,
                last_verified_at, last_verified_by, current_version_label,
                original_filename, stored_filename, mime_type, file_extension,
                file_size_bytes, file_hash, retention_policy_code, retention_until,
                review_due_at, last_reviewed_at, legal_hold, is_soft_deleted
            ) VALUES (
                :code, :title, :description, :category, :dept_id,
                :owner_id, :uploaded_by, :classification, "Active", "Verified",
                NOW(), :verified_by, "v1.0",
                :orig_name, :stored_name, :mime_type, :ext,
                :size_bytes, :file_hash, :ret_code, :ret_until,
                :review_due, NOW(), :legal_hold, 0
            )'
        );
        $insertDoc->execute([
            ':code'           => $docCode,
            ':title'          => $form['title'],
            ':description'    => $form['description'],
            ':category'       => $form['category'],
            ':dept_id'        => $form['department_id'],
            ':owner_id'       => $form['owner_user_id'],
            ':uploaded_by'    => (int) $currentUser['user_id'],
            ':classification' => $form['classification'],
            ':verified_by'    => (int) $currentUser['user_id'],
            ':orig_name'      => $uploadResult['original_filename'],
            ':stored_name'    => $uploadResult['stored_filename'],
            ':mime_type'      => $uploadResult['mime_type'],
            ':ext'            => $uploadResult['file_extension'],
            ':size_bytes'     => $uploadResult['file_size_bytes'],
            ':file_hash'      => $uploadResult['file_hash'],
            ':ret_code'       => $retCode,
            ':ret_until'      => $retUntil,
            ':review_due'     => $reviewDue,
            ':legal_hold'     => $legalHold,
        ]);
        $newDocId = (int) $pdo->lastInsertId();

        $insertVer = $pdo->prepare(
            'INSERT INTO document_versions (
                document_id, version_number, version_major, version_minor,
                original_filename, stored_filename, mime_type, file_extension,
                file_size_bytes, file_hash, change_summary, uploaded_by,
                is_latest, integrity_status, last_verified_at
            ) VALUES (
                :doc_id, "v1.0", 1, 0,
                :orig_name, :stored_name, :mime_type, :ext,
                :size_bytes, :file_hash, "Initial document upload.", :uploaded_by,
                1, "Verified", NOW()
            )'
        );
        $insertVer->execute([
            ':doc_id'      => $newDocId,
            ':orig_name'   => $uploadResult['original_filename'],
            ':stored_name' => $uploadResult['stored_filename'],
            ':mime_type'   => $uploadResult['mime_type'],
            ':ext'         => $uploadResult['file_extension'],
            ':size_bytes'  => $uploadResult['file_size_bytes'],
            ':file_hash'   => $uploadResult['file_hash'],
            ':uploaded_by' => (int) $currentUser['user_id'],
        ]);

        if (in_array($form['classification'], ['Confidential', 'Restricted'], true)) {
            $permStmt = $pdo->prepare(
                'INSERT IGNORE INTO document_permissions (
                    document_id, user_id, can_view, can_download, granted_by, notes
                ) VALUES (:doc_id, :uid, 1, 1, :granted_by, :notes)'
            );
            $permStmt->execute([
                ':doc_id'     => $newDocId,
                ':uid'        => (int) $currentUser['user_id'],
                ':granted_by' => (int) $currentUser['user_id'],
                ':notes'      => sprintf('Auto-assigned creator clearance on %s upload.', $form['classification']),
            ]);
            if ($form['owner_user_id'] !== (int) $currentUser['user_id']) {
                $permStmt->execute([
                    ':doc_id'     => $newDocId,
                    ':uid'        => $form['owner_user_id'],
                    ':granted_by' => (int) $currentUser['user_id'],
                    ':notes'      => sprintf('Auto-assigned document owner clearance on %s upload.', $form['classification']),
                ]);
            }
        }

        $pdo->commit();

        audit_log(
            $pdo,
            'DOC_UPLOAD',
            sprintf(
                'Uploaded %s ("%s", v1.0) [%s] to dept #%d. Size: %s. SHA-256: %s.',
                $docCode,
                $form['title'],
                $form['classification'],
                $form['department_id'],
                format_bytes((int) $uploadResult['file_size_bytes']),
                substr((string) $uploadResult['file_hash'], 0, 16) . '...'
            ),
            'INFO',
            $newDocId,
            (int) $currentUser['user_id'],
            (string) $currentUser['username']
        );

        return ['ok' => true, 'document_id' => $newDocId, 'document_code' => $docCode];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        if (is_file($storedPath)) {
            @unlink($storedPath);
        }
        error_log('[SecureDocs Upload Error] ' . $e->getMessage());
        return ['ok' => false, 'error' => 'A database error occurred while saving document metadata. No file was retained.'];
    }
}

/**
 * Records a new document revision while preserving all prior files and SHA-256 hashes.
 *
 * @param array<string, mixed> $doc
 * @param array<string, mixed> $uploadResult
 * @param array<string, mixed> $currentUser
 * @return array{ok: bool, version_label?: string, error?: string}
 */
function create_document_version(
    PDO $pdo,
    array $doc,
    string $bumpType,
    string $summary,
    array $uploadResult,
    array $currentUser
): array {
    $docId = (int) $doc['document_id'];
    $storedPath = STORAGE_PATH . DIRECTORY_SEPARATOR . $uploadResult['stored_filename'];

    try {
        $pdo->beginTransaction();

        $maxStmt = $pdo->prepare(
            'SELECT version_major, version_minor
             FROM document_versions
             WHERE document_id = :id
             ORDER BY version_major DESC, version_minor DESC
             LIMIT 1
             FOR UPDATE'
        );
        $maxStmt->execute([':id' => $docId]);
        $latestVer = $maxStmt->fetch();

        $curMajor = $latestVer ? (int) $latestVer['version_major'] : 1;
        $curMinor = $latestVer ? (int) $latestVer['version_minor'] : 0;

        if ($bumpType === 'minor') {
            $nextMajor = $curMajor;
            $nextMinor = $curMinor + 1;
        } else {
            $nextMajor = $curMajor + 1;
            $nextMinor = 0;
        }
        $nextLabel = sprintf('v%d.%d', $nextMajor, $nextMinor);

        $demoteStmt = $pdo->prepare('UPDATE document_versions SET is_latest = 0 WHERE document_id = :id');
        $demoteStmt->execute([':id' => $docId]);

        $insStmt = $pdo->prepare(
            'INSERT INTO document_versions (
                document_id, version_number, version_major, version_minor,
                original_filename, stored_filename, mime_type, file_extension,
                file_size_bytes, file_hash, change_summary, uploaded_by,
                is_latest, integrity_status, last_verified_at
            ) VALUES (
                :doc_id, :ver_num, :major, :minor,
                :orig_name, :stored_name, :mime_type, :ext,
                :size_bytes, :file_hash, :summary, :uploaded_by,
                1, "Verified", NOW()
            )'
        );
        $insStmt->execute([
            ':doc_id'      => $docId,
            ':ver_num'     => $nextLabel,
            ':major'       => $nextMajor,
            ':minor'       => $nextMinor,
            ':orig_name'   => $uploadResult['original_filename'],
            ':stored_name' => $uploadResult['stored_filename'],
            ':mime_type'   => $uploadResult['mime_type'],
            ':ext'         => $uploadResult['file_extension'],
            ':size_bytes'  => $uploadResult['file_size_bytes'],
            ':file_hash'   => $uploadResult['file_hash'],
            ':summary'     => $summary,
            ':uploaded_by' => (int) $currentUser['user_id'],
        ]);

        $updDoc = $pdo->prepare(
            'UPDATE documents
             SET current_version_label = :ver_num,
                 original_filename = :orig_name,
                 stored_filename = :stored_name,
                 mime_type = :mime_type,
                 file_extension = :ext,
                 file_size_bytes = :size_bytes,
                 file_hash = :file_hash,
                 integrity_status = "Verified",
                 last_verified_at = NOW(),
                 last_verified_by = :verified_by
             WHERE document_id = :doc_id'
        );
        $updDoc->execute([
            ':ver_num'     => $nextLabel,
            ':orig_name'   => $uploadResult['original_filename'],
            ':stored_name' => $uploadResult['stored_filename'],
            ':mime_type'   => $uploadResult['mime_type'],
            ':ext'         => $uploadResult['file_extension'],
            ':size_bytes'  => $uploadResult['file_size_bytes'],
            ':file_hash'   => $uploadResult['file_hash'],
            ':verified_by' => (int) $currentUser['user_id'],
            ':doc_id'      => $docId,
        ]);

        $pdo->commit();

        audit_log(
            $pdo,
            'DOC_VERSION_UPLOAD',
            sprintf(
                'Uploaded new version %s for %s ("%s"). Prior versions preserved. SHA-256: %s.',
                $nextLabel,
                $doc['document_code'],
                $summary,
                substr((string) $uploadResult['file_hash'], 0, 16) . '...'
            ),
            'INFO',
            $docId
        );

        return ['ok' => true, 'version_label' => $nextLabel];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        if (is_file($storedPath)) {
            @unlink($storedPath);
        }
        error_log('[SecureDocs Version Upload Error] ' . $e->getMessage());
        return ['ok' => false, 'error' => 'Failed to save new version due to a database error.'];
    }
}

/**
 * Fetches recent department-scoped document activity events.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_department_activity(PDO $pdo, int $deptId, int $limit = TABLE_DEPT_ACTIVITY_LIMIT): array
{
    $stmt = $pdo->prepare(
        'SELECT al.log_id, al.username_snapshot, al.action_type, al.description,
                al.severity, al.ip_address, al.created_at,
                d.document_code, d.title AS document_title, d.classification
         FROM audit_logs al
         INNER JOIN documents d ON d.document_id = al.target_document_id
         WHERE d.department_id = :dept_id
         ORDER BY al.log_id DESC
         LIMIT :lim'
    );
    $stmt->bindValue(':dept_id', $deptId, PDO::PARAM_INT);
    $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
    $stmt->execute();
    return $stmt->fetchAll();
}
