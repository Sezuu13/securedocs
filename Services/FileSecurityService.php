<?php
/**
 * SecureDocs - File Upload Validation, Protected Storage & SHA-256 Integrity Service
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Sanitizes an original filename for safe database storage and download headers.
 */
function sanitize_original_filename(string $rawName): string
{
    $name = basename(str_replace('\\', '/', $rawName));
    $name = preg_replace('/[\x00-\x1F\x7F"<>|:*?]/', '', $name) ?? 'document';
    $name = trim($name, ". \t\n\r\0\x0B");
    if ($name === '') {
        $name = 'document';
    }
    return mb_substr($name, 0, 180);
}

/**
 * Returns the list of all permitted file extensions from config.
 *
 * @return string[]
 */
function allowed_file_extensions(): array
{
    return array_keys(ALLOWED_FILE_TYPES);
}

/**
 * Returns the HTML input `accept` attribute value for all permitted extensions.
 */
function allowed_accept_attribute(): string
{
    return '.' . implode(',.', allowed_file_extensions());
}

/**
 * Returns a concise categorized summary of supported file formats for UI hints and validation errors.
 */
function allowed_formats_summary(): string
{
    return 'PDF, Word (DOC/DOCX/ODT/RTF), Excel & Data (XLSX/XLS/ODS/CSV/TSV/JSON), PowerPoint (PPT/PPTX/ODP), Text (TXT/MD/LOG), Images (PNG/JPG/GIF/WEBP/BMP/TIFF), Archives (ZIP/7Z/RAR/GZ/TAR), Outlook (MSG)';
}

/**
 * Returns the canonical MIME type for an allowed extension, falling back to detected/generic MIME.
 */
function canonical_mime_for_extension(string $extension, string $fallbackMime = 'application/octet-stream'): string
{
    $ext = strtolower($extension);
    if (isset(CANONICAL_MIME_TYPES[$ext])) {
        return CANONICAL_MIME_TYPES[$ext];
    }
    return $fallbackMime !== '' ? $fallbackMime : 'application/octet-stream';
}

/**
 * Returns all canonical MIME types safe for attachment downloads.
 *
 * @return string[]
 */
function allowed_download_mimes(): array
{
    return array_values(array_unique(array_values(CANONICAL_MIME_TYPES)));
}

/**
 * Validates plain-text and structured-text document formats (TXT, CSV, TSV, MD, LOG, JSON),
 * supporting UTF-8 (with or without BOM), Windows-1252, and UTF-16/UTF-32 BOM encodings
 * while rejecting binary payloads, null-byte corruption, and embedded script/HTML tags.
 */
function verify_text_file_content(string $filePath, string $extension): bool
{
    $handle = @fopen($filePath, 'rb');
    if ($handle === false) {
        return false;
    }
    $chunk = (string) fread($handle, 65536);
    fclose($handle);

    if ($chunk === '') {
        return false;
    }

    $binaryPrefixes = [
        "MZ", "\x7FELF", "PK\x03\x04", "PK\x05\x06",
        "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "%PDF-",
        "\x89PNG\r\n\x1A\n", "\xFF\xD8\xFF", "GIF87a", "GIF89a",
        "7z\xBC\xAF\x27\x1C", "Rar!\x1A\x07", "\x1F\x8B\x08",
    ];
    foreach ($binaryPrefixes as $prefix) {
        if (str_starts_with($chunk, $prefix)) {
            return false;
        }
    }

    $textForInspection = $chunk;

    $bomEncodings = [
        "\xFF\xFE\x00\x00" => ['UTF-32LE', 4],
        "\x00\x00\xFE\xFF" => ['UTF-32BE', 4],
        "\xFF\xFE"         => ['UTF-16LE', 2],
        "\xFE\xFF"         => ['UTF-16BE', 2],
    ];
    $detectedBom = false;
    foreach ($bomEncodings as $bom => [$encoding, $unitSize]) {
        if (str_starts_with($chunk, $bom)) {
            $detectedBom = true;
            $body = substr($chunk, strlen($bom));
            if ($body === '') {
                return false;
            }
            $alignedLen = strlen($body) - (strlen($body) % $unitSize);
            if ($alignedLen <= 0) {
                return false;
            }
            $decoded = @mb_convert_encoding(substr($body, 0, $alignedLen), 'UTF-8', $encoding);
            if (!is_string($decoded) || $decoded === '') {
                return false;
            }
            $textForInspection = $decoded;
            break;
        }
    }

    if (!$detectedBom && str_starts_with($chunk, "\xEF\xBB\xBF")) {
        $textForInspection = substr($chunk, 3);
    }

    if (preg_match('/[\x00-\x08\x0B\x0E-\x1F\x7F]/', $textForInspection) === 1) {
        return false;
    }

    $trimmed = ltrim($textForInspection, " \t\r\n");
    if (preg_match('/^(?:<\?php|<\?=|<!DOCTYPE\s+html|<html\b|<script\b|<svg\b)/i', $trimmed) === 1) {
        return false;
    }

    if ($extension === 'json') {
        return str_starts_with($trimmed, '{') || str_starts_with($trimmed, '[');
    }

    return true;
}

/**
 * Verifies file header magic bytes match the declared extension to prevent polyglot/spoofed uploads.
 */
function verify_file_magic_bytes(string $filePath, string $extension, string $detectedMime = ''): bool
{
    $handle = @fopen($filePath, 'rb');
    if ($handle === false) {
        return false;
    }
    $header = (string) fread($handle, 512);
    fclose($handle);

    if ($header === '') {
        return false;
    }

    $isZip  = str_starts_with($header, "PK\x03\x04") || str_starts_with($header, "PK\x05\x06");
    $isOle2 = str_starts_with($header, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    $isRtf  = str_starts_with(ltrim(str_starts_with($header, "\xEF\xBB\xBF") ? substr($header, 3) : $header, " \t\r\n"), '{\\rtf');

    return match ($extension) {
        'pdf' => (function () use ($header): bool {
            $clean = str_starts_with($header, "\xEF\xBB\xBF") ? substr($header, 3) : $header;
            return str_starts_with(ltrim($clean, " \t\r\n"), '%PDF-');
        })(),
        'png'         => str_starts_with($header, "\x89PNG\r\n\x1a\n"),
        'jpg', 'jpeg' => str_starts_with($header, "\xFF\xD8\xFF"),
        'gif'         => str_starts_with($header, 'GIF87a') || str_starts_with($header, 'GIF89a'),
        'webp'        => strlen($header) >= 12 && substr($header, 0, 4) === 'RIFF' && substr($header, 8, 4) === 'WEBP',
        'bmp'         => str_starts_with($header, 'BM'),
        'tif', 'tiff' => str_starts_with($header, "II*\x00") || str_starts_with($header, "MM\x00*"),
        'docx', 'xlsx', 'pptx' => $isZip || $isOle2,
        'odt', 'ods', 'odp', 'zip' => $isZip,
        'doc'         => $isOle2 || ($isRtf && in_array($detectedMime, ['text/rtf', 'application/rtf'], true)),
        'xls', 'ppt', 'msg' => $isOle2,
        'rtf'         => $isRtf,
        '7z'          => str_starts_with($header, "7z\xBC\xAF\x27\x1C"),
        'rar'         => str_starts_with($header, "Rar!\x1A\x07\x00") || str_starts_with($header, "Rar!\x1A\x07\x01\x00"),
        'gz'          => str_starts_with($header, "\x1F\x8B\x08"),
        'tar'         => (strlen($header) >= 512 && substr($header, 257, 5) === 'ustar')
            || in_array($detectedMime, ['application/x-tar', 'application/tar'], true),
        'txt', 'csv', 'tsv', 'md', 'log', 'json' => verify_text_file_content($filePath, $extension),
        default       => false,
    };
}

/**
 * Validates and securely stores an uploaded file inside STORAGE_PATH.
 *
 * @param array<string, mixed> $file $_FILES entry
 * @return array{
 *     ok: bool,
 *     error?: string,
 *     original_filename?: string,
 *     stored_filename?: string,
 *     mime_type?: string,
 *     file_extension?: string,
 *     file_size_bytes?: int,
 *     file_hash?: string
 * }
 */
function validate_and_store_upload(array $file): array
{
    if (!isset($file['error'], $file['tmp_name'], $file['name'], $file['size'])) {
        return ['ok' => false, 'error' => 'Malformed upload payload.'];
    }

    if (is_array($file['error'])) {
        return ['ok' => false, 'error' => 'Only a single file upload is permitted per request.'];
    }

    $uploadError = (int) $file['error'];
    if ($uploadError !== UPLOAD_ERR_OK) {
        $errorMessages = [
            UPLOAD_ERR_INI_SIZE   => 'File exceeds the server upload size limit.',
            UPLOAD_ERR_FORM_SIZE  => 'File exceeds the maximum allowed size of 10 MB.',
            UPLOAD_ERR_PARTIAL    => 'File was only partially uploaded. Please try again.',
            UPLOAD_ERR_NO_FILE    => 'Please select a file to upload.',
            UPLOAD_ERR_NO_TMP_DIR => 'Server temporary upload folder is missing.',
            UPLOAD_ERR_CANT_WRITE => 'Server failed to write the uploaded file to disk.',
            UPLOAD_ERR_EXTENSION  => 'Upload was halted by a server PHP extension.',
        ];
        return ['ok' => false, 'error' => $errorMessages[$uploadError] ?? 'Unknown upload error occurred.'];
    }

    $tmpPath = (string) $file['tmp_name'];
    if (!is_uploaded_file($tmpPath)) {
        return ['ok' => false, 'error' => 'Upload rejected: file failed authenticity check.'];
    }

    $actualSize = @filesize($tmpPath);
    if ($actualSize === false || $actualSize <= 0) {
        return ['ok' => false, 'error' => 'Uploaded file is empty or unreadable.'];
    }
    if ($actualSize > MAX_UPLOAD_BYTES) {
        return [
            'ok'    => false,
            'error' => sprintf('File size (%s) exceeds the maximum allowed limit of 10 MB.', format_bytes($actualSize)),
        ];
    }

    $rawName = (string) $file['name'];
    if (str_contains($rawName, "\0")) {
        return ['ok' => false, 'error' => 'Filename contains prohibited null byte characters.'];
    }

    $originalName = sanitize_original_filename($rawName);

    $parts = explode('.', strtolower($originalName));
    if (count($parts) < 2) {
        return ['ok' => false, 'error' => 'File must include a valid extension. Allowed formats: ' . allowed_formats_summary() . '.'];
    }

    $extension = (string) array_pop($parts);
    foreach ($parts as $segment) {
        if ($segment !== '' && in_array($segment, BLOCKED_EMBEDDED_EXTENSIONS, true)) {
            return [
                'ok'    => false,
                'error' => 'Upload rejected: filename contains a prohibited executable or script extension (.' . $segment . ').',
            ];
        }
    }

    if (!array_key_exists($extension, ALLOWED_FILE_TYPES)) {
        return [
            'ok'    => false,
            'error' => 'Unsupported file extension (.' . $extension . '). Allowed formats: ' . allowed_formats_summary() . '.',
        ];
    }

    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    if ($finfo === false) {
        return ['ok' => false, 'error' => 'Server file inspection module (fileinfo) is unavailable.'];
    }
    $detectedMime = (string) finfo_file($finfo, $tmpPath);
    finfo_close($finfo);

    $allowedMimes = ALLOWED_FILE_TYPES[$extension];
    if (!in_array($detectedMime, $allowedMimes, true)) {
        return [
            'ok'    => false,
            'error' => sprintf(
                'MIME-type mismatch rejected: extension .%s does not match detected file content (%s).',
                $extension,
                $detectedMime !== '' ? $detectedMime : 'unknown'
            ),
        ];
    }

    if (!verify_file_magic_bytes($tmpPath, $extension, $detectedMime)) {
        return [
            'ok'    => false,
            'error' => 'File integrity check rejected: file signature/content does not match .' . $extension . ' format.',
        ];
    }

    if (!is_dir(STORAGE_PATH) && !mkdir(STORAGE_PATH, 0750, true)) {
        return ['ok' => false, 'error' => 'Protected storage directory could not be initialized.'];
    }

    $storedFilename = bin2hex(random_bytes(16)) . '.' . STORAGE_FILE_EXT;
    $storageReal = realpath(STORAGE_PATH);
    if ($storageReal === false) {
        return ['ok' => false, 'error' => 'Protected storage path could not be resolved.'];
    }
    $destination = $storageReal . DIRECTORY_SEPARATOR . $storedFilename;

    if (!move_uploaded_file($tmpPath, $destination)) {
        return ['ok' => false, 'error' => 'Failed to move validated file into protected storage.'];
    }

    @chmod($destination, 0640);

    $canonicalMime = canonical_mime_for_extension($extension, $detectedMime);

    $sha256Hash = hash_file('sha256', $destination);
    if ($sha256Hash === false) {
        @unlink($destination);
        return ['ok' => false, 'error' => 'Failed to compute SHA-256 cryptographic digest.'];
    }

    return [
        'ok'                => true,
        'original_filename' => $originalName,
        'stored_filename'   => $storedFilename,
        'mime_type'         => $canonicalMime,
        'file_extension'    => $extension,
        'file_size_bytes'   => (int) $actualSize,
        'file_hash'         => $sha256Hash,
    ];
}

/**
 * Resolves a stored filename to an absolute path strictly contained inside STORAGE_PATH.
 */
function resolve_protected_file_path(string $storedFilename): ?string
{
    $clean = basename($storedFilename);
    if (preg_match('/^[a-f0-9]{32}\.(sdoc|enc|bin)$/', $clean) !== 1) {
        return null;
    }

    $storageReal = realpath(STORAGE_PATH);
    if ($storageReal === false) {
        return null;
    }

    $candidate = $storageReal . DIRECTORY_SEPARATOR . $clean;
    $resolved = realpath($candidate);
    if ($resolved === false || !is_file($resolved)) {
        return null;
    }

    $prefix = rtrim($storageReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (!str_starts_with($resolved, $prefix)) {
        return null;
    }

    return $resolved;
}

/**
 * Verifies a document version's physical file on disk against its stored SHA-256 hash.
 *
 * @param array<string, mixed> $doc
 * @param array<string, mixed> $version
 * @param array<string, mixed> $user
 * @return array{
 *     ok: bool,
 *     status: string,
 *     reason: string,
 *     stored_hash: string,
 *     current_hash: string|null,
 *     file_exists: bool,
 *     file_size_actual: int|null,
 *     verified_at: string
 * }
 */
function verify_version_integrity(
    PDO $pdo,
    array $doc,
    array $version,
    array $user,
    string $context = 'on-demand'
): array {
    $docId      = (int) $doc['document_id'];
    $versionId  = (int) $version['version_id'];
    $isLatest   = (int) $version['is_latest'] === 1;
    $storedHash = strtolower((string) $version['file_hash']);
    $storedName = (string) $version['stored_filename'];
    $now        = date('Y-m-d H:i:s');

    $resolvedPath = resolve_protected_file_path($storedName);
    if ($resolvedPath === null) {
        update_integrity_status($pdo, $docId, $versionId, $isLatest, 'Compromised', (int) $user['user_id']);
        audit_log(
            $pdo,
            'INTEGRITY_TAMPER_DETECTED',
            sprintf(
                'CRITICAL [%s]: Physical file missing or unreadable for %s (%s). Stored filename: %s.',
                $context,
                $doc['document_code'],
                $version['version_number'],
                $storedName
            ),
            'CRITICAL',
            $docId,
            (int) $user['user_id'],
            (string) $user['username']
        );

        return [
            'ok'               => false,
            'status'           => 'Compromised',
            'reason'           => 'Physical file is missing or inaccessible in protected storage.',
            'stored_hash'      => $storedHash,
            'current_hash'     => null,
            'file_exists'      => false,
            'file_size_actual' => null,
            'verified_at'      => $now,
        ];
    }

    $currentHash = hash_file('sha256', $resolvedPath);
    $actualSize  = @filesize($resolvedPath);

    if ($currentHash === false || !hash_equals($storedHash, strtolower($currentHash))) {
        update_integrity_status($pdo, $docId, $versionId, $isLatest, 'Compromised', (int) $user['user_id']);
        audit_log(
            $pdo,
            'INTEGRITY_TAMPER_DETECTED',
            sprintf(
                'CRITICAL [%s]: SHA-256 mismatch detected for %s (%s)! Expected %s, computed %s.',
                $context,
                $doc['document_code'],
                $version['version_number'],
                substr($storedHash, 0, 16) . '...',
                $currentHash !== false ? substr($currentHash, 0, 16) . '...' : 'ERROR'
            ),
            'CRITICAL',
            $docId,
            (int) $user['user_id'],
            (string) $user['username']
        );

        return [
            'ok'               => false,
            'status'           => 'Compromised',
            'reason'           => 'SHA-256 cryptographic hash mismatch! The file on disk has been modified or tampered with.',
            'stored_hash'      => $storedHash,
            'current_hash'     => $currentHash !== false ? strtolower($currentHash) : null,
            'file_exists'      => true,
            'file_size_actual' => $actualSize !== false ? (int) $actualSize : null,
            'verified_at'      => $now,
        ];
    }

    update_integrity_status($pdo, $docId, $versionId, $isLatest, 'Verified', (int) $user['user_id']);
    audit_log(
        $pdo,
        'INTEGRITY_CHECK_PASS',
        sprintf(
            'SHA-256 verification passed [%s] for %s (%s). Digest intact (%s).',
            $context,
            $doc['document_code'],
            $version['version_number'],
            substr($storedHash, 0, 16) . '...'
        ),
        'INFO',
        $docId,
        (int) $user['user_id'],
        (string) $user['username']
    );

    return [
        'ok'               => true,
        'status'           => 'Verified',
        'reason'           => 'SHA-256 cryptographic hash matches stored baseline exactly. File is intact.',
        'stored_hash'      => $storedHash,
        'current_hash'     => strtolower($currentHash),
        'file_exists'      => true,
        'file_size_actual' => $actualSize !== false ? (int) $actualSize : null,
        'verified_at'      => $now,
    ];
}

/**
 * Updates integrity status on document_versions (and parent documents if latest).
 */
function update_integrity_status(
    PDO $pdo,
    int $documentId,
    int $versionId,
    bool $isLatest,
    string $status,
    int $verifiedBy
): void {
    $stmtV = $pdo->prepare(
        'UPDATE document_versions
         SET integrity_status = :status, last_verified_at = NOW()
         WHERE version_id = :version_id'
    );
    $stmtV->execute([
        ':status'     => $status,
        ':version_id' => $versionId,
    ]);

    if ($isLatest) {
        $stmtD = $pdo->prepare(
            'UPDATE documents
             SET integrity_status = :status, last_verified_at = NOW(), last_verified_by = :verified_by
             WHERE document_id = :doc_id'
        );
        $stmtD->execute([
            ':status'      => $status,
            ':verified_by' => $verifiedBy,
            ':doc_id'      => $documentId,
        ]);
    }
}

/**
 * Generates a unique sequential document code like DOC-2026-0009.
 */
function generate_document_code(PDO $pdo): string
{
    $year = date('Y');
    $prefix = 'DOC-' . $year . '-';
    $stmt = $pdo->prepare(
        'SELECT document_code FROM documents WHERE document_code LIKE :prefix ORDER BY document_id DESC LIMIT 1'
    );
    $stmt->execute([':prefix' => $prefix . '%']);
    $last = $stmt->fetchColumn();

    $nextNum = 1;
    if (is_string($last) && preg_match('/-(\d+)$/', $last, $m)) {
        $nextNum = ((int) $m[1]) + 1;
    }

    return $prefix . sprintf('%04d', $nextNum);
}

/**
 * Records a completed verification run in `integrity_runs` for dashboard trending.
 */
function record_integrity_run(
    PDO $pdo,
    string $runType,
    ?int $initiatedBy,
    int $totalChecked,
    int $passedCount,
    int $failedCount,
    string $notes = ''
): void {
    $allowedTypes = ['Scheduled', 'Batch', 'On-Demand', 'Pre-Download'];
    $type = in_array($runType, $allowedTypes, true) ? $runType : 'On-Demand';
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO integrity_runs (run_type, initiated_by, total_checked, passed_count, failed_count, notes, ran_at)
             VALUES (:type, :by_uid, :total, :passed, :failed, :notes, NOW())'
        );
        $stmt->execute([
            ':type'   => $type,
            ':by_uid' => $initiatedBy,
            ':total'  => max(0, $totalChecked),
            ':passed' => max(0, $passedCount),
            ':failed' => max(0, $failedCount),
            ':notes'  => mb_substr($notes, 0, 255),
        ]);
    } catch (PDOException $e) {
        error_log('[SecureDocs Integrity Run Log Error] ' . $e->getMessage());
    }
}
