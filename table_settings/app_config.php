<?php
/**
 * SecureDocs - Central Application & Security Policy Configuration
 * Pure PHP 8.x configuration (no external dependencies or .env packages).
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

if (defined('SECUREDOCS_LOADED')) {
    return;
}
define('SECUREDOCS_LOADED', true);

// Application identity & timezone
define('APP_NAME', 'SecureDocs');
define('APP_TAGLINE', 'Enterprise Document Security & Access Management');
define('APP_VERSION', '1.0.0');
date_default_timezone_set('Asia/Manila');

// Environment & error visibility (never leak stack traces/paths to browser)
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

// Database connection settings (XAMPP defaults — update for hardened deployments)
define('DB_HOST', '127.0.0.1');
define('DB_PORT', 3306);
define('DB_NAME', 'securedocs');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_CHARSET', 'utf8mb4');

// Root filesystem path
define('APP_ROOT', dirname(__DIR__));

// Protected storage directory outside public direct HTTP access (.htaccess + index.php blocked)
define('STORAGE_PATH', APP_ROOT . DIRECTORY_SEPARATOR . 'protected_storage');

// Dynamic base URL so the app works seamlessly at http://localhost/securedocs/ or as a virtual host root
if (!defined('BASE_URL')) {
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? realpath($_SERVER['DOCUMENT_ROOT']) : false;
    $appReal = realpath(APP_ROOT);
    $detected = '/securedocs';

    if ($docRoot !== false && $appReal !== false) {
        $normDoc = rtrim(str_replace('\\', '/', $docRoot), '/');
        $normApp = rtrim(str_replace('\\', '/', $appReal), '/');
        if (str_starts_with(strtolower($normApp), strtolower($normDoc))) {
            $rel = substr($normApp, strlen($normDoc));
            $detected = $rel === '' ? '' : '/' . ltrim($rel, '/');
        }
    }
    define('BASE_URL', $detected);
}

// Session & Authentication Security Policy
define('SESSION_NAME', 'SECUREDOCS_SESSID');
define('SESSION_TIMEOUT_SECONDS', 900);       // 15 minutes of inactivity
define('SESSION_WARNING_SECONDS', 120);       // Show warning modal 2 minutes before timeout
define('MAX_LOGIN_ATTEMPTS', 5);              // Lock account after 5 failed attempts
define('LOCKOUT_MINUTES', 15);                // 15-minute automatic lockout duration
define('MAX_IP_FAILED_ATTEMPTS', 15);         // IP-level brute-force throttle within window

// Password Policy
define('PASSWORD_MIN_LENGTH', 12);
define('PASSWORD_HASH_ALGO', PASSWORD_BCRYPT); // Portable across all XAMPP PHP 8.x builds
define('PASSWORD_HASH_OPTIONS', ['cost' => 12]);

// File Upload Security Policy
define('MAX_UPLOAD_BYTES', 10 * 1024 * 1024); // 10 MB maximum file size
define('STORAGE_FILE_EXT', 'sdoc');           // Non-executable randomized server filename extension

// Strict Extension -> Allowed MIME types map (verified via finfo_file(), never trusting client header)
// Dangerous executable, script, and active web formats remain blocked by allowlist & BLOCKED_EMBEDDED_EXTENSIONS.
define('ALLOWED_FILE_TYPES', [
    // Documents & PDFs
    'pdf'  => ['application/pdf', 'application/x-pdf'],
    'doc'  => [
        'application/msword',
        'application/CDFV2',
        'application/CDFV2-corrupt',
        'application/CDFV2-unknown',
        'application/x-ole-storage',
        'application/vnd.ms-office',
        'application/octet-stream',
        'text/rtf',
        'application/rtf',
    ],
    'docx' => [
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'application/zip',
        'application/x-zip-compressed',
        'application/x-zip',
        'application/vnd.ms-office',
        'application/CDFV2',
        'application/encrypted',
        'application/octet-stream',
    ],
    'odt'  => [
        'application/vnd.oasis.opendocument.text',
        'application/zip',
        'application/x-zip-compressed',
        'application/x-zip',
        'application/octet-stream',
    ],
    'rtf'  => ['text/rtf', 'application/rtf', 'text/plain'],
    'txt'  => ['text/plain', 'text/x-plain', 'application/octet-stream'],
    'md'   => ['text/markdown', 'text/x-markdown', 'text/plain', 'text/x-plain', 'application/octet-stream'],
    'log'  => ['text/plain', 'text/x-plain', 'text/x-log', 'application/octet-stream'],

    // Spreadsheets & Structured Data
    'xlsx' => [
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'application/zip',
        'application/x-zip-compressed',
        'application/x-zip',
        'application/vnd.ms-office',
        'application/CDFV2',
        'application/encrypted',
        'application/octet-stream',
    ],
    'xls'  => [
        'application/vnd.ms-excel',
        'application/CDFV2',
        'application/CDFV2-corrupt',
        'application/CDFV2-unknown',
        'application/x-ole-storage',
        'application/vnd.ms-office',
        'application/octet-stream',
    ],
    'ods'  => [
        'application/vnd.oasis.opendocument.spreadsheet',
        'application/zip',
        'application/x-zip-compressed',
        'application/x-zip',
        'application/octet-stream',
    ],
    'csv'  => [
        'text/csv',
        'text/plain',
        'text/x-plain',
        'application/csv',
        'application/x-csv',
        'text/x-csv',
        'text/comma-separated-values',
        'text/x-comma-separated-values',
        'application/vnd.ms-excel',
        'text/tab-separated-values',
        'application/octet-stream',
    ],
    'tsv'  => [
        'text/tab-separated-values',
        'text/plain',
        'text/x-plain',
        'text/csv',
        'application/octet-stream',
    ],
    'json' => ['application/json', 'text/json', 'text/plain', 'text/x-plain', 'application/octet-stream'],

    // Presentations
    'pptx' => [
        'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        'application/zip',
        'application/x-zip-compressed',
        'application/x-zip',
        'application/vnd.ms-office',
        'application/CDFV2',
        'application/encrypted',
        'application/octet-stream',
    ],
    'ppt'  => [
        'application/vnd.ms-powerpoint',
        'application/CDFV2',
        'application/CDFV2-corrupt',
        'application/CDFV2-unknown',
        'application/x-ole-storage',
        'application/vnd.ms-office',
        'application/octet-stream',
    ],
    'odp'  => [
        'application/vnd.oasis.opendocument.presentation',
        'application/zip',
        'application/x-zip-compressed',
        'application/x-zip',
        'application/octet-stream',
    ],

    // Raster Images (SVG remains blocked due to embedded script risk)
    'png'  => ['image/png'],
    'jpg'  => ['image/jpeg', 'image/pjpeg'],
    'jpeg' => ['image/jpeg', 'image/pjpeg'],
    'gif'  => ['image/gif'],
    'webp' => ['image/webp'],
    'bmp'  => ['image/bmp', 'image/x-ms-bmp', 'image/x-windows-bmp'],
    'tif'  => ['image/tiff', 'image/x-tiff'],
    'tiff' => ['image/tiff', 'image/x-tiff'],

    // Archives & Email Records
    'zip'  => ['application/zip', 'application/x-zip-compressed', 'application/x-zip', 'multipart/x-zip', 'application/octet-stream'],
    '7z'   => ['application/x-7z-compressed', 'application/octet-stream'],
    'rar'  => ['application/x-rar', 'application/x-rar-compressed', 'application/vnd.rar', 'application/octet-stream'],
    'gz'   => ['application/gzip', 'application/x-gzip'],
    'tar'  => ['application/x-tar', 'application/tar', 'application/octet-stream'],
    'msg'  => [
        'application/vnd.ms-outlook',
        'application/CDFV2',
        'application/CDFV2-corrupt',
        'application/CDFV2-unknown',
        'application/x-ole-storage',
        'application/vnd.ms-office',
        'application/octet-stream',
    ],
]);

// Canonical MIME types stored in DB and returned by download endpoint (attachment + nosniff)
define('CANONICAL_MIME_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'odt'  => 'application/vnd.oasis.opendocument.text',
    'rtf'  => 'application/rtf',
    'txt'  => 'text/plain',
    'md'   => 'text/markdown',
    'log'  => 'text/plain',
    'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'xls'  => 'application/vnd.ms-excel',
    'ods'  => 'application/vnd.oasis.opendocument.spreadsheet',
    'csv'  => 'text/csv',
    'tsv'  => 'text/tab-separated-values',
    'json' => 'application/json',
    'pptx' => 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'ppt'  => 'application/vnd.ms-powerpoint',
    'odp'  => 'application/vnd.oasis.opendocument.presentation',
    'png'  => 'image/png',
    'jpg'  => 'image/jpeg',
    'jpeg' => 'image/jpeg',
    'gif'  => 'image/gif',
    'webp' => 'image/webp',
    'bmp'  => 'image/bmp',
    'tif'  => 'image/tiff',
    'tiff' => 'image/tiff',
    'zip'  => 'application/zip',
    '7z'   => 'application/x-7z-compressed',
    'rar'  => 'application/x-rar-compressed',
    'gz'   => 'application/gzip',
    'tar'  => 'application/x-tar',
    'msg'  => 'application/vnd.ms-outlook',
]);

// Dangerous extensions rejected anywhere inside a filename (blocks double-extension attacks)
define('BLOCKED_EMBEDDED_EXTENSIONS', [
    'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'phps',
    'exe', 'dll', 'bat', 'cmd', 'com', 'msi', 'ps1', 'vbs', 'vbe', 'js', 'jse',
    'sh', 'bash', 'py', 'pl', 'rb', 'cgi', 'asp', 'aspx', 'jsp', 'jspx',
    'htaccess', 'htpasswd', 'ini', 'svg', 'html', 'htm', 'xhtml', 'xml', 'sql',
]);

// Domain Enums (kept in sync with MySQL ENUM definitions in securedocs.sql)
define('ROLES', [
    'System Administrator',
    'Department Manager',
    'Document Officer',
    'Employee',
    'Auditor',
]);

define('CLASSIFICATIONS', [
    'Public',
    'Internal',
    'Confidential',
    'Restricted',
]);

define('CATEGORIES', [
    'Policies',
    'Contracts',
    'Reports',
    'Memos',
    'Technical',
]);

define('ACCOUNT_STATUSES', [
    'Active',
    'Inactive',
    'Locked',
]);
