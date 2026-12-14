<?php
/**
 * SecureDocs - PDO Database Connection Layer
 * Enforces real prepared statements (ATTR_EMULATE_PREPARES => false),
 * strict exception error mode, and utf8mb4 encoding.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

require_once __DIR__ . '/app_config.php';

/**
 * Returns a shared singleton PDO instance.
 */
function get_db(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=%s',
        DB_HOST,
        DB_PORT,
        DB_NAME,
        DB_CHARSET
    );

    $options = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_STRINGIFY_FETCHES  => false,
        PDO::MYSQL_ATTR_FOUND_ROWS   => true,
    ];

    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
        // Align MariaDB session timezone with PHP timezone for accurate lockouts & logs
        $pdo->exec("SET time_zone = '+08:00'");
        return $pdo;
    } catch (PDOException $e) {
        // Log full error internally; never expose credentials or SQL details to users
        error_log('[SecureDocs DB Error] ' . $e->getMessage());
        http_response_code(500);
        header('Content-Type: text/html; charset=UTF-8');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Service Unavailable</title></head>'
            . '<body style="font-family:system-ui,sans-serif;background:#f4f6f9;color:#1e293b;padding:4rem;text-align:center;">'
            . '<h1 style="margin-bottom:.5rem;">Database Connection Unavailable</h1>'
            . '<p style="color:#475569;">SecureDocs could not connect to the database service. Please ensure MySQL/MariaDB is running and <code>securedocs.sql</code> has been imported.</p>'
            . '</body></html>';
        exit;
    }
}
