<?php
/**
 * SecureDocs - Dashboard Authorized Documents Table API Endpoint
 *
 * GET /api/dashboard/documents.php?q=...&classification=...&integrity=...&sort=...&dir=...&page=1&per_page=6
 * Auth: Any authenticated user (RBAC & ACL enforced server-side).
 * Rate Limit: 120 requests / 60s per user+IP.
 */

declare(strict_types=1);

require_once __DIR__ . '/_init.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    dashboard_api_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$ctx = dashboard_api_guard('dashboard_documents', 120, true);

$query = [
    'q'              => (string) ($_GET['q'] ?? ''),
    'classification' => (string) ($_GET['classification'] ?? ''),
    'integrity'      => (string) ($_GET['integrity'] ?? ''),
    'sort'           => (string) ($_GET['sort'] ?? 'updated_at'),
    'dir'            => (string) ($_GET['dir'] ?? 'desc'),
    'page'           => (int) ($_GET['page'] ?? 1),
    'per_page'       => (int) ($_GET['per_page'] ?? TABLE_DASHBOARD_DOCS_LIMIT),
];

try {
    $result = dashboard_fetch_documents($ctx['pdo'], $ctx['user'], $query);
    dashboard_api_json([
        'ok'        => true,
        'documents' => $result,
    ]);
} catch (Throwable $e) {
    error_log('[SecureDocs Documents API Error] ' . $e->getMessage());
    dashboard_api_json(['ok' => false, 'error' => 'Unable to query authorized documents.'], 500);
}
