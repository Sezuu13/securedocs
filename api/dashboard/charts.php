<?php
/**
 * SecureDocs - Dashboard Charts API Endpoint
 *
 * GET /api/dashboard/charts.php?range=24h|7d|30d
 * Auth: Any authenticated user (data scoped server-side by role).
 * Rate Limit: 90 requests / 60s per user+IP.
 */

declare(strict_types=1);

require_once __DIR__ . '/_init.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    dashboard_api_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$ctx = dashboard_api_guard('dashboard_charts', 90, false);
$range = (string) ($_GET['range'] ?? '7d');
$range = in_array($range, ['24h', '7d', '30d'], true) ? $range : '7d';

try {
    $data = dashboard_fetch_charts($ctx['pdo'], $ctx['user'], $range);
    dashboard_api_json([
        'ok'         => true,
        'scope'      => dashboard_role_scope($ctx['user']),
        'charts'     => $data,
        'fetched_at' => date('c'),
    ]);
} catch (Throwable $e) {
    error_log('[SecureDocs Charts API Error] ' . $e->getMessage());
    dashboard_api_json(['ok' => false, 'error' => 'Unable to load chart telemetry.'], 500);
}
