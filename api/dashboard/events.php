<?php
/**
 * SecureDocs - Dashboard Security Events Live Feed API Endpoint
 *
 * GET /api/dashboard/events.php?filter=all|critical|unauthorized|integrity|auth|documents&limit=12
 * Auth: Any authenticated user (actors/IPs masked & rows scoped server-side by role).
 * Rate Limit: 120 requests / 60s per user+IP.
 */

declare(strict_types=1);

require_once __DIR__ . '/_init.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    dashboard_api_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$ctx = dashboard_api_guard('dashboard_events', 120, false);
$filter = (string) ($_GET['filter'] ?? 'all');
$limit  = (int) ($_GET['limit'] ?? 12);

try {
    $feed = dashboard_fetch_events($ctx['pdo'], $ctx['user'], $filter, $limit);
    dashboard_api_json([
        'ok'         => true,
        'events'     => $feed,
        'fetched_at' => date('c'),
    ]);
} catch (Throwable $e) {
    error_log('[SecureDocs Events API Error] ' . $e->getMessage());
    dashboard_api_json(['ok' => false, 'error' => 'Unable to load security events.'], 500);
}
