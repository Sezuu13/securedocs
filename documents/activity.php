<?php
/**
 * Legacy route redirect: documents/activity.php -> documents/system_logs.php
 */
declare(strict_types=1);
require_once dirname(__DIR__) . '/includes/bootstrap.php';

$qs = $_SERVER['QUERY_STRING'] ?? '';
$target = app_url('documents/system_logs.php' . ($qs !== '' ? '?' . $qs : ''));
header('Location: ' . $target, true, 302);
exit;
