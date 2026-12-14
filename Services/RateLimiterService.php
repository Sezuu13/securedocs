<?php
/**
 * SecureDocs - Server-Side API Rate Limiting Service
 *
 * Enforces sliding fixed-window limits in MariaDB (`api_rate_limits`) keyed by
 * endpoint scope + user_id + client IP so dashboard APIs resist flooding across workers.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Checks and increments the rate-limit bucket for the current actor/IP.
 * Sends HTTP 429 + Retry-After header and exits with JSON error when exceeded.
 */
function enforce_api_rate_limit(
    PDO $pdo,
    string $scope,
    int $maxHits = 120,
    int $windowSeconds = 60,
    ?int $userId = null
): void {
    $ip = get_client_ip();
    $uid = $userId ?? (isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : 0);
    $bucketKey = hash('sha256', $scope . '|' . $uid . '|' . $ip);

    $nowTs = time();
    $windowStart = date('Y-m-d H:i:s', $nowTs);

    try {
        $pdo->beginTransaction();

        $sel = $pdo->prepare('SELECT hit_count, UNIX_TIMESTAMP(window_start) AS win_ts FROM api_rate_limits WHERE bucket_key = :k FOR UPDATE');
        $sel->execute([':k' => $bucketKey]);
        $row = $sel->fetch();

        if (!$row || (($nowTs - (int) $row['win_ts']) >= $windowSeconds)) {
            $upsert = $pdo->prepare(
                'INSERT INTO api_rate_limits (bucket_key, hit_count, window_start)
                 VALUES (:k, 1, :ws)
                 ON DUPLICATE KEY UPDATE hit_count = 1, window_start = VALUES(window_start)'
            );
            $upsert->execute([':k' => $bucketKey, ':ws' => $windowStart]);
            $currentHits = 1;
            $resetEpoch = $nowTs + $windowSeconds;
        } else {
            $currentHits = (int) $row['hit_count'] + 1;
            $upd = $pdo->prepare('UPDATE api_rate_limits SET hit_count = :c WHERE bucket_key = :k');
            $upd->execute([':c' => $currentHits, ':k' => $bucketKey]);
            $resetEpoch = (int) $row['win_ts'] + $windowSeconds;
        }

        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[SecureDocs RateLimiter Error] ' . $e->getMessage());
        return; // Fail-open on transient DB lock so dashboard does not hard-crash
    }

    $remaining = max(0, $maxHits - $currentHits);
    if (!headers_sent()) {
        header('X-RateLimit-Limit: ' . $maxHits);
        header('X-RateLimit-Remaining: ' . $remaining);
        header('X-RateLimit-Reset: ' . $resetEpoch);
    }

    if ($currentHits > $maxHits) {
        $retryAfter = max(1, $resetEpoch - $nowTs);
        audit_log(
            $pdo,
            'UNAUTHORIZED_ACCESS_ATTEMPT',
            sprintf('API rate limit exceeded on scope "%s" (%d/%d hits in %ds) from IP %s.', $scope, $currentHits, $maxHits, $windowSeconds, $ip),
            'WARNING',
            null,
            $uid > 0 ? $uid : null,
            $_SESSION['username'] ?? null
        );

        http_response_code(429);
        header('Content-Type: application/json; charset=UTF-8');
        header('Retry-After: ' . $retryAfter);
        echo json_encode([
            'ok'          => false,
            'error'       => sprintf('Too many requests. Please wait %d seconds and retry.', $retryAfter),
            'retry_after' => $retryAfter,
        ]);
        exit;
    }
}
