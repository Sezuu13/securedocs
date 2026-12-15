<?php
/**
 * SecureDocs - Dashboard State-Changing Actions API Endpoint
 *
 * POST /api/dashboard/actions.php
 * Requires valid CSRF token (X-CSRF-Token header or POST csrf_token).
 * Actions:
 *   - revoke_session: Revokes an owned active session in `user_sessions`
 *   - unlock_account: (System Administrator only) Unlocks a locked user account
 *   - resolve_access_request: (System Administrator or Department Manager for own dept) Approves/Denies request
 */

declare(strict_types=1);

require_once __DIR__ . '/_init.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    dashboard_api_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$ctx = dashboard_api_guard('dashboard_actions', 60, true);
$pdo = $ctx['pdo'];
$user = $ctx['user'];

// Support JSON body or form-encoded POST; extract CSRF from header or body
$rawBody = file_get_contents('php://input');
$jsonBody = [];
if (is_string($rawBody) && $rawBody !== '' && str_contains(strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? '')), 'application/json')) {
    $decoded = json_decode($rawBody, true);
    if (is_array($decoded)) {
        $jsonBody = $decoded;
        if (!isset($_POST['csrf_token']) && isset($decoded['csrf_token'])) {
            $_POST['csrf_token'] = (string) $decoded['csrf_token'];
        }
    }
}

$token = $_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? null);
if (!csrf_verify(is_string($token) ? $token : null)) {
    audit_log(
        $pdo,
        'UNAUTHORIZED_ACCESS_ATTEMPT',
        'Invalid or missing CSRF token on dashboard action API.',
        'WARNING',
        null,
        (int) $user['user_id'],
        (string) $user['username']
    );
    dashboard_api_json(['ok' => false, 'error' => 'Invalid or expired security token. Reload the page and retry.'], 403);
}

$action = (string) ($jsonBody['action'] ?? ($_POST['action'] ?? ''));

switch ($action) {
    case 'revoke_session':
        $sessionPk = (int) ($jsonBody['session_pk'] ?? ($_POST['session_pk'] ?? 0));
        if ($sessionPk <= 0) {
            dashboard_api_json(['ok' => false, 'error' => 'Invalid session identifier.'], 400);
        }
        $res = revoke_user_session($pdo, (int) $user['user_id'], $sessionPk, $user);
        if (!$res['ok']) {
            dashboard_api_json(['ok' => false, 'error' => $res['error'] ?? 'Unable to revoke session.'], 403);
        }
        dashboard_api_json([
            'ok'           => true,
            'message'      => !empty($res['self_revoked']) ? 'Current session revoked.' : 'Session revoked.',
            'self_revoked' => !empty($res['self_revoked']),
        ]);

    case 'unlock_account':
        if (!in_array($user['role'], ['System Administrator', 'Department Manager'], true)) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Unauthorized role (%s) %s attempted to unlock user account via dashboard API.', $user['role'], $user['username']),
                'CRITICAL',
                null,
                (int) $user['user_id'],
                (string) $user['username']
            );
            dashboard_api_json(['ok' => false, 'error' => 'Administrator or Department Manager privileges required.'], 403);
        }

        $targetId = (int) ($jsonBody['user_id'] ?? ($_POST['user_id'] ?? 0));
        if ($targetId <= 0) {
            dashboard_api_json(['ok' => false, 'error' => 'Invalid user identifier.'], 400);
        }

        $uStmt = $pdo->prepare('SELECT user_id, username, department_id, account_status FROM users WHERE user_id = :id LIMIT 1');
        $uStmt->execute([':id' => $targetId]);
        $target = $uStmt->fetch();
        if (!$target) {
            dashboard_api_json(['ok' => false, 'error' => 'User account not found.'], 404);
        }

        if ($user['role'] === 'Department Manager' && (int) $target['department_id'] !== (int) $user['department_id']) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Department Manager %s (dept #%d) attempted to unlock cross-department user "%s" (dept #%d).', $user['username'], (int) $user['department_id'], $target['username'], (int) $target['department_id']),
                'CRITICAL',
                null,
                (int) $user['user_id'],
                (string) $user['username'],
                $targetId
            );
            dashboard_api_json(['ok' => false, 'error' => 'You can only manage login attempts and lockouts for your own department.'], 403);
        }

        $upd = $pdo->prepare(
            "UPDATE users
             SET account_status = 'Active', failed_login_count = 0, locked_until = NULL
             WHERE user_id = :id"
        );
        $upd->execute([':id' => $targetId]);

        audit_log(
            $pdo,
            'ACCOUNT_UNLOCKED',
            sprintf('Administrator %s unlocked account "%s" from the security dashboard.', $user['username'], $target['username']),
            'INFO',
            null,
            (int) $user['user_id'],
            (string) $user['username'],
            $targetId
        );

        dashboard_api_json([
            'ok'      => true,
            'message' => sprintf('Account @%s unlocked and failed attempt counter reset.', $target['username']),
        ]);

    case 'resolve_access_request':
        if (!in_array($user['role'], ['System Administrator', 'Department Manager'], true)) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Unauthorized role (%s) attempted to resolve an access request.', $user['role']),
                'CRITICAL',
                null,
                (int) $user['user_id'],
                (string) $user['username']
            );
            dashboard_api_json(['ok' => false, 'error' => 'Insufficient permissions to review access requests.'], 403);
        }

        $requestId = (int) ($jsonBody['request_id'] ?? ($_POST['request_id'] ?? 0));
        $decision  = (string) ($jsonBody['decision'] ?? ($_POST['decision'] ?? ''));
        if ($requestId <= 0 || !in_array($decision, ['Approved', 'Denied'], true)) {
            dashboard_api_json(['ok' => false, 'error' => 'Invalid access request decision payload.'], 400);
        }

        $reqStmt = $pdo->prepare(
            'SELECT ar.request_id, ar.document_id, ar.requester_user_id, ar.requested_download, ar.status,
                    d.department_id, d.document_code, u.username AS requester_username
             FROM access_requests ar
             INNER JOIN documents d ON d.document_id = ar.document_id
             INNER JOIN users u ON u.user_id = ar.requester_user_id
             WHERE ar.request_id = :rid
             LIMIT 1'
        );
        $reqStmt->execute([':rid' => $requestId]);
        $reqRow = $reqStmt->fetch();

        if (!$reqRow) {
            dashboard_api_json(['ok' => false, 'error' => 'Access request not found.'], 404);
        }

        if ($user['role'] === 'Department Manager' && (int) $reqRow['department_id'] !== (int) $user['department_id']) {
            audit_log(
                $pdo,
                'UNAUTHORIZED_ACCESS_ATTEMPT',
                sprintf('Department Manager %s attempted cross-department access request approval #%d.', $user['username'], $requestId),
                'CRITICAL',
                (int) $reqRow['document_id'],
                (int) $user['user_id'],
                (string) $user['username']
            );
            dashboard_api_json(['ok' => false, 'error' => 'Department Heads can only review requests for their own department.'], 403);
        }

        if ($reqRow['status'] !== 'Pending') {
            dashboard_api_json(['ok' => false, 'error' => 'This access request has already been resolved.'], 409);
        }

        try {
            $pdo->beginTransaction();

            $updReq = $pdo->prepare(
                'UPDATE access_requests
                 SET status = :st, reviewed_by = :by_uid, reviewed_at = NOW(), decision_notes = :notes
                 WHERE request_id = :rid AND status = "Pending"'
            );
            $updReq->execute([
                ':st'     => $decision,
                ':by_uid' => (int) $user['user_id'],
                ':notes'  => $decision . ' via Security Dashboard by ' . $user['username'],
                ':rid'    => $requestId,
            ]);

            if ($decision === 'Approved') {
                $grantStmt = $pdo->prepare(
                    'INSERT INTO document_permissions (document_id, user_id, can_view, can_download, granted_by, notes, expires_at)
                     VALUES (:doc_id, :uid, 1, :dl, :by_uid, :notes, DATE_ADD(NOW(), INTERVAL 30 DAY))
                     ON DUPLICATE KEY UPDATE
                        can_view = 1,
                        can_download = GREATEST(can_download, VALUES(can_download)),
                        granted_by = VALUES(granted_by),
                        notes = VALUES(notes),
                        expires_at = VALUES(expires_at)'
                );
                $grantStmt->execute([
                    ':doc_id' => (int) $reqRow['document_id'],
                    ':uid'    => (int) $reqRow['requester_user_id'],
                    ':dl'     => (int) $reqRow['requested_download'],
                    ':by_uid' => (int) $user['user_id'],
                    ':notes'  => 'Approved access request #' . $requestId,
                ]);

                audit_log(
                    $pdo,
                    'PERMISSION_GRANTED',
                    sprintf('Granted %s access on %s to @%s (request #%d).', (int) $reqRow['requested_download'] === 1 ? 'view+download' : 'view-only', $reqRow['document_code'], $reqRow['requester_username'], $requestId),
                    'INFO',
                    (int) $reqRow['document_id'],
                    (int) $user['user_id'],
                    (string) $user['username'],
                    (int) $reqRow['requester_user_id']
                );
            }

            audit_log(
                $pdo,
                $decision === 'Approved' ? 'ACCESS_REQUEST_APPROVED' : 'ACCESS_REQUEST_DENIED',
                sprintf('%s access request #%d from @%s for %s.', $decision, $requestId, $reqRow['requester_username'], $reqRow['document_code']),
                $decision === 'Denied' ? 'WARNING' : 'INFO',
                (int) $reqRow['document_id'],
                (int) $user['user_id'],
                (string) $user['username'],
                (int) $reqRow['requester_user_id']
            );

            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('[SecureDocs Access Request Error] ' . $e->getMessage());
            dashboard_api_json(['ok' => false, 'error' => 'Failed to persist access request decision.'], 500);
        }

        dashboard_api_json([
            'ok'      => true,
            'message' => sprintf('Access request #%d %s for %s.', $requestId, strtolower($decision), $reqRow['document_code']),
        ]);

    default:
        dashboard_api_json(['ok' => false, 'error' => 'Unsupported dashboard action.'], 400);
}
