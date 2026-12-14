<?php
/**
 * SecureDocs - System Administrator Entry Router Controller
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$currentUser = require_role(['System Administrator', 'Auditor']);
redirect_to('admin/audit_logs.php');
