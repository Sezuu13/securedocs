<?php
/**
 * SecureDocs - Protected Storage Directory Guard
 * Direct access is unconditionally denied even if .htaccess overrides fail.
 */
http_response_code(403);
header('Content-Type: text/plain; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
exit('403 Forbidden - Direct access to protected storage is strictly prohibited.');
