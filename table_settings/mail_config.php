<?php
/**
 * SecureDocs - Mail & OTP Configuration Loader
 * Loads local git-ignored overrides from `mail_config.local.php` if present.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

$localMailConfig = __DIR__ . '/mail_config.local.php';
if (is_file($localMailConfig)) {
    require_once $localMailConfig;
}

if (!defined('OTP_EMAIL_ENABLED')) {
    define('OTP_EMAIL_ENABLED', true);
}
if (!defined('OTP_CODE_LENGTH')) {
    define('OTP_CODE_LENGTH', 5);
}
if (!defined('OTP_EXPIRY_MINUTES')) {
    define('OTP_EXPIRY_MINUTES', 5);
}
if (!defined('OTP_MAX_ATTEMPTS')) {
    define('OTP_MAX_ATTEMPTS', 5);
}
if (!defined('OTP_RESEND_COOLDOWN_SECONDS')) {
    define('OTP_RESEND_COOLDOWN_SECONDS', 180);
}
if (!defined('MAIL_HOST')) {
    define('MAIL_HOST', 'smtp.gmail.com');
}
if (!defined('MAIL_PORT')) {
    define('MAIL_PORT', 587);
}
if (!defined('MAIL_ENCRYPTION')) {
    define('MAIL_ENCRYPTION', 'tls');
}
if (!defined('MAIL_USERNAME')) {
    define('MAIL_USERNAME', '');
}
if (!defined('MAIL_PASSWORD')) {
    define('MAIL_PASSWORD', '');
}
if (!defined('MAIL_FROM_ADDRESS')) {
    define('MAIL_FROM_ADDRESS', MAIL_USERNAME);
}
if (!defined('MAIL_FROM_NAME')) {
    define('MAIL_FROM_NAME', 'SecureDocs Security');
}
if (!defined('MAIL_TIMEOUT_SECONDS')) {
    define('MAIL_TIMEOUT_SECONDS', 15);
}
