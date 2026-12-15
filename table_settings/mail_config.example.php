<?php
/**
 * SecureDocs - Gmail SMTP Mail Configuration (Example Template)
 *
 * Copy this file to `table_settings/mail_config.local.php` and fill in your
 * Gmail address and 16-character Google App Password.
 * `mail_config.local.php` is git-ignored so credentials are never pushed to GitHub.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

// Enable or disable Email OTP verification on login
define('OTP_EMAIL_ENABLED', true);

// OTP policy settings
define('OTP_CODE_LENGTH', 5);
define('OTP_EXPIRY_MINUTES', 5);
define('OTP_MAX_ATTEMPTS', 5);
define('OTP_RESEND_COOLDOWN_SECONDS', 180);

// Gmail SMTP settings
define('MAIL_HOST', 'smtp.gmail.com');
define('MAIL_PORT', 587); // 587 for STARTTLS, 465 for SSL
define('MAIL_ENCRYPTION', 'tls'); // 'tls' or 'ssl'
define('MAIL_USERNAME', 'your-gmail@gmail.com');
define('MAIL_PASSWORD', 'xxxx xxxx xxxx xxxx'); // 16-char Gmail App Password
define('MAIL_FROM_ADDRESS', 'your-gmail@gmail.com');
define('MAIL_FROM_NAME', 'SecureDocs Security');
define('MAIL_TIMEOUT_SECONDS', 15);
