<?php
/**
 * SecureDocs - Central Bootstrap Loader
 * Loads table_settings, Services, Middleware, and Auth layers in deterministic order.
 */

declare(strict_types=1);

if (defined('SECUREDOCS_BOOTSTRAPPED')) {
    return;
}
define('SECUREDOCS_BOOTSTRAPPED', true);

$rootDir = dirname(__DIR__);

// 1. Table Settings & Configuration
require_once $rootDir . '/table_settings/app_config.php';
require_once $rootDir . '/table_settings/database.php';
require_once $rootDir . '/table_settings/mail_config.php';
require_once $rootDir . '/table_settings/table_config.php';

// 2. Core Helper & Audit Services
require_once $rootDir . '/Services/UiHelperService.php';
require_once $rootDir . '/Services/AuditLoggerService.php';
require_once $rootDir . '/Services/PrivacyMaskingService.php';
require_once $rootDir . '/Services/RateLimiterService.php';
require_once $rootDir . '/Services/MailerService.php';
require_once $rootDir . '/Services/OtpService.php';

// 3. HTTP & Request Middleware
require_once $rootDir . '/Middleware/SecurityHeadersMiddleware.php';
require_once $rootDir . '/Middleware/CsrfMiddleware.php';

// 4. Authentication & Role Permissions
require_once $rootDir . '/Auth/RolePermissions.php';
require_once $rootDir . '/Services/SessionRegistryService.php';
require_once $rootDir . '/Auth/SessionAuth.php';
require_once $rootDir . '/Middleware/AuthMiddleware.php';

// 5. Domain Services
require_once $rootDir . '/Services/FileSecurityService.php';
require_once $rootDir . '/Services/DocumentService.php';
require_once $rootDir . '/Services/UserService.php';
require_once $rootDir . '/Services/ExportService.php';
require_once $rootDir . '/Services/ReportService.php';
require_once $rootDir . '/Services/DashboardService.php';
