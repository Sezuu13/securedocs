<?php
/**
 * SecureDocs - Authenticated Layout Header (Sidebar + Topbar)
 * Zero external CDNs; inline SVG icons; strict CSP compatible.
 */

declare(strict_types=1);

$pageTitle = $pageTitle ?? 'Dashboard';
$activeNav = $activeNav ?? 'dashboard';
$user = $currentUser ?? current_user();
$flashMessages = flash_consume();
$remainingTimeout = SESSION_TIMEOUT_SECONDS;
if (isset($_SESSION['last_activity'])) {
    $elapsed = time() - (int) $_SESSION['last_activity'];
    $remainingTimeout = max(0, SESSION_TIMEOUT_SECONDS - $elapsed);
}
$userInitials = '';
if ($user !== null) {
    $parts = preg_split('/\s+/', trim((string) $user['full_name'])) ?: [];
    foreach (array_slice($parts, 0, 2) as $p) {
        $userInitials .= strtoupper(substr($p, 0, 1));
    }
}
$initialTheme = '';
if ($user !== null && !empty($user['theme_preference']) && in_array($user['theme_preference'], ['light', 'dark'], true)) {
    $initialTheme = (string) $user['theme_preference'];
} elseif (!empty($_SESSION['theme']) && in_array($_SESSION['theme'], ['light', 'dark'], true)) {
    $initialTheme = (string) $_SESSION['theme'];
} elseif (!empty($_COOKIE['securedocs_theme']) && in_array($_COOKIE['securedocs_theme'], ['light', 'dark'], true)) {
    $initialTheme = (string) $_COOKIE['securedocs_theme'];
}
?>
<!DOCTYPE html>
<html lang="en"<?= $initialTheme !== '' ? ' data-theme="' . e($initialTheme) . '"' : '' ?>>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="<?= e(csrf_token()) ?>">
    <title><?= e($pageTitle) ?> — <?= e(APP_NAME) ?></title>
    <script src="<?= e(app_url('assets/js/theme-init.js')) ?>"></script>
    <link rel="stylesheet" href="<?= e(app_url('assets/css/style.css')) ?>">
</head>
<body class="app-body"
      data-session-remaining="<?= e($remainingTimeout) ?>"
      data-session-warning="<?= e(SESSION_WARNING_SECONDS) ?>"
      data-keepalive-url="<?= e(app_url('keepalive.php')) ?>"
      data-theme-url="<?= e(app_url('api/theme.php')) ?>"
      data-logout-url="<?= e(app_url('login.php?reason=timeout')) ?>"
      data-base-url="<?= e(BASE_URL) ?>">

<a href="#mainContent" class="skip-link">Skip to main content</a>

<div class="app-shell">
    <!-- Sidebar Navigation -->
    <aside class="sidebar" id="sidebar" aria-label="Primary Navigation">
        <div class="sidebar-brand">
            <div class="brand-logo"><?= svg_icon('shield', 'icon-md') ?></div>
            <div class="brand-text">
                <span class="brand-name"><?= e(APP_NAME) ?></span>
                <span class="brand-sub">IAS Security Portal</span>
            </div>
        </div>

        <nav class="sidebar-nav">
            <div class="nav-group-label">Core Workspace</div>
            <a href="<?= e(app_url('index.php')) ?>"
               class="nav-link <?= $activeNav === 'dashboard' ? 'is-active' : '' ?>">
                <?= svg_icon('home') ?>
                <span>Dashboard</span>
            </a>
            <a href="<?= e(app_url('documents/index.php')) ?>"
               class="nav-link <?= $activeNav === 'documents' ? 'is-active' : '' ?>">
                <?= svg_icon('file') ?>
                <span>Document Vault</span>
            </a>
            <?php if ($user !== null && $user['role'] !== 'Auditor'): ?>
            <a href="<?= e(app_url('documents/upload.php')) ?>"
               class="nav-link <?= $activeNav === 'upload' ? 'is-active' : '' ?>">
                <?= svg_icon('upload') ?>
                <span>Upload Document</span>
            </a>
            <?php endif; ?>
            <a href="<?= e(app_url('documents/verify_integrity.php')) ?>"
               class="nav-link <?= $activeNav === 'integrity' ? 'is-active' : '' ?>">
                <?= svg_icon('check') ?>
                <span>Integrity Checks</span>
            </a>

            <?php if ($user !== null && can_view_audit_logs($user)): ?>
            <div class="nav-group-label">Security &amp; Governance</div>
            <a href="<?= e(app_url('admin/audit_logs.php')) ?>"
               class="nav-link <?= $activeNav === 'audit_logs' ? 'is-active' : '' ?>">
                <?= svg_icon('alert') ?>
                <span>Security Monitoring</span>
            </a>
            <a href="<?= e(app_url('admin/reports.php')) ?>"
               class="nav-link <?= $activeNav === 'reports' ? 'is-active' : '' ?>">
                <?= svg_icon('chart') ?>
                <span>Audit &amp; Access Reports</span>
            </a>
            <?php endif; ?>

            <?php if ($user !== null && can_manage_users($user)): ?>
            <a href="<?= e(app_url('admin/users.php')) ?>"
               class="nav-link <?= $activeNav === 'users' ? 'is-active' : '' ?>">
                <?= svg_icon('users') ?>
                <span>User Management</span>
            </a>
            <?php endif; ?>

            <div class="nav-group-label">Account</div>
            <a href="<?= e(app_url('profile.php')) ?>"
               class="nav-link <?= $activeNav === 'profile' ? 'is-active' : '' ?>">
                <?= svg_icon('user') ?>
                <span>My Profile &amp; Security</span>
            </a>
            <?php if ($user !== null && in_array($user['role'], ['System Administrator', 'Department Manager', 'Document Officer', 'Auditor'], true)): ?>
            <a href="<?= e(app_url('documents/system_logs.php')) ?>"
               class="nav-link <?= $activeNav === 'system_logs' || $activeNav === 'dept_activity' ? 'is-active' : '' ?>">
                <?= svg_icon('activity') ?>
                <span>System Logs</span>
            </a>
            <?php endif; ?>
        </nav>

        <?php if ($user !== null): ?>
        <div class="sidebar-footer">
            <div class="sidebar-user">
                <?= render_user_avatar($user, 'avatar-sm') ?>
                <div class="sidebar-user-meta">
                    <div class="user-display-name"><?= e($user['full_name']) ?></div>
                    <div class="user-display-role"><?= e($user['role']) ?></div>
                </div>
            </div>
            <form method="post" action="<?= e(app_url('logout.php')) ?>" class="logout-form">
                <?= csrf_field() ?>
                <button type="submit" class="btn-sidebar-logout">
                    <?= svg_icon('logout') ?>
                    <span>Sign Out</span>
                </button>
            </form>
        </div>
        <?php endif; ?>
    </aside>

    <!-- Main Area -->
    <div class="app-main">
        <header class="topbar">
            <div class="topbar-left">
                <button type="button" class="mobile-menu-btn" id="mobileMenuBtn" aria-label="Toggle navigation">
                    <span></span><span></span><span></span>
                </button>
                <div class="topbar-title-group">
                    <h1 class="page-heading"><?= e($pageTitle) ?></h1>
                    <?php if (!empty($pageSubtitle)): ?>
                        <p class="page-subheading"><?= e($pageSubtitle) ?></p>
                    <?php endif; ?>
                </div>
            </div>
            <?php if ($user !== null): ?>
            <div class="topbar-right">
                <button type="button" class="btn-icon-toggle btn-icon-circle" id="themeToggleBtn" aria-label="Switch to dark theme" aria-pressed="false" title="Toggle light/dark theme">
                    <span class="theme-icon-sun"><?= svg_icon('sun', 'icon-xs') ?></span>
                    <span class="theme-icon-moon"><?= svg_icon('moon', 'icon-xs') ?></span>
                </button>
                <div class="header-pill header-pill--scope" title="Current department scope">
                    <span class="header-pill-label">Department</span>
                    <strong class="header-pill-value"><?= e($user['role'] === 'System Administrator' || $user['role'] === 'Auditor' ? 'ALL' : $user['department_code']) ?></strong>
                </div>
                <?php if ($user['role'] !== 'Auditor'): ?>
                <a href="<?= e(app_url('documents/upload.php')) ?>" class="btn-header-cta">
                    <?= svg_icon('upload', 'icon-xs') ?>
                    <span>Upload Doc</span>
                </a>
                <?php else: ?>
                <a href="<?= e(app_url('admin/reports.php')) ?>" class="btn-header-cta">
                    <?= svg_icon('download', 'icon-xs') ?>
                    <span>Audit Reports</span>
                </a>
                <?php endif; ?>
                <div class="user-menu" id="headerUserMenu">
                    <button type="button"
                            class="user-menu-trigger user-menu-trigger--pill"
                            id="userMenuTrigger"
                            aria-haspopup="menu"
                            aria-expanded="false"
                            aria-controls="userMenuDropdown">
                        <?= render_user_avatar($user, 'avatar-xs') ?>
                        <span class="user-menu-text">
                            <span class="user-menu-name"><?= e($user['full_name']) ?></span>
                            <span class="user-menu-status">Signed in</span>
                        </span>
                        <span class="user-menu-caret" aria-hidden="true">&#9662;</span>
                    </button>
                    <div class="user-menu-dropdown is-hidden" id="userMenuDropdown" role="menu" aria-labelledby="userMenuTrigger">
                        <div class="user-menu-summary">
                            <div class="user-menu-summary-name"><?= e($user['full_name']) ?></div>
                            <div class="user-menu-summary-meta">
                                <?= render_badge('role', (string) $user['role']) ?>
                                <?= render_badge('dept', (string) $user['department_code']) ?>
                            </div>
                        </div>
                        <a href="<?= e(app_url('profile.php')) ?>" class="user-menu-item" role="menuitem">
                            <?= svg_icon('user', 'icon-xs') ?>
                            <span>My Profile &amp; Security</span>
                        </a>
                        <form method="post" action="<?= e(app_url('logout.php')) ?>" class="user-menu-logout-form">
                            <?= csrf_field() ?>
                            <button type="submit" class="user-menu-item user-menu-item--danger" role="menuitem">
                                <?= svg_icon('logout', 'icon-xs') ?>
                                <span>Sign Out</span>
                            </button>
                        </form>
                    </div>
                </div>
            </div>
            <?php endif; ?>
        </header>

        <main class="content-area" id="mainContent" tabindex="-1">
            <?php foreach ($flashMessages as $flash): ?>
                <div class="alert alert-<?= e($flash['type']) ?>" role="alert">
                    <span class="alert-text"><?= e($flash['message']) ?></span>
                    <button type="button" class="alert-dismiss" data-dismiss-alert aria-label="Dismiss notification">&times;</button>
                </div>
            <?php endforeach; ?>
