<?php
/**
 * SecureDocs - UI Escaping, Routing, Flash Messaging & SVG Icon Service
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Escapes untrusted text for safe HTML output (XSS Prevention).
 */
function e(mixed $value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Builds an application URL rooted at BASE_URL.
 */
function app_url(string $path = ''): string
{
    $clean = ltrim($path, '/');
    return BASE_URL . ($clean === '' ? '/' : '/' . $clean);
}

/**
 * Performs a safe internal redirect and halts execution.
 */
function redirect_to(string $path): never
{
    header('Location: ' . app_url($path));
    exit;
}

/**
 * Stores a one-time flash message in the user session.
 */
function flash_set(string $type, string $message): void
{
    if (!isset($_SESSION['flash_messages']) || !is_array($_SESSION['flash_messages'])) {
        $_SESSION['flash_messages'] = [];
    }
    $_SESSION['flash_messages'][] = [
        'type'    => in_array($type, ['success', 'error', 'warning', 'info'], true) ? $type : 'info',
        'message' => $message,
    ];
}

/**
 * Retrieves and clears all pending flash messages.
 *
 * @return array<int, array{type:string, message:string}>
 */
function flash_consume(): array
{
    $messages = $_SESSION['flash_messages'] ?? [];
    unset($_SESSION['flash_messages']);
    return is_array($messages) ? $messages : [];
}

/**
 * Returns inline SVG icon markup for consistent crisp local iconography (no CDN icons).
 */
function svg_icon(string $name, string $class = 'icon'): string
{
    $paths = [
        'shield'   => '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
        'home'     => '<path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>',
        'file'     => '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
        'upload'   => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>',
        'download' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
        'lock'     => '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        'unlock'   => '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
        'users'    => '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
        'activity' => '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
        'chart'    => '<line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/>',
        'history'  => '<polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/>',
        'check'    => '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
        'alert'    => '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
        'user'     => '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
        'logout'   => '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
        'key'      => '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
        'search'   => '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
        'edit'     => '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>',
        'trash'    => '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
        'archive'  => '<polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/>',
        'print'    => '<polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/>',
        'eye'          => '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
        'copy'         => '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
        'sun'          => '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>',
        'moon'         => '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
        'refresh'      => '<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
        'table'        => '<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="3" y1="15" x2="21" y2="15"/><line x1="9" y1="3" x2="9" y2="21"/>',
        'clock'        => '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
        'x_circle'     => '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
        'arrow_right'  => '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
    ];

    $inner = $paths[$name] ?? $paths['file'];
    return '<svg class="' . e($class) . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $inner . '</svg>';
}

/**
 * Formats a MySQL DATETIME string as a concise human-readable relative label.
 */
function format_relative_time(?string $dt): string
{
    if ($dt === null || $dt === '') {
        return 'Never';
    }
    $ts = strtotime($dt);
    if ($ts === false) {
        return $dt;
    }
    $diff = time() - $ts;
    if ($diff < 0) {
        $abs = abs($diff);
        if ($abs < 3600) {
            return 'in ' . max(1, (int) floor($abs / 60)) . 'm';
        }
        if ($abs < 86400) {
            return 'in ' . max(1, (int) floor($abs / 3600)) . 'h';
        }
        return 'in ' . max(1, (int) floor($abs / 86400)) . 'd';
    }
    if ($diff < 60) {
        return 'Just now';
    }
    if ($diff < 3600) {
        return (int) floor($diff / 60) . 'm ago';
    }
    if ($diff < 86400) {
        return (int) floor($diff / 3600) . 'h ago';
    }
    if ($diff < 604800) {
        return (int) floor($diff / 86400) . 'd ago';
    }
    return date('Y-m-d H:i', $ts);
}

/**
 * Reusable accessible badge component (fixed height 22px, icon + text, never color alone).
 *
 * @param string $kind One of: classification, status, integrity, severity, role, dept
 * @param string $value Raw value (e.g. 'Restricted', 'CRITICAL', 'Verified', 'IT')
 * @param string|null $label Optional display text override
 */
function render_badge(string $kind, string $value, ?string $label = null): string
{
    $text = $label ?? $value;
    $kindClass = 'badge--' . preg_replace('/[^a-z]/', '', strtolower($kind));
    $toneClass = 'badge-neutral';
    $icon = 'file';

    switch ($kind) {
        case 'classification':
            $toneClass = classification_badge_class($value);
            $icon = match ($value) {
                'Public'       => 'eye',
                'Internal'     => 'file',
                'Confidential' => 'lock',
                'Restricted'   => 'shield',
                default        => 'file',
            };
            break;
        case 'integrity':
            $toneClass = integrity_badge_class($value);
            $icon = match ($value) {
                'Verified'    => 'check',
                'Compromised' => 'alert',
                default       => 'clock',
            };
            break;
        case 'severity':
            $toneClass = severity_badge_class($value);
            $icon = match ($value) {
                'CRITICAL' => 'x_circle',
                'WARNING'  => 'alert',
                default    => 'check',
            };
            break;
        case 'status':
            $toneClass = status_badge_class($value);
            $icon = match ($value) {
                'Active'      => 'check',
                'Locked'      => 'lock',
                'Quarantined' => 'alert',
                'Archived'    => 'archive',
                'Deleted'     => 'trash',
                default       => 'clock',
            };
            break;
        case 'role':
            $toneClass = 'badge-role';
            $icon = match ($value) {
                'System Administrator' => 'shield',
                'Auditor'              => 'eye',
                'Department Manager'   => 'users',
                'Document Officer'     => 'check',
                default                => 'user',
            };
            break;
        case 'dept':
            $toneClass = 'badge-dept';
            $icon = 'table';
            break;
    }

    return '<span class="badge ' . e($kindClass) . ' ' . e($toneClass) . '">'
        . svg_icon($icon, 'icon-xs')
        . '<span>' . e($text) . '</span>'
        . '</span>';
}

/**
 * Computes deterministic initials and color index (0..5) for avatar fallback.
 *
 * @return array{initials:string, palette_idx:int}
 */
function avatar_fallback_meta(string $fullName): array
{
    $parts = preg_split('/\s+/', trim($fullName)) ?: [];
    $initials = '';
    foreach (array_slice($parts, 0, 2) as $p) {
        $initials .= strtoupper(substr($p, 0, 1));
    }
    if ($initials === '') {
        $initials = 'SD';
    }
    $hash = crc32(strtolower(trim($fullName)));
    return [
        'initials'    => $initials,
        'palette_idx' => (int) (abs($hash) % 6),
    ];
}

/**
 * Renders a circular user avatar (uploaded photo via authenticated avatar.php, or initials fallback).
 *
 * @param array<string, mixed> $user
 */
function render_user_avatar(array $user, string $sizeClass = 'avatar-sm'): string
{
    $name = (string) ($user['full_name'] ?? 'User');
    $uid = (int) ($user['user_id'] ?? 0);
    $avatarPath = (string) ($user['avatar_path'] ?? '');
    $updatedAt = (string) ($user['avatar_updated_at'] ?? '');

    if ($uid > 0 && $avatarPath !== '') {
        $ver = $updatedAt !== '' ? (string) strtotime($updatedAt) : '1';
        $src = app_url('avatar.php?u=' . $uid . '&v=' . urlencode($ver));
        return '<span class="avatar-circle ' . e($sizeClass) . '">'
            . '<img src="' . e($src) . '" alt="' . e($name) . '" class="avatar-img" loading="lazy">'
            . '</span>';
    }

    $meta = avatar_fallback_meta($name);
    return '<span class="avatar-circle ' . e($sizeClass) . ' avatar-tone-' . $meta['palette_idx'] . '" aria-hidden="true">'
        . e($meta['initials'])
        . '</span>';
}
