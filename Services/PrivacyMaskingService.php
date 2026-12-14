<?php
/**
 * SecureDocs - Role-Based Privacy Masking & Device Fingerprinting Service
 *
 * Masks sensitive actor identifiers and IP addresses server-side according to role,
 * ensuring non-administrators never receive unmasked peer usernames or full host IPs.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Masks an IPv4/IPv6 address according to the viewer's role and panel context.
 * Security rationale: Non-admin roles only need coarse origin visibility without host-level enumeration.
 */
function mask_ip_address(?string $ip, string $role = 'Employee', bool $isAccountPanel = false): string
{
    $raw = trim((string) ($ip ?? ''));
    if ($raw === '') {
        return '—';
    }

    if (filter_var($raw, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $parts = explode('.', $raw);
        if ($isAccountPanel || $role === 'System Administrator') {
            return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.***';
        }
        return $parts[0] . '.***.***.' . $parts[3];
    }

    if (filter_var($raw, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $segments = explode(':', $raw);
        $head = $segments[0] !== '' ? $segments[0] : 'fe80';
        return $head . ':****:****:****';
    }

    return '***.***.***.***';
}

/**
 * Masks an actor username for dashboard feeds unless the viewer is a System Administrator
 * or the event belongs to the signed-in user themselves.
 */
function mask_actor_for_role(?string $username, ?int $actorUserId, array $viewer): string
{
    $name = trim((string) ($username ?? ''));
    if ($name === '') {
        return 'system';
    }

    $viewerId = (int) ($viewer['user_id'] ?? 0);
    if ($actorUserId !== null && $actorUserId > 0 && $actorUserId === $viewerId) {
        return $name . ' (You)';
    }

    if (($viewer['role'] ?? '') === 'System Administrator') {
        return $name;
    }

    // Preserve short prefix + mask internal characters per dot/hyphen segment
    $segments = preg_split('/([._-])/', $name, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [$name];
    $masked = '';
    foreach ($segments as $seg) {
        if ($seg === '.' || $seg === '_' || $seg === '-') {
            $masked .= $seg;
            continue;
        }
        $len = mb_strlen($seg);
        if ($len <= 2) {
            $masked .= str_repeat('*', $len);
        } else {
            $masked .= mb_substr($seg, 0, 2) . str_repeat('*', min(5, $len - 2));
        }
    }
    return $masked;
}

/**
 * Parses a User-Agent header into concise OS, browser, and display label strings.
 *
 * @return array{device_label: string, browser: string, os: string}
 */
function parse_user_agent_device(?string $ua): array
{
    $raw = (string) ($ua ?? '');
    if ($raw === '' || $raw === 'Seed Initialization') {
        return [
            'device_label' => 'Automated Policy Agent',
            'browser'      => 'System',
            'os'           => 'Server',
        ];
    }

    $os = 'Unknown OS';
    if (stripos($raw, 'Windows NT 10') !== false) {
        $os = 'Windows 10/11';
    } elseif (stripos($raw, 'iPad') !== false) {
        $os = 'iPadOS';
    } elseif (stripos($raw, 'iPhone') !== false) {
        $os = 'iOS';
    } elseif (stripos($raw, 'Android') !== false) {
        $os = 'Android';
    } elseif (stripos($raw, 'Macintosh') !== false || stripos($raw, 'Mac OS X') !== false) {
        $os = 'macOS';
    } elseif (stripos($raw, 'Ubuntu') !== false) {
        $os = 'Ubuntu Linux';
    } elseif (stripos($raw, 'Linux') !== false) {
        $os = 'Linux';
    }

    $browser = 'Web Browser';
    if (preg_match('/Edg\/(\d+)/i', $raw, $m)) {
        $browser = 'Edge ' . $m[1];
    } elseif (preg_match('/Chrome\/(\d+)/i', $raw, $m) && stripos($raw, 'Edg') === false) {
        $browser = 'Chrome ' . $m[1];
    } elseif (preg_match('/Firefox\/(\d+)/i', $raw, $m)) {
        $browser = 'Firefox ' . $m[1];
    } elseif (preg_match('/Version\/(\d+).*Safari/i', $raw, $m)) {
        $browser = 'Safari ' . $m[1];
    }

    return [
        'device_label' => $os . ' · ' . $browser,
        'browser'      => $browser,
        'os'           => $os,
    ];
}
