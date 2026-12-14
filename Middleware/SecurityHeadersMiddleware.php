<?php
/**
 * SecureDocs - HTTP Security Headers Middleware
 * Applies strict Content Security Policy (zero unsafe-inline), anti-clickjacking,
 * MIME-sniffing protection, and cache control for sensitive responses.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_LOADED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Sends baseline HTTP security headers for every page response.
 *
 * @param bool $noStore Prevent browser/proxy caching (true for authenticated pages)
 */
function send_security_headers(bool $noStore = true): void
{
    if (headers_sent()) {
        return;
    }

    // Remove PHP version disclosure header
    header_remove('X-Powered-By');

    // Strict Content Security Policy: self-hosted assets only, no inline scripts/styles, no external CDNs
    $csp = implode('; ', [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
    ]);
    header('Content-Security-Policy: ' . $csp);

    // Legacy clickjacking and MIME sniffing protection
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');

    // Send HSTS only when actively served over HTTPS
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }

    if ($noStore) {
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('Expires: Thu, 01 Jan 1970 00:00:00 GMT');
    }
}
