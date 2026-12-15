<?php
/**
 * SecureDocs - Pure-PHP SMTP Mailer Service (Gmail STARTTLS / SSL)
 * Zero external dependencies; uses PHP's built-in openssl & stream sockets.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Checks whether Gmail SMTP credentials are configured (not blank or placeholder).
 */
function mailer_is_configured(): bool
{
    $user = trim((string) MAIL_USERNAME);
    $pass = trim((string) MAIL_PASSWORD);

    if ($user === '' || $pass === '') {
        return false;
    }
    if (str_contains($user, 'your-gmail') || str_contains($pass, 'xxxx') || str_contains($pass, 'your-16-char')) {
        return false;
    }
    return filter_var($user, FILTER_VALIDATE_EMAIL) !== false;
}

/**
 * Reads a full (potentially multi-line) SMTP response and validates expected code(s).
 *
 * @param resource $socket
 * @param int[]    $expectedCodes
 */
function smtp_expect($socket, array $expectedCodes, string &$lastResponse = ''): bool
{
    $response = '';
    while (($line = fgets($socket, 1024)) !== false) {
        $response .= $line;
        if (strlen($line) < 4 || $line[3] !== '-') {
            break;
        }
    }
    $lastResponse = trim($response);
    if ($lastResponse === '') {
        return false;
    }
    $code = (int) substr($lastResponse, 0, 3);
    return in_array($code, $expectedCodes, true);
}

/**
 * Sends a single SMTP command and asserts the expected response code(s).
 *
 * @param resource $socket
 * @param int[]    $expectedCodes
 */
function smtp_command($socket, string $command, array $expectedCodes, string &$lastResponse = ''): bool
{
    if (fwrite($socket, $command . "\r\n") === false) {
        $lastResponse = 'Failed to write to SMTP socket.';
        return false;
    }
    return smtp_expect($socket, $expectedCodes, $lastResponse);
}

/**
 * Sends an HTML + plain-text email over SMTP (Gmail STARTTLS / SSL).
 *
 * @return array{ok: bool, error?: string}
 */
function send_smtp_email(string $toEmail, string $toName, string $subject, string $htmlBody, string $textBody = ''): array
{
    if (!mailer_is_configured()) {
        return [
            'ok'    => false,
            'error' => 'Gmail SMTP is not configured. Update table_settings/mail_config.local.php with your Gmail address and App Password.',
        ];
    }

    if (!filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
        return ['ok' => false, 'error' => 'Recipient email address is invalid.'];
    }

    $host = (string) MAIL_HOST;
    $port = (int) MAIL_PORT;
    $encryption = strtolower((string) MAIL_ENCRYPTION);
    $timeout = (int) MAIL_TIMEOUT_SECONDS;

    $remote = ($encryption === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $context = stream_context_create([
        'ssl' => [
            'verify_peer'       => true,
            'verify_peer_name'  => true,
            'allow_self_signed' => false,
        ],
    ]);

    $errno = 0;
    $errstr = '';
    $socket = @stream_socket_client($remote, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
    if (!is_resource($socket)) {
        error_log(sprintf('[SecureDocs Mailer] Connection failed to %s: (%d) %s', $remote, $errno, $errstr));
        return ['ok' => false, 'error' => 'Unable to connect to the mail server. Check your internet connection and SMTP settings.'];
    }

    stream_set_timeout($socket, $timeout);
    $resp = '';

    $fail = static function (string $msg) use ($socket, &$resp): array {
        error_log('[SecureDocs Mailer] ' . $msg . ($resp !== '' ? ' | SMTP: ' . $resp : ''));
        @fclose($socket);
        return ['ok' => false, 'error' => $msg];
    };

    if (!smtp_expect($socket, [220], $resp)) {
        return $fail('Mail server did not respond with a ready greeting.');
    }

    $ehloHost = $_SERVER['SERVER_NAME'] ?? 'localhost';
    if (!smtp_command($socket, 'EHLO ' . $ehloHost, [250], $resp)) {
        return $fail('SMTP EHLO handshake failed.');
    }

    if ($encryption === 'tls') {
        if (!smtp_command($socket, 'STARTTLS', [220], $resp)) {
            return $fail('SMTP STARTTLS negotiation failed.');
        }
        if (!@stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
            return $fail('Failed to enable TLS encryption for SMTP.');
        }
        if (!smtp_command($socket, 'EHLO ' . $ehloHost, [250], $resp)) {
            return $fail('SMTP EHLO after STARTTLS failed.');
        }
    }

    if (!smtp_command($socket, 'AUTH LOGIN', [334], $resp)) {
        return $fail('SMTP AUTH LOGIN not accepted.');
    }
    if (!smtp_command($socket, base64_encode((string) MAIL_USERNAME), [334], $resp)) {
        return $fail('SMTP username rejected.');
    }
    $cleanPass = str_replace(' ', '', (string) MAIL_PASSWORD);
    if (!smtp_command($socket, base64_encode($cleanPass), [235], $resp)) {
        return $fail('Gmail SMTP authentication failed. Verify your Gmail address and 16-character App Password.');
    }

    $fromEmail = (string) MAIL_FROM_ADDRESS;
    $fromName = str_replace(["\r", "\n"], '', (string) MAIL_FROM_NAME);
    $safeToName = str_replace(["\r", "\n"], '', $toName);
    $safeSubject = str_replace(["\r", "\n"], '', $subject);

    if (!smtp_command($socket, 'MAIL FROM:<' . $fromEmail . '>', [250], $resp)) {
        return $fail('SMTP MAIL FROM rejected.');
    }
    if (!smtp_command($socket, 'RCPT TO:<' . $toEmail . '>', [250, 251], $resp)) {
        return $fail('SMTP RCPT TO rejected for recipient ' . $toEmail . '.');
    }
    if (!smtp_command($socket, 'DATA', [354], $resp)) {
        return $fail('SMTP DATA command rejected.');
    }

    $boundary = 'sd_' . bin2hex(random_bytes(12));
    $plain = $textBody !== '' ? $textBody : strip_tags($htmlBody);

    $headers = [
        'Date: ' . date('r'),
        'From: "' . addslashes($fromName) . '" <' . $fromEmail . '>',
        'To: "' . addslashes($safeToName) . '" <' . $toEmail . '>',
        'Subject: =?UTF-8?B?' . base64_encode($safeSubject) . '?=',
        'MIME-Version: 1.0',
        'Content-Type: multipart/alternative; boundary="' . $boundary . '"',
    ];

    $message = implode("\r\n", $headers) . "\r\n\r\n"
        . '--' . $boundary . "\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode($plain)) . "\r\n"
        . '--' . $boundary . "\r\n"
        . "Content-Type: text/html; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode($htmlBody)) . "\r\n"
        . '--' . $boundary . "--\r\n.";

    if (!smtp_command($socket, $message, [250], $resp)) {
        return $fail('SMTP message delivery failed.');
    }

    smtp_command($socket, 'QUIT', [221, 250], $resp);
    @fclose($socket);

    return ['ok' => true];
}
