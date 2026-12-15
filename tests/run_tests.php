<?php
/**
 * SecureDocs - Complete Automated Security & Functional Walkthrough Suite (CLI Only)
 *
 * Executes 32 end-to-end test cases and exports the live results to TEST_CASES.xlsx.
 *
 * Usage:
 *   C:\xampp\php\php.exe tests\run_tests.php
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI execution only.');
}

// Provide minimal server/session context before bootstrapping
$_SERVER['REMOTE_ADDR']     = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
$_SERVER['HTTP_USER_AGENT'] = $_SERVER['HTTP_USER_AGENT'] ?? 'SecureDocs-TestRunner/1.0';
$_SERVER['REQUEST_URI']     = '/tests/run_tests.php';

require_once dirname(__DIR__) . '/includes/bootstrap.php';

if (session_status() !== PHP_SESSION_ACTIVE) {
    @session_start();
}

final class TestRunner
{
    private int $passed = 0;
    private int $failed = 0;
    /** @var array<int, array<int, string>> */
    private array $rows = [];

    public function run(
        string $id,
        string $category,
        string $name,
        string $preconditions,
        string $expected,
        callable $fn
    ): void {
        $executedAt = date('Y-m-d H:i:s');
        try {
            $detail = (string) ($fn() ?? 'OK');
            $this->passed++;
            $this->rows[] = [$id, $category, $name, $preconditions, $expected, $detail, 'PASS', $executedAt];
            echo sprintf("[PASS] %-12s %s (%s)\n", $id, $name, $detail);
        } catch (Throwable $e) {
            $this->failed++;
            $this->rows[] = [$id, $category, $name, $preconditions, $expected, $e->getMessage(), 'FAIL', $executedAt];
            echo sprintf("[FAIL] %-12s %s -> %s\n", $id, $name, $e->getMessage());
        }
    }

    public function assertTrue(bool $cond, string $msg): void
    {
        if (!$cond) {
            throw new RuntimeException($msg);
        }
    }

    public function assertFalse(bool $cond, string $msg): void
    {
        if ($cond) {
            throw new RuntimeException($msg);
        }
    }

    public function assertEquals(mixed $expected, mixed $actual, string $msg): void
    {
        if ($expected !== $actual) {
            throw new RuntimeException(sprintf(
                '%s (expected: %s, got: %s)',
                $msg,
                var_export($expected, true),
                var_export($actual, true)
            ));
        }
    }

    /**
     * @return array<int, array<int, string>>
     */
    public function getRows(): array
    {
        return $this->rows;
    }

    public function getPassed(): int
    {
        return $this->passed;
    }

    public function getFailed(): int
    {
        return $this->failed;
    }

    public function summary(): int
    {
        $total = $this->passed + $this->failed;
        echo str_repeat('-', 72) . "\n";
        echo sprintf("Total: %d | Passed: %d | Failed: %d\n", $total, $this->passed, $this->failed);
        return $this->failed > 0 ? 1 : 0;
    }
}

/**
 * Helper to fetch HTTP status, headers, and body from local Apache without throwing on 4xx/5xx.
 *
 * @return array{status: int, headers: string, body: string, cookies: string}
 */
function http_request_local(string $url, string $method = 'GET', array $postData = [], string $cookie = ''): array
{
    $headerLines = [];
    if ($cookie !== '') {
        $headerLines[] = 'Cookie: ' . $cookie;
    }

    $opts = [
        'http' => [
            'method'          => $method,
            'ignore_errors'   => true,
            'follow_location' => 0,
            'timeout'         => 5,
        ],
    ];

    if ($method === 'POST') {
        $headerLines[] = 'Content-Type: application/x-www-form-urlencoded';
        $opts['http']['content'] = http_build_query($postData);
    }

    if (!empty($headerLines)) {
        $opts['http']['header'] = implode("\r\n", $headerLines);
    }

    $ctx = stream_context_create($opts);
    $body = @file_get_contents($url, false, $ctx);
    $rawHeaders = $http_response_header ?? [];
    $statusLine = $rawHeaders[0] ?? '';
    $status = 0;
    if (preg_match('/HTTP\/\S+\s+(\d{3})/', $statusLine, $m)) {
        $status = (int) $m[1];
    }

    $cookies = [];
    foreach ($rawHeaders as $h) {
        if (stripos($h, 'Set-Cookie:') === 0) {
            $pair = trim(substr($h, strlen('Set-Cookie:')));
            $semi = strpos($pair, ';');
            $cookies[] = $semi !== false ? substr($pair, 0, $semi) : $pair;
        }
    }

    return [
        'status'  => $status,
        'headers' => implode("\n", $rawHeaders),
        'body'    => is_string($body) ? $body : '',
        'cookies' => implode('; ', $cookies),
    ];
}

/**
 * Builds a representative document record for RBAC matrix verification.
 *
 * @return array<string, mixed>
 */
function make_test_doc(int $id, string $classification, int $departmentId, int $uploadedBy = 3): array
{
    return [
        'document_id'     => $id,
        'document_code'   => sprintf('DOC-TEST-%04d', $id),
        'title'           => 'Test Document ' . $id,
        'classification'  => $classification,
        'department_id'   => $departmentId,
        'owner_user_id'   => $uploadedBy,
        'uploaded_by'     => $uploadedBy,
        'status'          => 'Active',
        'is_soft_deleted' => 0,
    ];
}

$t   = new TestRunner();
$pdo = get_db();

// Preload seeded users from MariaDB
$usersByName = [];
foreach ($pdo->query('SELECT * FROM users')->fetchAll() as $u) {
    $usersByName[$u['username']] = $u;
}

// Representative documents across all 4 classification tiers & departments
// Departments in DB: 1=IT, 3=FIN, 4=OPS, 5=LEG
$docPublic      = make_test_doc(9001, 'Public', 1, 3);
$docFinInternal = make_test_doc(9002, 'Internal', 3, 2);
$docItInternal  = make_test_doc(9003, 'Internal', 1, 3);
$docFinConf     = make_test_doc(9004, 'Confidential', 3, 2);
$docItConf      = make_test_doc(9005, 'Confidential', 1, 3);
$docLegRestr    = make_test_doc(9006, 'Restricted', 5, 3);

echo "SecureDocs Complete Walkthrough Automated Test Suite\n";
echo str_repeat('=', 72) . "\n";

// =========================================================================
// 1. DATABASE & SCHEMA INTEGRITY
// =========================================================================

$t->run(
    'TC-DB-001',
    'Database & Schema',
    'PDO disables emulated prepares & uses exceptions',
    'Bootstrap database.php and call get_db()',
    'ATTR_EMULATE_PREPARES=false, ERRMODE=EXCEPTION',
    function () use ($t, $pdo) {
        $t->assertEquals(false, (bool) $pdo->getAttribute(PDO::ATTR_EMULATE_PREPARES), 'ATTR_EMULATE_PREPARES must be false');
        $t->assertEquals(PDO::ERRMODE_EXCEPTION, $pdo->getAttribute(PDO::ATTR_ERRMODE), 'ERRMODE must be EXCEPTION');
        return 'EMULATE_PREPARES=false, ERRMODE=EXCEPTION';
    }
);

$t->run(
    'TC-DB-002',
    'Database & Schema',
    'All 7 core InnoDB tables exist in securedocs',
    'MariaDB securedocs database imported',
    'departments, users, documents, document_versions, document_permissions, login_attempts, audit_logs exist',
    function () use ($t, $pdo) {
        $expected = ['departments', 'users', 'documents', 'document_versions', 'document_permissions', 'login_attempts', 'audit_logs'];
        $tables = $pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
        foreach ($expected as $tbl) {
            $t->assertTrue(in_array($tbl, $tables, true), "Missing table: {$tbl}");
        }
        return count($expected) . '/7 core tables verified';
    }
);

$t->run(
    'TC-DB-003',
    'Database & Schema',
    'All 6 seeded accounts exist with valid BCRYPT hashes',
    'Seeded users table in MariaDB',
    'All 6 accounts match expected roles, statuses, and password_verify()',
    function () use ($t, $usersByName) {
        $creds = [
            'admin'         => ['Admin@Secure2026!', 'System Administrator', 'Active'],
            'mgr.finance'   => ['MgrFin@Secure2026!', 'Department Manager', 'Active'],
            'officer.docs'  => ['Officer@Secure2026!', 'Document Officer', 'Active'],
            'auditor.sec'   => ['Auditor@Secure2026!', 'Auditor', 'Active'],
            'emp.alice'     => ['Alice@Secure2026!', 'Employee', 'Active'],
            'inactive.user' => ['Inactive@Secure2026!', 'Employee', 'Inactive'],
        ];
        foreach ($creds as $uname => [$pw, $role, $status]) {
            $t->assertTrue(isset($usersByName[$uname]), "Missing seeded user: {$uname}");
            $u = $usersByName[$uname];
            $t->assertEquals($role, $u['role'], "Role mismatch for {$uname}");
            $t->assertEquals($status, $u['account_status'], "Status mismatch for {$uname}");
            $t->assertTrue(password_verify($pw, (string) $u['password_hash']), "BCRYPT verify failed for {$uname}");
        }
        return '6/6 accounts & BCRYPT hashes verified';
    }
);

$t->run(
    'TC-DB-004',
    'Database & Schema',
    'SQL Injection payload on username lookup returns 0 rows',
    "Payload: admin' OR '1'='1' -- ",
    'Parameterized query treats payload as literal string; 0 rows returned',
    function () use ($t, $pdo) {
        $stmt = $pdo->prepare('SELECT user_id FROM users WHERE username = :username LIMIT 1');
        $stmt->execute([':username' => "admin' OR '1'='1' -- "]);
        $row = $stmt->fetch();
        $t->assertFalse((bool) $row, 'SQL injection payload must not match any user');
        return '0 rows returned';
    }
);

$t->run(
    'TC-DB-005',
    'Database & Schema',
    'Immutable audit_logs triggers block UPDATE and DELETE',
    'Attempt UPDATE and DELETE on existing audit_logs row',
    'Both triggers raise SQLSTATE 45000 Security Violation',
    function () use ($t, $pdo) {
        $firstId = (int) $pdo->query('SELECT MIN(log_id) FROM audit_logs')->fetchColumn();
        $t->assertTrue($firstId > 0, 'Expected at least 1 row in audit_logs');

        $updateBlocked = false;
        try {
            $pdo->exec("UPDATE audit_logs SET description = 'tampered' WHERE log_id = {$firstId}");
        } catch (PDOException $e) {
            $updateBlocked = str_contains($e->getMessage(), 'immutable');
        }
        $t->assertTrue($updateBlocked, 'UPDATE trigger did not block modification');

        $deleteBlocked = false;
        try {
            $pdo->exec("DELETE FROM audit_logs WHERE log_id = {$firstId}");
        } catch (PDOException $e) {
            $deleteBlocked = str_contains($e->getMessage(), 'immutable');
        }
        $t->assertTrue($deleteBlocked, 'DELETE trigger did not block deletion');
        return 'UPDATE & DELETE blocked by triggers';
    }
);

// =========================================================================
// 2. AUTHENTICATION, LOCKOUT & LIVE LOGIN WALKTHROUGH
// =========================================================================

$t->run(
    'TC-AUTH-001',
    'Authentication & Lockout',
    'POST login.php without CSRF token is rejected with HTTP 403',
    'POST http://localhost/securedocs/login.php with missing csrf_token',
    'HTTP 403 Forbidden returned; login blocked',
    function () use ($t) {
        $res = http_request_local('http://localhost/securedocs/login.php', 'POST', [
            'username' => 'admin',
            'password' => 'Admin@Secure2026!',
        ]);
        $t->assertEquals(403, $res['status'], 'Missing CSRF token must return HTTP 403');
        return 'HTTP 403 Forbidden (CSRF blocked)';
    }
);

$t->run(
    'TC-AUTH-002',
    'Authentication & Lockout',
    'Live HTTP SQL Injection login attempt is rejected',
    "GET login.php for CSRF cookie, then POST admin' OR '1'='1' -- ",
    'Login rejected with Invalid username or password',
    function () use ($t) {
        $get = http_request_local('http://localhost/securedocs/login.php');
        $t->assertEquals(200, $get['status'], 'GET login.php failed');
        $t->assertTrue(preg_match('/name="csrf_token"\s+value="([a-f0-9]{64})"/', $get['body'], $m) === 1, 'CSRF token not found in login.php');
        $post = http_request_local(
            'http://localhost/securedocs/login.php',
            'POST',
            [
                'csrf_token' => $m[1],
                'username'   => "admin' OR '1'='1' -- ",
                'password'   => 'password123',
            ],
            $get['cookies']
        );
        $t->assertEquals(200, $post['status'], 'Expected HTTP 200 form re-render on failed login');
        $t->assertTrue(stripos($post['body'], 'Invalid username or password') !== false, 'Expected invalid credentials message');
        return 'HTTP SQLi rejected with Invalid username or password';
    }
);

$t->run(
    'TC-AUTH-003',
    'Authentication & Lockout',
    'Deactivated account (inactive.user) login is blocked',
    'attempt_user_login() with inactive.user / Inactive@Secure2026!',
    'Returns ok=false and blocks deactivated account',
    function () use ($t, $pdo) {
        $res = attempt_user_login($pdo, 'inactive.user', 'Inactive@Secure2026!');
        $t->assertFalse((bool) ($res['ok'] ?? false), 'Inactive user must not log in');
        $t->assertTrue(str_contains(strtolower((string) ($res['error'] ?? '')), 'deactivated') || str_contains(strtolower((string) ($res['error'] ?? '')), 'inactive'), 'Expected deactivated account message');
        return 'Blocked: ' . ($res['error'] ?? 'inactive');
    }
);

$t->run(
    'TC-AUTH-004',
    'Authentication & Lockout',
    'Brute-force 5-attempt lockout blocks even valid password until unlocked',
    '5 failed attempts on emp.alice, then 1 valid password attempt, then reset state',
    'Attempt #5 locks account; 6th valid attempt blocked while locked',
    function () use ($t, $pdo) {
        // Ensure clean baseline before test
        $pdo->prepare("UPDATE users SET failed_login_count = 0, locked_until = NULL, account_status = 'Active' WHERE username = :u")->execute([':u' => 'emp.alice']);

        try {
            $lastRes = [];
            for ($i = 1; $i <= MAX_LOGIN_ATTEMPTS; $i++) {
                $lastRes = attempt_user_login($pdo, 'emp.alice', 'WrongPass!' . $i);
                $t->assertFalse((bool) ($lastRes['ok'] ?? false), "Attempt {$i} should fail");
            }

            $row = $pdo->query("SELECT failed_login_count, locked_until, account_status FROM users WHERE username = 'emp.alice'")->fetch();
            $t->assertTrue((int) $row['failed_login_count'] >= MAX_LOGIN_ATTEMPTS, 'failed_login_count should reach MAX_LOGIN_ATTEMPTS');
            $t->assertTrue(!empty($row['locked_until']), 'locked_until must be set after 5 failed attempts');

            // Even with the correct password, login must remain blocked while locked
            $lockedAttempt = attempt_user_login($pdo, 'emp.alice', 'Alice@Secure2026!');
            $t->assertFalse((bool) ($lockedAttempt['ok'] ?? false), 'Valid password must be blocked while account is locked');
            $t->assertTrue(stripos((string) ($lockedAttempt['error'] ?? ''), 'locked') !== false, 'Expected locked account message');
        } finally {
            // Restore clean account state so seeded account remains usable
            $pdo->prepare("UPDATE users SET failed_login_count = 0, locked_until = NULL, account_status = 'Active' WHERE username = :u")->execute([':u' => 'emp.alice']);
        }
        return '5-attempt lockout & valid-password block verified (state restored)';
    }
);

$t->run(
    'TC-AUTH-005',
    'Authentication & Lockout',
    'Valid credentials authenticate emp.alice cleanly',
    'attempt_user_login() with emp.alice / Alice@Secure2026!',
    'Returns ok=true (or otp_required=true if 2FA active)',
    function () use ($t, $pdo) {
        $res = @attempt_user_login($pdo, 'emp.alice', 'Alice@Secure2026!');
        $authenticated = !empty($res['ok']) || !empty($res['otp_required']) || !empty($res['mfa_required']);
        $t->assertTrue($authenticated, 'Valid credentials should authenticate: ' . ($res['error'] ?? 'unknown error'));
        $mode = !empty($res['ok']) ? 'Direct login OK' : (!empty($res['otp_required']) ? 'Password verified + OTP challenge issued' : 'Password verified + MFA challenge issued');
        // Clean up session state after auth check
        $_SESSION = [];
        return $mode;
    }
);

// =========================================================================
// 3. RBAC & 4-TIER CLASSIFICATION MATRIX
// =========================================================================

$t->run(
    'TC-RBAC-001',
    'RBAC & Classification',
    'Public documents viewable and downloadable by all active roles',
    '5 active roles against Public document',
    'can_view_document() & can_download_document() return true for all 5',
    function () use ($t, $pdo, $usersByName, $docPublic) {
        foreach (['admin', 'mgr.finance', 'officer.docs', 'emp.alice', 'auditor.sec'] as $uname) {
            $t->assertTrue(can_view_document($pdo, $docPublic, $usersByName[$uname]), "{$uname} should view Public doc");
            $t->assertTrue(can_download_document($pdo, $docPublic, $usersByName[$uname]), "{$uname} should download Public doc");
        }
        return '5/5 active roles allowed';
    }
);

$t->run(
    'TC-RBAC-002',
    'RBAC & Classification',
    'Internal documents enforce department isolation',
    'emp.alice (FIN) vs FIN Internal & IT Internal',
    'FIN Internal allowed; IT Internal blocked',
    function () use ($t, $pdo, $usersByName, $docFinInternal, $docItInternal) {
        $alice = $usersByName['emp.alice'];
        $t->assertTrue(can_view_document($pdo, $docFinInternal, $alice), 'emp.alice (FIN) should view FIN Internal');
        $t->assertTrue(can_download_document($pdo, $docFinInternal, $alice), 'emp.alice (FIN) should download FIN Internal');
        $t->assertFalse(can_view_document($pdo, $docItInternal, $alice), 'emp.alice (FIN) must NOT view IT Internal');
        $t->assertFalse(can_download_document($pdo, $docItInternal, $alice), 'emp.alice (FIN) must NOT download IT Internal');
        return 'Cross-dept Internal isolation verified';
    }
);

$t->run(
    'TC-RBAC-003',
    'RBAC & Classification',
    'Confidential documents allow same-dept Manager and block Employees/other depts',
    'mgr.finance (FIN) & emp.alice (FIN) vs FIN/IT Confidential',
    'mgr.finance allowed on FIN; emp.alice & cross-dept blocked',
    function () use ($t, $pdo, $usersByName, $docFinConf, $docItConf) {
        $mgrFin = $usersByName['mgr.finance'];
        $alice  = $usersByName['emp.alice'];
        $t->assertTrue(can_view_document($pdo, $docFinConf, $mgrFin), 'mgr.finance should view FIN Confidential');
        $t->assertTrue(can_download_document($pdo, $docFinConf, $mgrFin), 'mgr.finance should download FIN Confidential');
        $t->assertFalse(can_view_document($pdo, $docFinConf, $alice), 'emp.alice must NOT view FIN Confidential');
        $t->assertFalse(can_download_document($pdo, $docFinConf, $alice), 'emp.alice must NOT download FIN Confidential');
        $t->assertFalse(can_view_document($pdo, $docItConf, $mgrFin), 'mgr.finance must NOT view IT Confidential');
        return 'Confidential tier enforced';
    }
);

$t->run(
    'TC-RBAC-004',
    'RBAC & Classification',
    'Restricted documents block users without explicit ACL entries',
    'emp.alice, mgr.finance, officer.docs vs LEG Restricted (no ACL)',
    'emp.alice & mgr.finance blocked; officer.docs retains oversight',
    function () use ($t, $pdo, $usersByName, $docLegRestr) {
        $t->assertFalse(can_view_document($pdo, $docLegRestr, $usersByName['emp.alice']), 'emp.alice must NOT view Restricted LEG doc without ACL');
        $t->assertFalse(can_download_document($pdo, $docLegRestr, $usersByName['emp.alice']), 'emp.alice must NOT download Restricted LEG doc without ACL');
        $t->assertFalse(can_view_document($pdo, $docLegRestr, $usersByName['mgr.finance']), 'mgr.finance must NOT view Restricted LEG doc without ACL');
        $t->assertTrue(can_download_document($pdo, $docLegRestr, $usersByName['officer.docs']), 'Document Officer retains oversight access');
        return 'Restricted tier & ACL isolation verified';
    }
);

$t->run(
    'TC-RBAC-005',
    'RBAC & Classification',
    'Auditor can view metadata & audit logs, cannot download non-Public or delete',
    'auditor.sec vs Confidential doc, audit logs, reports, delete',
    'View metadata/logs/reports=true; download Confidential/delete=false',
    function () use ($t, $pdo, $usersByName, $docFinConf, $docPublic) {
        $auditor = $usersByName['auditor.sec'];
        $t->assertTrue(can_view_audit_logs($auditor), 'Auditor can view audit logs');
        $t->assertTrue(can_download_reports($auditor), 'Auditor can download reports');
        $t->assertTrue(can_view_document($pdo, $docFinConf, $auditor), 'Auditor can view Confidential metadata');
        $t->assertFalse(can_download_document($pdo, $docFinConf, $auditor), 'Auditor must NOT download Confidential file');
        $t->assertFalse(can_delete_document($docPublic, $auditor), 'Auditor must NOT delete documents');
        return 'Read-only Auditor controls verified';
    }
);

$t->run(
    'TC-RBAC-006',
    'RBAC & Classification',
    'System Administrator separation of duties (cannot delete documents)',
    'admin vs user mgmt, audit logs, and document deletion',
    'Manage users & audit logs=true; delete document=false',
    function () use ($t, $usersByName, $docPublic) {
        $admin = $usersByName['admin'];
        $t->assertTrue(can_manage_users($admin), 'Admin can manage users');
        $t->assertTrue(can_view_audit_logs($admin), 'Admin can view audit logs');
        $t->assertFalse(can_delete_document($docPublic, $admin), 'Admin must NOT delete documents');
        return 'Separation of duties verified';
    }
);

$t->run(
    'TC-RBAC-007',
    'RBAC & Classification',
    'Cross-department & non-owner delete blocked',
    'mgr.finance vs IT doc; emp.alice vs non-owned FIN doc',
    'can_delete_document() returns false for both',
    function () use ($t, $usersByName, $docItInternal, $docFinInternal) {
        $t->assertFalse(can_delete_document($docItInternal, $usersByName['mgr.finance']), 'mgr.finance must NOT delete IT doc');
        $t->assertFalse(can_delete_document($docFinInternal, $usersByName['emp.alice']), 'emp.alice must NOT delete doc uploaded by another user');
        return 'Cross-dept & non-owner delete blocked';
    }
);

// =========================================================================
// 4. FILE SECURITY, MALICIOUS UPLOAD REJECTION & SHA-256 INTEGRITY
// =========================================================================

$t->run(
    'TC-FILE-001',
    'File Security & Integrity',
    'Filename sanitizer strips path traversal and unsafe characters',
    '../../etc/passwd, ..\\..\\shell.php, report<2026>:*.pdf\\x00',
    'Traversal & illegal/control characters stripped',
    function () use ($t) {
        $t->assertEquals('passwd', sanitize_original_filename('../../etc/passwd'), 'Unix traversal stripped');
        $t->assertEquals('shell.php', sanitize_original_filename('..\\..\\shell.php'), 'Windows traversal stripped');
        $t->assertEquals('report2026.pdf', sanitize_original_filename("report<2026>:*.pdf\x00"), 'Control/illegal chars stripped');
        return 'Path traversal & control chars stripped';
    }
);

$t->run(
    'TC-FILE-002',
    'File Security & Integrity',
    'Text file validator blocks PHP webshell, HTML/XSS, and binary headers',
    'Temp .txt files with <?php, <script>, MZ header, clean UTF-8',
    'Malicious/binary payloads rejected; clean UTF-8 accepted',
    function () use ($t) {
        $tmp = tempnam(sys_get_temp_dir(), 'sdoc_t_');
        $t->assertTrue($tmp !== false, 'Failed to create temp file');

        file_put_contents($tmp, '<?php echo "shell"; ?>');
        $t->assertFalse(verify_text_file_content($tmp, 'txt'), 'PHP tag must be rejected in TXT');

        file_put_contents($tmp, '<script>alert(1)</script>');
        $t->assertFalse(verify_text_file_content($tmp, 'txt'), 'Script tag must be rejected in TXT');

        file_put_contents($tmp, "MZ\x90\x00\x03\x00\x00\x00");
        $t->assertFalse(verify_text_file_content($tmp, 'txt'), 'PE/MZ binary must be rejected in TXT');

        file_put_contents($tmp, "Quarterly compliance summary\nAll checks passed.\n");
        $t->assertTrue(verify_text_file_content($tmp, 'txt'), 'Clean UTF-8 text should pass');

        @unlink($tmp);
        return 'Malicious text payloads rejected';
    }
);

$t->run(
    'TC-FILE-003',
    'File Security & Integrity',
    'Magic-byte validator rejects spoofed PHP-as-PDF and accepts real PDF',
    'PHP payload disguised as .pdf vs valid %PDF-1.4 header',
    'Spoofed PHP fails; valid %PDF-1.4 passes',
    function () use ($t) {
        $tmp = tempnam(sys_get_temp_dir(), 'sdoc_m_');
        $t->assertTrue($tmp !== false, 'Failed to create temp file');

        file_put_contents($tmp, '<?php system($_GET["c"]); ?>');
        $t->assertFalse(verify_file_magic_bytes($tmp, 'pdf', 'application/pdf'), 'PHP disguised as PDF must fail magic bytes');

        file_put_contents($tmp, "%PDF-1.4\n1 0 obj\n<<>>\nendobj\n");
        $t->assertTrue(verify_file_magic_bytes($tmp, 'pdf', 'application/pdf'), 'Valid PDF header should pass magic bytes');

        @unlink($tmp);
        return 'Magic-byte validation enforced';
    }
);

$t->run(
    'TC-FILE-004',
    'File Security & Integrity',
    'Protected storage path resolver blocks traversal and resolves valid .sdoc',
    '../config.php, arbitrary_name.sdoc, missing 32-hex, valid 32-hex .sdoc',
    'Traversal & invalid names return null; valid .sdoc resolves',
    function () use ($t) {
        $t->assertEquals(null, resolve_protected_file_path('../config.php'), 'Traversal must return null');
        $t->assertEquals(null, resolve_protected_file_path('arbitrary_name.sdoc'), 'Non-32-hex filename must return null');
        $t->assertEquals(null, resolve_protected_file_path(str_repeat('a', 32) . '.sdoc'), 'Missing file must return null');

        $probeName = bin2hex(random_bytes(16)) . '.sdoc';
        $probePath = STORAGE_PATH . DIRECTORY_SEPARATOR . $probeName;
        file_put_contents($probePath, 'SecureDocs probe');
        try {
            $resolved = resolve_protected_file_path($probeName);
            $t->assertTrue($resolved !== null && is_file($resolved), 'Valid .sdoc file must resolve inside protected_storage');
        } finally {
            @unlink($probePath);
        }
        return 'Traversal blocked, valid .sdoc resolved';
    }
);

$t->run(
    'TC-FILE-005',
    'File Security & Integrity',
    'SHA-256 integrity hashing detects single-byte tampering on disk',
    'Hash file with sha256, append unauthorized line, re-hash',
    'Tampered file produces different SHA-256 digest',
    function () use ($t) {
        $tmp = tempnam(sys_get_temp_dir(), 'sdoc_h_');
        $t->assertTrue($tmp !== false, 'Failed to create temp file');

        file_put_contents($tmp, "Original SecureDocs content v1.0\n");
        $baseline = hash_file('sha256', $tmp);
        $t->assertEquals($baseline, hash_file('sha256', $tmp), 'Baseline SHA-256 should match');

        file_put_contents($tmp, "UNAUTHORIZED TAMPER LINE\n", FILE_APPEND);
        $tampered = hash_file('sha256', $tmp);
        $t->assertFalse(hash_equals((string) $baseline, (string) $tampered), 'Tampered file must produce different SHA-256');

        @unlink($tmp);
        return 'SHA-256 tamper detection verified';
    }
);

$t->run(
    'TC-FILE-006',
    'File Security & Integrity',
    'Upload pipeline rejects double-extension (report.php.pdf) & spoofed MIME',
    'validate_and_store_upload() with report.php.pdf',
    'Upload rejected with ok=false and embedded extension error',
    function () use ($t) {
        $tmp = tempnam(sys_get_temp_dir(), 'sdoc_u_');
        $t->assertTrue($tmp !== false, 'Failed to create temp file');
        file_put_contents($tmp, "%PDF-1.4\n1 0 obj\n<<>>\nendobj\n");

        $res = validate_and_store_upload([
            'name'     => 'report.php.pdf',
            'type'     => 'application/pdf',
            'tmp_name' => $tmp,
            'error'    => UPLOAD_ERR_OK,
            'size'     => filesize($tmp),
        ]);
        @unlink($tmp);

        $t->assertFalse((bool) ($res['ok'] ?? false), 'Double-extension upload must be rejected');
        return 'Rejected: ' . ($res['error'] ?? 'blocked');
    }
);

// =========================================================================
// 5. CSRF, XSS, PRIVACY MASKING & EXPORT SAFETY
// =========================================================================

$t->run(
    'TC-SEC-001',
    'CSRF, XSS & Privacy',
    'CSRF token generation, constant-time verification, and rotation',
    'csrf_token(), csrf_verify(), csrf_rotate()',
    '64-hex token verifies; invalid/empty fails; rotation invalidates old token',
    function () use ($t) {
        $tok = csrf_token();
        $t->assertEquals(64, strlen($tok), 'CSRF token must be 64 hex chars');
        $t->assertTrue(csrf_verify($tok), 'Valid CSRF token must verify');
        $t->assertFalse(csrf_verify('invalid_token'), 'Invalid CSRF token must fail');
        $t->assertFalse(csrf_verify(''), 'Empty CSRF token must fail');

        $newTok = csrf_rotate();
        $t->assertFalse(hash_equals($tok, $newTok), 'Rotated token must differ');
        $t->assertFalse(csrf_verify($tok), 'Old token must be invalidated after rotation');
        $t->assertTrue(csrf_verify($newTok), 'New token must verify');
        return '64-hex token + rotation verified';
    }
);

$t->run(
    'TC-SEC-002',
    'CSRF, XSS & Privacy',
    'Output escaping helper e() neutralizes XSS vectors',
    '<script>alert("xss")</script>',
    'HTML-encoded output with no raw <script> tag',
    function () use ($t) {
        $payload = '<script>alert("xss")</script>';
        $escaped = e($payload);
        $t->assertFalse(str_contains($escaped, '<script>'), 'Raw <script> tag must not remain');
        $t->assertTrue(str_contains($escaped, '&lt;script&gt;'), 'Must HTML-encode angle brackets');
        return 'XSS payload encoded';
    }
);

$t->run(
    'TC-SEC-003',
    'CSRF, XSS & Privacy',
    'Privacy masking hides peer usernames & host IPs from non-admins',
    'mask_ip_address() & mask_actor_for_role() for Employee vs Admin',
    'Employee sees masked IP/peer; Admin sees full actor',
    function () use ($t, $usersByName) {
        $maskedIpEmp   = mask_ip_address('192.168.10.42', 'Employee', false);
        $maskedIpAdmin = mask_ip_address('192.168.10.42', 'System Administrator', false);
        $t->assertEquals('192.***.***.42', $maskedIpEmp, 'Employee IP masking mismatch');
        $t->assertEquals('192.168.10.***', $maskedIpAdmin, 'Admin IP masking mismatch');

        $maskedActor = mask_actor_for_role('mgr.finance', 2, $usersByName['emp.alice']);
        $t->assertFalse(str_contains($maskedActor, 'finance'), 'Non-admin must not see full peer username');

        $adminActor = mask_actor_for_role('mgr.finance', 2, $usersByName['admin']);
        $t->assertEquals('mgr.finance', $adminActor, 'Admin should see unmasked actor username');
        return 'Role-based masking verified';
    }
);

$t->run(
    'TC-SEC-004',
    'CSRF, XSS & Privacy',
    'Zero-dependency PDF & XLSX generators produce valid binary headers',
    'build_pdf_binary() & build_xlsx_binary() with formula-like cells',
    'Valid %PDF-1.4 and PK\\x03\\x04 OOXML binaries generated',
    function () use ($t) {
        $pdf  = build_pdf_binary('Test Report', 'Subtitle', ['Col A', 'Col B'], [['=CMD()', 'ok']]);
        $xlsx = build_xlsx_binary('Test Report', 'Subtitle', ['Col A', 'Col B'], [['=SUM(1,2)', 'ok']]);
        $t->assertTrue(str_starts_with($pdf, '%PDF-1.4'), 'PDF binary must start with %PDF-1.4');
        $t->assertTrue(str_starts_with($xlsx, "PK\x03\x04"), 'XLSX binary must be valid ZIP/OOXML');
        return 'PDF & XLSX binaries valid';
    }
);

// =========================================================================
// 6. LIVE APACHE HTTP ENDPOINT CHECKS (http://localhost/securedocs)
// =========================================================================

$t->run(
    'TC-HTTP-001',
    'Live HTTP Endpoints',
    'Direct HTTP access to protected_storage/ returns 403 Forbidden',
    'GET http://localhost/securedocs/protected_storage/',
    'HTTP 403 Forbidden',
    function () use ($t) {
        $res = http_request_local('http://localhost/securedocs/protected_storage/');
        $t->assertEquals(403, $res['status'], 'Expected HTTP 403 for protected_storage/');
        return 'HTTP 403 Forbidden';
    }
);

$t->run(
    'TC-HTTP-002',
    'Live HTTP Endpoints',
    'Direct HTTP access to protected_storage/index.php returns 403 Forbidden',
    'GET http://localhost/securedocs/protected_storage/index.php',
    'HTTP 403 Forbidden',
    function () use ($t) {
        $res = http_request_local('http://localhost/securedocs/protected_storage/index.php');
        $t->assertEquals(403, $res['status'], 'Expected HTTP 403 for protected_storage/index.php');
        return 'HTTP 403 Forbidden';
    }
);

$t->run(
    'TC-HTTP-003',
    'Live HTTP Endpoints',
    'Direct HTTP access to tests/ directory returns 403 Forbidden',
    'GET http://localhost/securedocs/tests/run_tests.php',
    'HTTP 403 Forbidden',
    function () use ($t) {
        $res = http_request_local('http://localhost/securedocs/tests/run_tests.php');
        $t->assertEquals(403, $res['status'], 'Expected HTTP 403 for tests/run_tests.php');
        return 'HTTP 403 Forbidden';
    }
);

$t->run(
    'TC-HTTP-004',
    'Live HTTP Endpoints',
    'Unauthenticated download.php?doc_id=5 redirects to login without bytes',
    'GET http://localhost/securedocs/documents/download.php?doc_id=5',
    'HTTP 302 redirect to login.php (or 403)',
    function () use ($t) {
        $res = http_request_local('http://localhost/securedocs/documents/download.php?doc_id=5');
        $t->assertTrue(in_array($res['status'], [302, 303, 401, 403], true), 'Expected redirect/auth block, got HTTP ' . $res['status']);
        $t->assertTrue(stripos($res['headers'], 'login.php') !== false || $res['status'] === 403, 'Expected redirect to login.php');
        return 'HTTP ' . $res['status'] . ' (blocked)';
    }
);

$t->run(
    'TC-HTTP-005',
    'Live HTTP Endpoints',
    'login.php returns HTTP 200 with mandatory security headers',
    'GET http://localhost/securedocs/login.php',
    'HTTP 200 + X-Frame-Options, X-Content-Type-Options: nosniff, CSP',
    function () use ($t) {
        $res = http_request_local('http://localhost/securedocs/login.php');
        $t->assertEquals(200, $res['status'], 'Expected HTTP 200 on login.php');
        $t->assertTrue(stripos($res['headers'], 'X-Frame-Options:') !== false, 'Missing X-Frame-Options header');
        $t->assertTrue(stripos($res['headers'], 'X-Content-Type-Options: nosniff') !== false, 'Missing X-Content-Type-Options header');
        $t->assertTrue(stripos($res['headers'], 'Content-Security-Policy:') !== false, 'Missing Content-Security-Policy header');
        return 'HTTP 200 + X-Frame-Options, nosniff, CSP';
    }
);

// Export complete walkthrough results to TEST_CASES.xlsx
$xlsxPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'TEST_CASES.xlsx';
$headers  = ['Test ID', 'Category', 'Test Case', 'Preconditions / Input', 'Expected Result', 'Actual Result', 'Status', 'Executed At'];
$subtitle = sprintf(
    'Automated Walkthrough | Total: %d | Passed: %d | Failed: %d | Generated: %s',
    $t->getPassed() + $t->getFailed(),
    $t->getPassed(),
    $t->getFailed(),
    date('Y-m-d H:i:s')
);
$xlsxBinary = build_xlsx_binary('SecureDocs — Complete Test Case Walkthrough', $subtitle, $headers, $t->getRows());
file_put_contents($xlsxPath, $xlsxBinary);
echo "Exported XLSX report: {$xlsxPath}\n";

exit($t->summary());
