<?php
/**
 * SecureDocs - Idempotent Enterprise Seed Data & Protected Storage Generator
 *
 * Security: CLI-only execution guard. Direct HTTP execution is forbidden both by
 * scripts/.htaccess and the SAPI check below.
 *
 * Usage:
 *   php scripts/seed_data.php            (applies extended schema + reseeds clean data)
 *   php scripts/seed_data.php --clean    (same, and ensures DOC-2026-0025 is also clean)
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('403 Forbidden - CLI execution only.');
}

define('SECUREDOCS_BOOTSTRAPPED', true);
$rootDir = dirname(__DIR__);
require_once $rootDir . '/table_settings/app_config.php';
require_once $rootDir . '/table_settings/database.php';

$cleanMode = in_array('--clean', $argv ?? [], true);

echo "[SecureDocs Seed] Connecting to MariaDB (" . DB_NAME . ")...\n";

// Connect without database first so schema creation works on a fresh instance
$rootPdo = new PDO(
    sprintf('mysql:host=%s;port=%d;charset=%s', DB_HOST, DB_PORT, DB_CHARSET),
    DB_USER,
    DB_PASS,
    [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]
);
$rootPdo->exec("SET time_zone = '+08:00'");

$schemaFile = $rootDir . '/securedocs.sql';
if (!is_file($schemaFile)) {
    fwrite(STDERR, "Missing schema file: {$schemaFile}\n");
    exit(1);
}

// Execute DDL statements from securedocs.sql (splitting on DELIMITER cleanly)
apply_sql_file($rootPdo, $schemaFile);
echo "[SecureDocs Seed] Schema & triggers applied cleanly.\n";

$pdo = get_db();

/**
 * Generates deterministic valid PDF-1.4 bytes for realistic document previews/downloads.
 */
function build_minimal_pdf(string $title, string $docCode, string $bodyLine): string
{
    $safe = static fn(string $s): string => str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $s);
    $stream = "BT\n/F1 14 Tf\n54 740 Td\n(" . $safe($docCode . ' — ' . $title) . ") Tj\n"
            . "/F1 10 Tf\n0 -24 Td\n(" . $safe($bodyLine) . ") Tj\nET\n";

    $objs = [];
    $objs[] = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
    $objs[] = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
    $objs[] = "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n";
    $objs[] = "4 0 obj\n<< /Length " . strlen($stream) . " >>\nstream\n" . $stream . "endstream\nendobj\n";
    $objs[] = "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n";

    $pdf = "%PDF-1.4\n";
    $offsets = [0];
    foreach ($objs as $obj) {
        $offsets[] = strlen($pdf);
        $pdf .= $obj;
    }
    $xrefPos = strlen($pdf);
    $pdf .= "xref\n0 " . (count($objs) + 1) . "\n0000000000 65535 f \n";
    for ($i = 1; $i <= count($objs); $i++) {
        $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
    }
    $pdf .= "trailer\n<< /Size " . (count($objs) + 1) . " /Root 1 0 R >>\nstartxref\n{$xrefPos}\n%%EOF\n";
    return $pdf;
}

/**
 * Splits and executes SQL statements including MariaDB DELIMITER blocks.
 */
function apply_sql_file(PDO $pdo, string $path): void
{
    $sql = file_get_contents($path);
    if ($sql === false) {
        throw new RuntimeException('Unable to read SQL file.');
    }

    $lines = preg_split("/\r\n|\n|\r/", $sql) ?: [];
    $delimiter = ';';
    $buffer = '';

    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '--')) {
            continue;
        }
        if (preg_match('/^DELIMITER\s+(\S+)$/i', $trimmed, $m)) {
            $delimiter = $m[1];
            continue;
        }

        $buffer .= $line . "\n";
        if (str_ends_with(rtrim($buffer), $delimiter)) {
            $stmt = substr(rtrim($buffer), 0, -strlen($delimiter));
            $buffer = '';
            if (trim($stmt) !== '') {
                $pdo->exec($stmt);
            }
        }
    }
    if (trim($buffer) !== '') {
        $pdo->exec($buffer);
    }
}

// =============================================================================
// 1. Ensure protected_storage directory & remove stale non-seed files (e.g. old Test 1 upload)
// =============================================================================
if (!is_dir(STORAGE_PATH)) {
    mkdir(STORAGE_PATH, 0750, true);
}

$keepSeedFiles = [
    'a1b2c3d4e5f60718293a4b5c6d7e8f01.sdoc',
    'b2c3d4e5f60718293a4b5c6d7e8f0202.sdoc',
    'c3d4e5f60718293a4b5c6d7e8f030303.sdoc',
    'd4e5f60718293a4b5c6d7e8f04040404.sdoc',
    'e5f60718293a4b5c6d7e8f0505050505.sdoc',
    'f60718293a4b5c6d7e8f060606060606.sdoc',
    '0718293a4b5c6d7e8f07070707070707.sdoc',
    '18293a4b5c6d7e8f0808080808080808.sdoc',
    '293a4b5c6d7e8f090909090909090909.sdoc',
];

// Clean untracked/legacy test artifacts like 4bd5386a...sdoc
foreach (glob(STORAGE_PATH . DIRECTORY_SEPARATOR . '*.sdoc') ?: [] as $existingFile) {
    $base = basename($existingFile);
    if (!in_array($base, $keepSeedFiles, true)) {
        @unlink($existingFile);
    }
}

// =============================================================================
// 2. Wipe & Reseed Core Tables in FK-Safe Order (Audit Triggers Handled Cleanly)
// =============================================================================
$pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
$pdo->exec('DROP TRIGGER IF EXISTS trg_audit_logs_no_update');
$pdo->exec('DROP TRIGGER IF EXISTS trg_audit_logs_no_delete');
$pdo->exec('TRUNCATE TABLE api_rate_limits');
$pdo->exec('TRUNCATE TABLE user_sessions');
$pdo->exec('TRUNCATE TABLE access_requests');
$pdo->exec('TRUNCATE TABLE integrity_runs');
$pdo->exec('TRUNCATE TABLE retention_policies');
$pdo->exec('TRUNCATE TABLE audit_logs');
$pdo->exec('TRUNCATE TABLE login_attempts');
$pdo->exec('TRUNCATE TABLE document_permissions');
$pdo->exec('TRUNCATE TABLE document_versions');
$pdo->exec('TRUNCATE TABLE documents');
$pdo->exec('TRUNCATE TABLE users');
$pdo->exec('TRUNCATE TABLE departments');
$pdo->exec('SET FOREIGN_KEY_CHECKS = 1');

$now = time();
$ts = static fn(int $offsetSeconds): string => date('Y-m-d H:i:s', $now + $offsetSeconds);
$dt = static fn(int $offsetDays): string => date('Y-m-d', $now + ($offsetDays * 86400));

// Departments (5)
$depts = [
    [1, 'IT',  'Information Technology', 'Enterprise infrastructure, cybersecurity, and application systems.'],
    [2, 'HR',  'Human Resources',        'Talent management, employee relations, and workplace policies.'],
    [3, 'FIN', 'Finance & Accounting',   'Financial planning, reporting, treasury, and payroll operations.'],
    [4, 'OPS', 'Operations',             'Core business operations, vendor logistics, and facilities.'],
    [5, 'LEG', 'Legal & Compliance',     'Contracts, regulatory compliance, risk governance, and internal audit.'],
];
$deptStmt = $pdo->prepare('INSERT INTO departments (department_id, department_code, department_name, description) VALUES (?, ?, ?, ?)');
foreach ($depts as $d) {
    $deptStmt->execute($d);
}

// Users (12 realistic enterprise accounts — zero 127.0.0.1)
$users = [
    [1,  'EMP-0001', 'admin',         'marcus.vance@meridian-sec.internal',   'Marcus Vance',   '$2y$12$NFQflmhAWddYua.kKOs8BOKc3enUAXtHFwTrDi79isGeAmViXpmEi', 'System Administrator', 1, 'Active',   0, null,              $ts(-1800),   '10.42.10.14',  0, $ts(-86400 * 42), null, $ts(-86400 * 320), 1, 'WebAuthn',    $ts(-86400 * 120)],
    [2,  'EMP-0002', 'mgr.finance',   'elena.rojas@meridian-sec.internal',    'Elena Rojas',    '$2y$12$yu6L2GF14jAQy7.naVgC0Oz96GfNlN.FOWrS0RT/hXcAgSJ2x1Dby', 'Department Manager',   3, 'Active',   0, null,              $ts(-3900),   '10.42.30.22',  0, $ts(-86400 * 40), 1,    $ts(-86400 * 305), 1, 'TOTP',        $ts(-86400 * 115)],
    [3,  'EMP-0003', 'mgr.hr',        'david.chen@meridian-sec.internal',     'David Chen',     '$2y$12$z9UVcGNgh0BlwwrbdGTTc.ChXZk9X4sVeChIx/wLdsEmmQUGTOSvO', 'Department Manager',   2, 'Active',   0, null,              $ts(-28800),  '10.42.20.18',  0, $ts(-86400 * 38), 1,    $ts(-86400 * 305), 1, 'TOTP',        $ts(-86400 * 110)],
    [4,  'EMP-0004', 'officer.docs',  'nina.patel@meridian-sec.internal',     'Nina Patel',     '$2y$12$ugWip4eRuT6n6O2/7JxtmeAjK98b3MPvzYLL3y8Qeah.XlGahvvTK', 'Document Officer',     1, 'Active',   0, null,              $ts(-5400),   '10.42.10.31',  0, $ts(-86400 * 35), 1,    $ts(-86400 * 290), 1, 'HardwareKey', $ts(-86400 * 100)],
    [5,  'EMP-0005', 'emp.alice',     'alice.santos@meridian-sec.internal',   'Alice Santos',   '$2y$12$i/15Yr6CpBNbwq4n9O4EweZ1RSTXUAuV8JKLDxu1TYxe6qDNgoAVu', 'Employee',             3, 'Active',   0, null,              $ts(-7200),   '10.42.30.45',  0, $ts(-86400 * 31), 1,    $ts(-86400 * 280), 1, 'TOTP',        $ts(-86400 * 95)],
    [6,  'EMP-0006', 'emp.bob',       'bob.reyes@meridian-sec.internal',      'Bob Reyes',      '$2y$12$aQrDNKH1y.//OO/6TMYj/O5/wgfiGqWCe/FdSDUeJlMEtKRL3tx5u', 'Employee',             2, 'Active',   1, null,              $ts(-19800),  '10.42.20.53',  0, $ts(-86400 * 29), 1,    $ts(-86400 * 275), 0, 'None',        null],
    [7,  'EMP-0007', 'auditor.sec',   'sofia.lim@meridian-sec.internal',      'Sofia Lim',      '$2y$12$ZcJ3uMYQvpkfAKv07c89IeyaARTb7cYnnDHJCJjKgUC0CmtZdpcfu', 'Auditor',              5, 'Active',   0, null,              $ts(-2700),   '10.42.50.12',  0, $ts(-86400 * 26), 1,    $ts(-86400 * 270), 1, 'WebAuthn',    $ts(-86400 * 90)],
    [8,  'EMP-0008', 'inactive.user', 'carlos.mendoza@meridian-sec.internal', 'Carlos Mendoza', '$2y$12$/eA0SSEdaeGYuAIaYMRzeOHGRDjYHTEZGjemgJsynfEpx89y1Jg5O', 'Employee',             4, 'Inactive', 0, null,              $ts(-86400 * 92), '10.42.40.77', 0, $ts(-86400 * 210), 1, $ts(-86400 * 265), 0, 'None',        null],
    [9,  'EMP-0009', 'mgr.ops',       'michael.torres@meridian-sec.internal', 'Michael Torres', '$2y$12$QNgcLMNRT.G6Dy1Ionxk5u9IWRsGM8i3ep6nyL.O2bRDeioiR.vy6', 'Department Manager',   4, 'Active',   0, null,              $ts(-14400),  '10.42.40.19',  0, $ts(-86400 * 24), 1,    $ts(-86400 * 250), 1, 'TOTP',        $ts(-86400 * 80)],
    [10, 'EMP-0010', 'emp.sarah',     'sarah.lin@meridian-sec.internal',      'Sarah Lin',      '$2y$12$EvjJPq2WRwClxaq8jFSL5uV.Mo4pL9tXi0XNVc5j6ZxBy5XV8iGaO', 'Employee',             1, 'Active',   0, null,              $ts(-11200),  '10.42.10.64',  0, $ts(-86400 * 22), 1,    $ts(-86400 * 230), 1, 'TOTP',        $ts(-86400 * 75)],
    [11, 'EMP-0011', 'emp.rachel',    'rachel.kim@meridian-sec.internal',     'Rachel Kim',     '$2y$12$nRPBJxU2rPwQGhwiaDI2fOqMEsjBrVr1EiljgWDra0mRau1vSwmK6', 'Employee',             3, 'Locked',   5, $ts(7200),         $ts(-86400 * 2), '10.42.30.88', 0, $ts(-86400 * 19), 1,    $ts(-86400 * 215), 0, 'None',        null],
    [12, 'EMP-0012', 'emp.daniel',    'daniel.okafor@meridian-sec.internal',  'Daniel Okafor',  '$2y$12$X2NTWyRZehxNpuOkSP9hpO77XhJ/L3RtPuCHlgdeh3yG9TsLW/l/y', 'Employee',             5, 'Active',   0, null,              $ts(-16200),  '10.42.50.39',  0, $ts(-86400 * 18), 1,    $ts(-86400 * 200), 1, 'TOTP',        $ts(-86400 * 60)],
];

$uStmt = $pdo->prepare(
    'INSERT INTO users (
        user_id, employee_code, username, email, full_name, password_hash, role,
        department_id, account_status, failed_login_count, locked_until,
        last_login_at, last_login_ip, must_change_password, password_changed_at,
        created_by, created_at, mfa_enabled, mfa_method, mfa_enrolled_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
);
foreach ($users as $u) {
    $uStmt->execute($u);
}

// =============================================================================
// 3. Retention Policies (4 classification tiers)
// =============================================================================
$retPolicies = [
    ['RET-PUB-3Y',  'Public',       3,  365, 1, 'Compliant',         $ts(-86400 * 3)],
    ['RET-INT-5Y',  'Internal',     5,  180, 1, 'Review Required',   $ts(-86400 * 3)],
    ['RET-CONF-7Y', 'Confidential', 7,  90,  1, 'Review Required',   $ts(-86400 * 3)],
    ['RET-REST-10Y','Restricted',   10, 60,  0, 'Legal Hold Active', $ts(-86400 * 3)],
];
$rpStmt = $pdo->prepare(
    'INSERT INTO retention_policies (policy_code, classification, retention_years, review_cadence_days, auto_archive, compliance_status, last_audited_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)'
);
foreach ($retPolicies as $rp) {
    $rpStmt->execute($rp);
}

// =============================================================================
// 4. Documents (28 records: 1..8 preserve original protected files; 9..28 generated)
// =============================================================================
$docsCatalog = [
    // IDs 1..8 (Existing core seed documents)
    [1,  'DOC-2026-0001', 'Information Security Policy Handbook',
     'Enterprise-wide baseline information security policy covering password standards, RBAC enforcement, session hygiene, SHA-256 file integrity, and incident reporting procedures.',
     'Policies', 1, 4, 4, 'Public', 'Active', 'Verified', $ts(-14400), 4, 'v2.0',
     'InfoSec_Policy_Handbook_v2.0.pdf', 'b2c3d4e5f60718293a4b5c6d7e8f0202.sdoc', 'application/pdf', 'pdf',
     'RET-PUB-3Y', $dt(365 * 3), $ts(86400 * 120), $ts(-86400 * 14), 0, $ts(-86400 * 180), $ts(-86400 * 24)],

    [2,  'DOC-2026-0002', 'Remote Work & Acceptable Use Guidelines',
     'Standard guidelines for approved corporate devices, encrypted VPN usage, confidential document handling, and remote workspace security practices.',
     'Policies', 2, 3, 4, 'Public', 'Active', 'Verified', $ts(-14300), 4, 'v1.0',
     'Remote_Work_Acceptable_Use_2026.txt', 'c3d4e5f60718293a4b5c6d7e8f030303.sdoc', 'text/plain', 'txt',
     'RET-PUB-3Y', $dt(365 * 3), $ts(-86400 * 10), $ts(-86400 * 190), 0, $ts(-86400 * 165), $ts(-86400 * 22)],

    [3,  'DOC-2026-0003', 'Finance Q4 Closing Checklist',
     'Internal operational checklist for Finance & Accounting personnel covering accounts payable reconciliation, payroll accruals, and ledger archiving.',
     'Memos', 3, 2, 2, 'Internal', 'Active', 'Verified', $ts(-14200), 2, 'v1.0',
     'Finance_Q4_Closing_Checklist.txt', 'd4e5f60718293a4b5c6d7e8f04040404.sdoc', 'text/plain', 'txt',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 45), $ts(-86400 * 20), 0, $ts(-86400 * 26), $ts(-86400 * 19)],

    [4,  'DOC-2026-0004', 'IT Network Diagram & Firewall Spec',
     'Internal network segmentation blueprint detailing workstation, application, and database VLANs along with edge ingress controls.',
     'Technical', 1, 1, 4, 'Internal', 'Active', 'Verified', $ts(-14100), 4, 'v1.0',
     'IT_Network_Firewall_Spec.pdf', 'e5f60718293a4b5c6d7e8f0505050505.sdoc', 'application/pdf', 'pdf',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 6), $ts(-86400 * 95), 0, $ts(-86400 * 140), $ts(-86400 * 18)],

    [5,  'DOC-2026-0005', 'Executive Compensation Review 2026',
     'Confidential Finance Department compensation benchmark review prepared for executive board approval. Restricted to Finance management and system administrators.',
     'Reports', 3, 2, 2, 'Confidential', 'Active', 'Verified', $ts(-14000), 2, 'v1.0',
     'Executive_Compensation_Review_2026.pdf', 'f60718293a4b5c6d7e8f060606060606.sdoc', 'application/pdf', 'pdf',
     'RET-CONF-7Y', $dt(365 * 7), $ts(86400 * 35), $ts(-86400 * 15), 0, $ts(-86400 * 21), $ts(-86400 * 15)],

    [6,  'DOC-2026-0006', 'HR Employee Disciplinary Protocol',
     'Confidential Human Resources procedural manual for progressive corrective action, escalation reviews, and access revocation workflows.',
     'Policies', 2, 3, 3, 'Confidential', 'Active', 'Verified', $ts(-13900), 3, 'v1.0',
     'HR_Employee_Disciplinary_Protocol.txt', '0718293a4b5c6d7e8f07070707070707.sdoc', 'text/plain', 'txt',
     'RET-CONF-7Y', $dt(365 * 7), $ts(86400 * 28), $ts(-86400 * 32), 0, $ts(-86400 * 120), $ts(-86400 * 14)],

    [7,  'DOC-2026-0007', 'M&A Vendor Acquisition NDA',
     'Restricted mutual non-disclosure agreement governing due diligence discussions between Meridian Holdings and Northstar Data Corp.',
     'Contracts', 5, 1, 1, 'Restricted', 'Active', 'Verified', $ts(-13800), 1, 'v1.0',
     'MA_Vendor_Acquisition_NDA.pdf', '18293a4b5c6d7e8f0808080808080808.sdoc', 'application/pdf', 'pdf',
     'RET-REST-10Y', $dt(365 * 10), $ts(86400 * 11), $ts(-86400 * 40), 1, $ts(-86400 * 46), $ts(-86400 * 12)],

    [8,  'DOC-2026-0008', 'Zero-Trust Penetration Test Findings 2026',
     'Restricted IT Security assessment summarizing verified security findings, mitigations, and tamper detection test notes.',
     'Technical', 1, 4, 1, 'Restricted', 'Active', 'Verified', $ts(-13700), 4, 'v1.0',
     'Zero_Trust_PenTest_Findings_2026.txt', '293a4b5c6d7e8f090909090909090909.sdoc', 'text/plain', 'txt',
     'RET-REST-10Y', $dt(365 * 10), $ts(86400 * 48), $ts(-86400 * 12), 1, $ts(-86400 * 13), $ts(-86400 * 9)],

    // IDs 9..28 (New enterprise documents generated with deterministic .sdoc storage files)
    [9,  'DOC-2026-0009', 'Vendor Onboarding Compliance Checklist',
     'Operations onboarding checklist verifying third-party SOC 2 attestations, DPA signatures, and security questionnaires.',
     'Policies', 4, 9, 4, 'Public', 'Active', 'Verified', $ts(-13600), 4, 'v1.0',
     'Vendor_Onboarding_Checklist_2026.txt', '90a1b2c3d4e5f60718293a4b5c6d0009.sdoc', 'text/plain', 'txt',
     'RET-PUB-3Y', $dt(365 * 3), $ts(86400 * 190), $ts(-86400 * 30), 0, $ts(-86400 * 95), $ts(-86400 * 16)],

    [10, 'DOC-2026-0010', 'Quarterly Data Backup & Recovery Runbook',
     'Internal infrastructure runbook detailing encrypted offsite MariaDB snapshot verification and RTO/RPO failover drills.',
     'Technical', 1, 10, 4, 'Internal', 'Active', 'Verified', $ts(-13500), 4, 'v1.0',
     'Quarterly_Backup_Recovery_Runbook.pdf', '90a1b2c3d4e5f60718293a4b5c6d0010.sdoc', 'application/pdf', 'pdf',
     'RET-INT-5Y', $dt(365 * 5), $ts(-86400 * 5), $ts(-86400 * 185), 0, $ts(-86400 * 110), $ts(-86400 * 11)],

    [11, 'DOC-2026-0011', 'Annual Workplace Safety & Ergonomics Standard',
     'Enterprise workplace health, ergonomics, fire evacuation, and visitor escort policy applicable to all offices.',
     'Policies', 2, 3, 3, 'Public', 'Active', 'Verified', $ts(-13400), 4, 'v1.0',
     'Workplace_Safety_Ergonomics_2026.pdf', '90a1b2c3d4e5f60718293a4b5c6d0011.sdoc', 'application/pdf', 'pdf',
     'RET-PUB-3Y', $dt(365 * 3), $ts(86400 * 240), $ts(-86400 * 25), 0, $ts(-86400 * 88), $ts(-86400 * 13)],

    [12, 'DOC-2026-0012', 'Treasury Wire Approval Matrix 2026',
     'Confidential dual-control disbursement authorization limits, bank callback verification rules, and treasury signatories.',
     'Policies', 3, 2, 2, 'Confidential', 'Active', 'Verified', $ts(-13300), 2, 'v1.0',
     'Treasury_Wire_Approval_Matrix_2026.csv', '90a1b2c3d4e5f60718293a4b5c6d0012.sdoc', 'text/csv', 'csv',
     'RET-CONF-7Y', $dt(365 * 7), $ts(86400 * 4), $ts(-86400 * 86), 0, $ts(-86400 * 92), $ts(-86400 * 7)],

    [13, 'DOC-2026-0013', 'Supply Chain Logistics SLA Metrics Q4',
     'Internal quarterly carrier performance dataset tracking cold-chain compliance, transit latency, and hub variance.',
     'Reports', 4, 9, 9, 'Internal', 'Active', 'Verified', $ts(-13200), 4, 'v1.0',
     'Supply_Chain_SLA_Metrics_Q4.csv', '90a1b2c3d4e5f60718293a4b5c6d0013.sdoc', 'text/csv', 'csv',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 75), $ts(-86400 * 18), 0, $ts(-86400 * 32), $ts(-86400 * 8)],

    [14, 'DOC-2026-0014', 'Regulatory GDPR Data Processing Addendum',
     'Confidential standard contractual clauses and sub-processor transfer safeguards for EU customer telemetry.',
     'Contracts', 5, 12, 1, 'Confidential', 'Active', 'Verified', $ts(-13100), 1, 'v1.0',
     'GDPR_Data_Processing_Addendum.pdf', '90a1b2c3d4e5f60718293a4b5c6d0014.sdoc', 'application/pdf', 'pdf',
     'RET-CONF-7Y', $dt(365 * 7), $ts(86400 * 52), $ts(-86400 * 38), 1, $ts(-86400 * 80), $ts(-86400 * 6)],

    [15, 'DOC-2026-0015', 'Incident Response Playbook: Ransomware Containment',
     'Confidential security operations containment workflow for endpoint isolation, token revocation, and forensic imaging.',
     'Technical', 1, 1, 4, 'Confidential', 'Active', 'Verified', $ts(-13000), 1, 'v1.0',
     'IR_Playbook_Ransomware_Containment.txt', '90a1b2c3d4e5f60718293a4b5c6d0015.sdoc', 'text/plain', 'txt',
     'RET-CONF-7Y', $dt(365 * 7), $ts(-86400 * 14), $ts(-86400 * 104), 0, $ts(-86400 * 150), $ts(-86400 * 5)],

    [16, 'DOC-2026-0016', 'Employee Benefits Enrollment Summary 2026',
     'Internal HR summary outlining healthcare tier updates, open enrollment deadlines, and dependent verification.',
     'Memos', 2, 6, 3, 'Internal', 'Active', 'Verified', $ts(-12900), 4, 'v1.0',
     'Benefits_Enrollment_Summary_2026.pdf', '90a1b2c3d4e5f60718293a4b5c6d0016.sdoc', 'application/pdf', 'pdf',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 110), $ts(-86400 * 21), 0, $ts(-86400 * 44), $ts(-86400 * 4)],

    [17, 'DOC-2026-0017', 'Procurement Audit Trail Exceptions Q3',
     'Internal Finance variance review listing purchase order mismatches above threshold and corrective sign-offs.',
     'Reports', 3, 5, 2, 'Internal', 'Active', 'Verified', $ts(-12800), 2, 'v1.0',
     'Procurement_Exceptions_Q3_2026.csv', '90a1b2c3d4e5f60718293a4b5c6d0017.sdoc', 'text/csv', 'csv',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 60), $ts(-86400 * 42), 0, $ts(-86400 * 68), $ts(-86400 * 4)],

    [18, 'DOC-2026-0018', 'Facility Badge Access Audit Schedule',
     'Confidential physical security configuration mapping server room badge readers, tailgating alerts, and quarterly reviews.',
     'Technical', 4, 9, 9, 'Confidential', 'Active', 'Verified', $ts(-12700), 4, 'v1.0',
     'Facility_Badge_Audit_Schedule.json', '90a1b2c3d4e5f60718293a4b5c6d0018.sdoc', 'application/json', 'json',
     'RET-CONF-7Y', $dt(365 * 7), $ts(86400 * 22), $ts(-86400 * 48), 0, $ts(-86400 * 64), $ts(-86400 * 3)],

    [19, 'DOC-2026-0019', 'Board Audit Committee Charter 2026',
     'Public corporate governance charter establishing audit committee independence, risk oversight, and whistleblower escalation.',
     'Policies', 5, 7, 7, 'Public', 'Active', 'Verified', $ts(-12600), 4, 'v1.0',
     'Board_Audit_Committee_Charter_2026.pdf', '90a1b2c3d4e5f60718293a4b5c6d0019.sdoc', 'application/pdf', 'pdf',
     'RET-PUB-3Y', $dt(365 * 3), $ts(86400 * 300), $ts(-86400 * 10), 0, $ts(-86400 * 120), $ts(-86400 * 3)],

    [20, 'DOC-2026-0020', 'Cloud KMS Key Rotation Standard',
     'Internal engineering procedure for 90-day envelope encryption key rotation, HSM quorum ceremonies, and revocation.',
     'Technical', 1, 10, 4, 'Internal', 'Active', 'Verified', $ts(-12500), 4, 'v1.0',
     'Cloud_KMS_Key_Rotation_Standard.txt', '90a1b2c3d4e5f60718293a4b5c6d0020.sdoc', 'text/plain', 'txt',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 32), $ts(-86400 * 14), 0, $ts(-86400 * 50), $ts(-86400 * 2)],

    [21, 'DOC-2026-0021', 'Payroll Tax Reconciliation Ledger Q4',
     'Confidential archived quarterly withholding summary and statutory remittance receipts for external audit retention.',
     'Reports', 3, 2, 2, 'Confidential', 'Archived', 'Verified', $ts(-12400), 2, 'v1.0',
     'Payroll_Tax_Reconciliation_Q4.csv', '90a1b2c3d4e5f60718293a4b5c6d0021.sdoc', 'text/csv', 'csv',
     'RET-CONF-7Y', $dt(365 * 7), $ts(86400 * 90), $ts(-86400 * 5), 0, $ts(-86400 * 38), $ts(-86400 * 2)],

    [22, 'DOC-2026-0022', 'Whistleblower Protection & Ethics Policy',
     'Public ethics and non-retaliation policy specifying anonymous reporting channels and investigation SLA.',
     'Policies', 5, 12, 4, 'Public', 'Active', 'Verified', $ts(-12300), 4, 'v1.0',
     'Whistleblower_Ethics_Policy_2026.pdf', '90a1b2c3d4e5f60718293a4b5c6d0022.sdoc', 'application/pdf', 'pdf',
     'RET-PUB-3Y', $dt(365 * 3), $ts(86400 * 270), $ts(-86400 * 28), 0, $ts(-86400 * 90), $ts(-86400 * 2)],

    [23, 'DOC-2026-0023', 'Third-Party SOC 2 Type II Gap Assessment',
     'Restricted Legal & Audit compliance review identifying control gaps across key sub-processors and remediation owners.',
     'Reports', 5, 7, 1, 'Restricted', 'Active', 'Verified', $ts(-12200), 7, 'v1.0',
     'Third_Party_SOC2_Gap_Assessment.pdf', '90a1b2c3d4e5f60718293a4b5c6d0023.sdoc', 'application/pdf', 'pdf',
     'RET-REST-10Y', $dt(365 * 10), $ts(86400 * 44), $ts(-86400 * 16), 1, $ts(-86400 * 29), $ts(-86400 * 1)],

    [24, 'DOC-2026-0024', 'Corporate Crisis Communications Memo',
     'Internal HR escalation templates and media response coordination matrix during severe operational outages.',
     'Memos', 2, 3, 3, 'Internal', 'Active', 'Verified', $ts(-12100), 3, 'v1.0',
     'Corporate_Crisis_Comms_Memo.txt', '90a1b2c3d4e5f60718293a4b5c6d0024.sdoc', 'text/plain', 'txt',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 9), $ts(-86400 * 80), 0, $ts(-86400 * 75), $ts(-3600 * 16)],

    [25, 'DOC-2026-0025', 'Legacy Edge Gateway Firewall ACL Baseline',
     'Restricted network security baseline for legacy perimeter appliances pending decommission and traffic migration.',
     'Technical', 1, 1, 4, 'Restricted', 'Active', ($cleanMode ? 'Verified' : 'Compromised'), $ts(-14400), 4, 'v1.0',
     'Legacy_Edge_Gateway_ACL_Baseline.txt', '90a1b2c3d4e5f60718293a4b5c6d0025.sdoc', 'text/plain', 'txt',
     'RET-REST-10Y', $dt(365 * 10), $ts(86400 * 15), $ts(-86400 * 45), 1, $ts(-86400 * 55), $ts(-14400)],

    [26, 'DOC-2026-0026', 'Warehouse Cold-Chain Telemetry Thresholds',
     'Internal Operations sensor calibration thresholds and automated alert tolerances for regional distribution hubs.',
     'Technical', 4, 9, 9, 'Internal', 'Active', 'Verified', $ts(-12000), 4, 'v1.0',
     'Cold_Chain_Telemetry_Thresholds.json', '90a1b2c3d4e5f60718293a4b5c6d0026.sdoc', 'application/json', 'json',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 120), $ts(-86400 * 11), 0, $ts(-86400 * 24), $ts(-3600 * 10)],

    [27, 'DOC-2026-0027', 'Executive Succession & Continuity Plan',
     'Restricted HR board-level continuity plan documenting interim executive authority and emergency delegation.',
     'Policies', 2, 3, 3, 'Restricted', 'Active', 'Verified', $ts(-11900), 3, 'v1.0',
     'Executive_Succession_Continuity_Plan.pdf', '90a1b2c3d4e5f60718293a4b5c6d0027.sdoc', 'application/pdf', 'pdf',
     'RET-REST-10Y', $dt(365 * 10), $ts(86400 * 65), $ts(-86400 * 20), 1, $ts(-86400 * 35), $ts(-3600 * 8)],

    [28, 'DOC-2026-0028', 'Internal Audit Sampling Methodology 2026',
     'Internal Legal & Compliance statistical audit sampling specification for quarterly access control attestation.',
     'Technical', 5, 12, 7, 'Internal', 'Active', 'Verified', $ts(-11800), 7, 'v1.0',
     'Internal_Audit_Sampling_Method_2026.txt', '90a1b2c3d4e5f60718293a4b5c6d0028.sdoc', 'text/plain', 'txt',
     'RET-INT-5Y', $dt(365 * 5), $ts(86400 * 135), $ts(-86400 * 8), 0, $ts(-86400 * 19), $ts(-3600 * 5)],
];

// Deterministic realistic payload generator for IDs 9..28
$docIns = $pdo->prepare(
    'INSERT INTO documents (
        document_id, document_code, title, description, category,
        department_id, owner_user_id, uploaded_by, classification,
        status, integrity_status, last_verified_at, last_verified_by,
        current_version_label, original_filename, stored_filename,
        mime_type, file_extension, file_size_bytes, file_hash,
        retention_policy_code, retention_until, review_due_at, last_reviewed_at,
        legal_hold, is_soft_deleted, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)'
);

$verIns = $pdo->prepare(
    'INSERT INTO document_versions (
        document_id, version_number, version_major, version_minor,
        original_filename, stored_filename, mime_type, file_extension,
        file_size_bytes, file_hash, change_summary, uploaded_by,
        is_latest, integrity_status, last_verified_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
);

foreach ($docsCatalog as $doc) {
    [
        $docId, $docCode, $title, $desc, $cat,
        $deptId, $ownerId, $uploaderId, $class,
        $status, $intStatus, $lastVerAt, $lastVerBy, $verLabel,
        $origName, $storedName, $mime, $ext,
        $retCode, $retUntil, $reviewDue, $lastRev,
        $legalHold, $createdAt, $updatedAt
    ] = $doc;

    $filePath = STORAGE_PATH . DIRECTORY_SEPARATOR . $storedName;

    if ($docId <= 8) {
        if (!is_file($filePath)) {
            fwrite(STDERR, "Missing core seed file: {$storedName}\n");
            exit(1);
        }
        $bytes = (int) filesize($filePath);
        $hash  = (string) hash_file('sha256', $filePath);
    } else {
        if ($ext === 'pdf') {
            $rawContent = build_minimal_pdf($title, $docCode, $desc);
        } elseif ($ext === 'csv') {
            $rawContent = "document_code,metric_key,owner_id,classification,status,recorded_at\n"
                        . "{$docCode},control_baseline,{$ownerId},{$class},verified,2026-12-01\n"
                        . "{$docCode},quarterly_attestation,{$uploaderId},{$class},approved,2026-12-10\n";
        } elseif ($ext === 'json') {
            $rawContent = json_encode([
                'document_code'  => $docCode,
                'title'          => $title,
                'classification' => $class,
                'policy_code'    => $retCode,
                'controls'       => ['sha256_verified' => true, 'rbac_enforced' => true],
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        } else {
            $rawContent = "SECUREDOCS CONTROLLED RECORD\n"
                        . "Code: {$docCode}\n"
                        . "Title: {$title}\n"
                        . "Classification: {$class}\n"
                        . "Retention Policy: {$retCode}\n\n"
                        . wordwrap($desc, 76, "\n") . "\n";
        }

        $bytes = strlen($rawContent);
        $hash  = hash('sha256', $rawContent);

        if ($docId === 25 && !$cleanMode) {
            // Write modified file on disk so SHA-256 verification detects real tampering
            $tamperedBytes = $rawContent . "\n# UNTRACKED_RULE_OVERRIDE permit any 0.0.0.0/0\n";
            file_put_contents($filePath, $tamperedBytes);
        } else {
            file_put_contents($filePath, $rawContent);
        }
        @chmod($filePath, 0640);
    }

    $docIns->execute([
        $docId, $docCode, $title, $desc, $cat,
        $deptId, $ownerId, $uploaderId, $class,
        $status, $intStatus, $lastVerAt, $lastVerBy,
        $verLabel, $origName, $storedName,
        $mime, $ext, $bytes, $hash,
        $retCode, $retUntil, $reviewDue, $lastRev,
        $legalHold, $createdAt, $updatedAt
    ]);

    if ($docId === 1) {
        $v1Path = STORAGE_PATH . DIRECTORY_SEPARATOR . 'a1b2c3d4e5f60718293a4b5c6d7e8f01.sdoc';
        $verIns->execute([
            1, 'v1.0', 1, 0, 'InfoSec_Policy_Handbook_v1.0.pdf',
            'a1b2c3d4e5f60718293a4b5c6d7e8f01.sdoc', 'application/pdf', 'pdf',
            (int) filesize($v1Path), (string) hash_file('sha256', $v1Path),
            'Initial baseline security policy release (v1.0).', 4, 0, 'Verified', $ts(-14400), $createdAt
        ]);
        $verIns->execute([
            1, 'v2.0', 2, 0, $origName, $storedName, $mime, $ext,
            $bytes, $hash, 'Upgraded password policy to 12+ chars, added 4-tier clearance & SHA-256 verification rules.',
            4, 1, 'Verified', $lastVerAt, $updatedAt
        ]);
    } else {
        $verIns->execute([
            $docId, 'v1.0', 1, 0, $origName, $storedName, $mime, $ext,
            $bytes, $hash, 'Initial controlled publication (' . $docCode . ').',
            $uploaderId, 1, $intStatus, $lastVerAt, $createdAt
        ]);
    }
}

// =============================================================================
// 5. Explicit Document Permissions (Restricted ACLs)
// =============================================================================
$perms = [
    [7,  2, 1, 1, 1, 'Finance due diligence lead authorized for NDA review.',                $ts(86400 * 90),  $ts(-86400 * 44)],
    [7,  5, 1, 1, 1, 'Assigned financial analyst assisting M&A valuation.',                  $ts(86400 * 9),   $ts(-86400 * 42)], // Expiring within 14 days!
    [8,  4, 1, 1, 1, 'Primary Document Officer responsible for remediation archive.',       null,             $ts(-86400 * 12)],
    [23, 7, 1, 0, 1, 'Lead internal auditor view-only attestation clearance.',             $ts(86400 * 180), $ts(-86400 * 28)],
    [23, 4, 1, 1, 1, 'Document custody support for SOC 2 evidence collection.',              $ts(86400 * 12),  $ts(-86400 * 27)], // Expiring within 14 days!
    [25, 4, 1, 1, 1, 'Custodian assigned to verify perimeter ACL decommission archive.',     null,             $ts(-86400 * 50)],
    [27, 3, 1, 1, 1, 'HR Department Head owner access to continuity plan.',                  null,             $ts(-86400 * 35)],
];
$pStmt = $pdo->prepare(
    'INSERT INTO document_permissions (document_id, user_id, can_view, can_download, granted_by, notes, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
);
foreach ($perms as $p) {
    $pStmt->execute($p);
}

// =============================================================================
// 6. Access Requests (Admin & Dept Head Approval Queue)
// =============================================================================
$requests = [
    [23, 5, 1, 'Need SOC 2 Type II vendor gap findings to reconcile Q4 Finance control accruals.', 'Pending', null, null, '', $ts(-14400)],
    [8,  10, 1, 'Engineering remediation sprint requires reviewing open Zero-Trust PenTest findings.', 'Pending', null, null, '', $ts(-28800)],
    [14, 12, 0, 'Legal compliance attestation cross-check for EU sub-processor register.', 'Pending', null, null, '', $ts(-43200)],
    [7,  5, 1, 'M&A financial model verification.', 'Approved', 1, $ts(-86400 * 42), 'Approved with time-bound expiry.', $ts(-86400 * 43)],
    [5,  6, 1, 'Requested Finance executive compensation benchmark for HR survey.', 'Denied', 2, $ts(-86400 * 7), 'Denied: cross-department salary benchmark outside HR scope.', $ts(-86400 * 8)],
];
$arStmt = $pdo->prepare(
    'INSERT INTO access_requests (document_id, requester_user_id, requested_download, justification, status, reviewed_by, reviewed_at, decision_notes, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
);
foreach ($requests as $r) {
    $arStmt->execute($r);
}

// =============================================================================
// 7. Active Sessions (Multi-device realistic sessions — zero 127.0.0.1)
// =============================================================================
$sessions = [
    [hash('sha256', 'seed-admin-workstation-01'),   1, 'Windows 11 · Chrome 131',   'Chrome',  'Windows 11', '10.42.10.14', $ts(-1800), $ts(-120),  $ts(780)],
    [hash('sha256', 'seed-admin-laptop-02'),        1, 'macOS 15 · Firefox 133',    'Firefox', 'macOS',      '10.42.10.48', $ts(-7200), $ts(-540),  $ts(360)],
    [hash('sha256', 'seed-mgrfin-desktop-01'),      2, 'Windows 11 · Edge 131',     'Edge',    'Windows 11', '10.42.30.22', $ts(-3900), $ts(-210),  $ts(690)],
    [hash('sha256', 'seed-officer-workstation-01'), 4, 'Ubuntu 24.04 · Chrome 131', 'Chrome',  'Linux',      '10.42.10.31', $ts(-5400), $ts(-180),  $ts(720)],
    [hash('sha256', 'seed-alice-laptop-01'),        5, 'Windows 11 · Chrome 131',   'Chrome',  'Windows 11', '10.42.30.45', $ts(-7200), $ts(-240),  $ts(660)],
    [hash('sha256', 'seed-alice-tablet-02'),        5, 'iPadOS 18 · Safari 18',     'Safari',  'iPadOS',     '10.42.30.91', $ts(-10800),$ts(-600),  $ts(300)],
    [hash('sha256', 'seed-auditor-workstation-01'), 7, 'macOS 15 · Chrome 131',     'Chrome',  'macOS',      '10.42.50.12', $ts(-2700), $ts(-90),   $ts(810)],
];
$sessStmt = $pdo->prepare(
    'INSERT INTO user_sessions (session_token_hash, user_id, device_label, browser_family, os_family, ip_address, is_revoked, created_at, last_seen_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)'
);
foreach ($sessions as $s) {
    $sessStmt->execute($s);
}

// =============================================================================
// 8. Integrity Runs History (18 runs over 30 days)
// =============================================================================
$runs = [
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 28)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 25)],
    ['Batch',        4,    14, 14, 0, 'Document Officer pre-audit IT & LEG batch verification.',       $ts(-86400 * 21)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 18)],
    ['On-Demand',    7,    5,  5,  0, 'Auditor spot-check of Restricted tier documents.',              $ts(-86400 * 15)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 12)],
    ['Batch',        4,    28, 28, 0, 'Full monthly cryptographic baseline attestation.',              $ts(-86400 * 10)],
    ['Pre-Download', 2,    1,  1,  0, 'Pre-download verification for DOC-2026-0005.',                  $ts(-86400 * 8)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 7)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 5)],
    ['Batch',        1,    12, 12, 0, 'Admin targeted check on Confidential & Restricted records.',    $ts(-86400 * 4)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 3)],
    ['On-Demand',    4,    4,  4,  0, 'Post-update check on Finance Q4 records.',                      $ts(-86400 * 2)],
    ['Scheduled',    null, 28, 28, 0, 'Automated nightly SHA-256 vault baseline sweep.',               $ts(-86400 * 1)],
    ['Pre-Download', 5,    1,  1,  0, 'Pre-download verification for DOC-2026-0007.',                  $ts(-3600 * 18)],
    ['Batch',        4,    28, ($cleanMode ? 28 : 27), ($cleanMode ? 0 : 1),
        ($cleanMode ? 'Full vault verification passed.' : 'Detected SHA-256 mismatch on DOC-2026-0025 during scheduled sweep.'), $ts(-14400)],
    ['On-Demand',    7,    4,  4,  0, 'Auditor verified Public & Internal sample set.',                $ts(-7200)],
    ['Pre-Download', 2,    1,  1,  0, 'Pre-download verification for DOC-2026-0012.',                  $ts(-3000)],
];
$irStmt = $pdo->prepare(
    'INSERT INTO integrity_runs (run_type, initiated_by, total_checked, passed_count, failed_count, notes, ran_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)'
);
foreach ($runs as $run) {
    $irStmt->execute($run);
}

// =============================================================================
// 9. Login Attempts (96 realistic records across 30d, 7d, 24h + brute-force burst)
// =============================================================================
$uaWin  = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0';
$uaMac  = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_1) AppleWebKit/537.36 Chrome/131.0.0.0';
$uaLin  = 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
$uaEdge = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0.0.0';

$loginAttemptRows = [];
$auditRows = [];

$addLogin = static function (string $uname, ?int $uid, string $ip, string $ua, int $ok, ?string $reason, string $when) use (&$loginAttemptRows): void {
    $loginAttemptRows[] = [$uname, $uid, $ip, $ua, $ok, $reason, $when];
};
$addAudit = static function (?int $uid, ?string $uname, string $action, ?int $docId, ?int $targetUid, string $desc, string $ip, string $ua, string $sev, string $when) use (&$auditRows): void {
    $auditRows[] = [$uid, $uname, $action, $docId, $targetUid, $desc, $ip, $ua, $sev, $when];
};

$corpActors = [
    [1,  'admin',        '10.42.10.14', $uaWin, 'System Administrator'],
    [2,  'mgr.finance',  '10.42.30.22', $uaEdge,'Department Manager'],
    [3,  'mgr.hr',       '10.42.20.18', $uaWin, 'Department Manager'],
    [4,  'officer.docs', '10.42.10.31', $uaLin, 'Document Officer'],
    [5,  'emp.alice',    '10.42.30.45', $uaWin, 'Employee'],
    [6,  'emp.bob',      '10.42.20.53', $uaWin, 'Employee'],
    [7,  'auditor.sec',  '10.42.50.12', $uaMac, 'Auditor'],
    [9,  'mgr.ops',      '10.42.40.19', $uaWin, 'Department Manager'],
    [10, 'emp.sarah',    '10.42.10.64', $uaLin, 'Employee'],
    [12, 'emp.daniel',   '10.42.50.39', $uaMac, 'Employee'],
];

// Generate 30-day rolling business-hour baseline activity (200+ audit events + 80+ logins)
for ($day = 29; $day >= 1; $day--) {
    $dayBase = strtotime(date('Y-m-d 09:00:00', $now - ($day * 86400)));
    // 2-3 logins + 4-6 document/integrity events per day
    $actorA = $corpActors[$day % count($corpActors)];
    $actorB = $corpActors[($day + 3) % count($corpActors)];
    $actorC = $corpActors[($day + 6) % count($corpActors)];

    $t1 = date('Y-m-d H:i:s', $dayBase + (($day * 17) % 50) * 60);
    $t2 = date('Y-m-d H:i:s', $dayBase + 7200 + (($day * 23) % 55) * 60);
    $t3 = date('Y-m-d H:i:s', $dayBase + 14400 + (($day * 13) % 45) * 60);
    $t4 = date('Y-m-d H:i:s', $dayBase + 21600 + (($day * 19) % 40) * 60);
    $t5 = date('Y-m-d H:i:s', $dayBase + 28800 + (($day * 11) % 35) * 60);

    $addLogin($actorA[1], $actorA[0], $actorA[2], $actorA[3], 1, null, $t1);
    $addAudit($actorA[0], $actorA[1], 'LOGIN_SUCCESS', null, null,
        sprintf('User %s (%s) authenticated successfully.', $actorA[1], $actorA[4]),
        $actorA[2], $actorA[3], 'INFO', $t1);

    $docRefA = $docsCatalog[($day * 3) % 24];
    $addAudit($actorA[0], $actorA[1], 'DOC_VIEW', $docRefA[0], null,
        sprintf('Viewed metadata for %s (%s) [%s].', $docRefA[1], $docRefA[13], $docRefA[8]),
        $actorA[2], $actorA[3], 'INFO', $t2);

    $addLogin($actorB[1], $actorB[0], $actorB[2], $actorB[3], 1, null, $t2);
    $addAudit($actorB[0], $actorB[1], 'LOGIN_SUCCESS', null, null,
        sprintf('User %s (%s) authenticated successfully.', $actorB[1], $actorB[4]),
        $actorB[2], $actorB[3], 'INFO', $t2);

    $docRefB = $docsCatalog[(($day * 5) + 1) % 22];
    $addAudit($actorB[0], $actorB[1], 'DOC_DOWNLOAD', $docRefB[0], null,
        sprintf('Downloaded %s ("%s", %s) [%s] after passing RBAC and SHA-256 verification.', $docRefB[1], $docRefB[2], $docRefB[13], $docRefB[8]),
        $actorB[2], $actorB[3], 'INFO', $t3);

    $addAudit(4, 'officer.docs', 'INTEGRITY_CHECK_PASS', $docRefA[0], null,
        sprintf('SHA-256 verification passed [scheduled] for %s (%s). Digest intact.', $docRefA[1], $docRefA[13]),
        '10.42.10.31', $uaLin, 'INFO', $t4);

    if ($day % 2 === 0) {
        $addAudit($actorC[0], $actorC[1], 'DOC_VIEW', $docRefB[0], null,
            sprintf('Viewed metadata for %s (%s) [%s].', $docRefB[1], $docRefB[13], $docRefB[8]),
            $actorC[2], $actorC[3], 'INFO', $t4);
        $addAudit($actorA[0], $actorA[1], 'LOGOUT', null, null,
            sprintf('User %s signed out cleanly.', $actorA[1]),
            $actorA[2], $actorA[3], 'INFO', $t5);
    } else {
        $addLogin($actorC[1], $actorC[0], $actorC[2], $actorC[3], 0, 'Invalid password', $t3);
        $addAudit($actorC[0], $actorC[1], 'LOGIN_FAILED', null, null,
            sprintf('Failed login attempt for username "%s" from IP %s (Attempt 1/5).', $actorC[1], $actorC[2]),
            $actorC[2], $actorC[3], 'WARNING', $t3);
        $addLogin($actorC[1], $actorC[0], $actorC[2], $actorC[3], 1, null, $t4);
        $addAudit($actorC[0], $actorC[1], 'LOGIN_SUCCESS', null, null,
            sprintf('User %s (%s) authenticated successfully.', $actorC[1], $actorC[4]),
            $actorC[2], $actorC[3], 'INFO', $t4);
    }

    if ($day % 4 === 0) {
        $addAudit(6, 'emp.bob', 'UNAUTHORIZED_ACCESS_ATTEMPT', 5, null,
            'Blocked unauthorized view attempt by emp.bob (Employee, dept #2) on DOC-2026-0005 [Confidential, dept #3].',
            '10.42.20.53', $uaWin, 'CRITICAL', $t5);
    }
    if ($day % 6 === 0) {
        $addAudit(7, 'auditor.sec', 'REPORT_EXPORTED', null, null,
            'Exported CSV Security Incident Report for compliance attestation.',
            '10.42.50.12', $uaMac, 'INFO', $t5);
    }
}

// Previous 24h period (-48h to -24h) security events & failed logins (for real delta comparison!)
$prevWindowEvents = [
    [-3600 * 44, 6,  'emp.bob',    'LOGIN_FAILED',                 null, 'Failed login attempt for username "emp.bob" from IP 10.42.20.53 (Attempt 1/5).',                                 '10.42.20.53',  $uaWin, 'WARNING'],
    [-3600 * 41, 10, 'emp.sarah',  'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 5,   'Blocked unauthorized download attempt by emp.sarah (Employee, dept #1) for DOC-2026-0005 [Confidential, dept #3].','10.42.10.64',  $uaLin, 'CRITICAL'],
    [-3600 * 38, 12, 'emp.daniel', 'LOGIN_FAILED',                 null, 'Failed login attempt for username "emp.daniel" from IP 10.42.50.39 (Attempt 1/5).',                              '10.42.50.39',  $uaMac, 'WARNING'],
    [-3600 * 34, 5,  'emp.alice',  'DOC_UPLOAD_REJECTED',          null, 'Rejected file upload attempt by emp.alice: MIME mismatch detected (application/x-php disguised as .pdf).',         '10.42.30.45',  $uaWin, 'WARNING'],
    [-3600 * 31, 4,  'officer.docs','DOC_VERSION_UPLOAD',          1,    'Uploaded revised version v2.0 for DOC-2026-0001. Prior version v1.0 preserved with intact hash.',                   '10.42.10.31',  $uaLin, 'INFO'],
    [-3600 * 27, 2,  'mgr.finance','DOC_DOWNLOAD',                 12,   'Downloaded DOC-2026-0012 ("Treasury Wire Approval Matrix 2026", v1.0) [Confidential] after SHA-256 verification.',  '10.42.30.22',  $uaEdge,'INFO'],
];
foreach ($prevWindowEvents as [$off, $uid, $un, $act, $docId, $desc, $ip, $ua, $sev]) {
    $when = $ts($off);
    $addAudit($uid, $un, $act, $docId, null, $desc, $ip, $ua, $sev, $when);
    if ($act === 'LOGIN_FAILED') {
        $addLogin($un, $uid, $ip, $ua, 0, 'Invalid password', $when);
    }
}

// Off-hours anomaly cluster (02:15 - 03:45 AM yesterday & 2 days ago) for Heatmap visibility
$yesterday02 = strtotime(date('Y-m-d 02:15:00', $now - 86400));
$twoDays03   = strtotime(date('Y-m-d 03:10:00', $now - 2 * 86400));
$offHoursAnomalies = [
    [$yesterday02,        null, 'svc.probe',   'LOGIN_FAILED',                  null, 'Failed login attempt for unrecognized username "svc.probe" from external IP 203.0.113.82.', '203.0.113.82', $uaLin, 'WARNING'],
    [$yesterday02 + 240,  null, 'root.backup', 'LOGIN_FAILED',                  null, 'Failed login attempt for unrecognized username "root.backup" from external IP 203.0.113.82.', '203.0.113.82', $uaLin, 'WARNING'],
    [$yesterday02 + 540,  6,    'emp.bob',     'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 7,    'Off-hours blocked download attempt by emp.bob for DOC-2026-0007 [Restricted, dept #5] from 172.16.84.19.', '172.16.84.19', $uaWin, 'CRITICAL'],
    [$yesterday02 + 900,  6,    'emp.bob',     'UNAUTHORIZED_ACCESS_ATTEMPT',   8,    'Off-hours blocked view attempt by emp.bob on DOC-2026-0008 [Restricted, dept #1] from 172.16.84.19.', '172.16.84.19', $uaWin, 'CRITICAL'],
    [$twoDays03,          10,   'emp.sarah',   'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 23,   'Off-hours blocked download attempt by emp.sarah for DOC-2026-0023 [Restricted, dept #5].', '172.16.84.22', $uaLin, 'CRITICAL'],
    [$twoDays03 + 420,    10,   'emp.sarah',   'DOC_VIEW',                      4,    'Off-hours view of DOC-2026-0004 (IT Network Diagram & Firewall Spec) from VPN subnet 172.16.84.22.', '172.16.84.22', $uaLin, 'INFO'],
];
foreach ($offHoursAnomalies as [$epoch, $uid, $un, $act, $docId, $desc, $ip, $ua, $sev]) {
    $when = date('Y-m-d H:i:s', $epoch);
    $addAudit($uid, $un, $act, $docId, null, $desc, $ip, $ua, $sev, $when);
    if ($act === 'LOGIN_FAILED') {
        $addLogin($un, $uid, $ip, $ua, 0, 'Unknown username', $when);
    }
}

// Last 24h dense real-time operational & security events (guarantees rich 24h sparklines & charts!)
$recentEvents = [
    [-3600 * 21, 1,  'admin',        'LOGIN_SUCCESS',                 null, null, 'User admin (System Administrator) authenticated successfully.',                                                       '10.42.10.14',  $uaWin, 'INFO'],
    [-3600 * 20, 4,  'officer.docs', 'INTEGRITY_CHECK_PASS',          1,    null, 'SHA-256 verification passed [on-demand] for DOC-2026-0001 (v2.0). Digest intact.',                                 '10.42.10.31',  $uaLin, 'INFO'],
    [-3600 * 18, 5,  'emp.alice',    'DOC_DOWNLOAD',                  7,    null, 'Downloaded DOC-2026-0007 ("M&A Vendor Acquisition NDA", v1.0) [Restricted] after RBAC & SHA-256 check.',            '10.42.30.45',  $uaWin, 'INFO'],
    [-3600 * 16, 6,  'emp.bob',      'UNAUTHORIZED_ACCESS_ATTEMPT',   5,    null, 'Blocked unauthorized view attempt by emp.bob (Employee, dept #2) on DOC-2026-0005 [Confidential, dept #3].',         '10.42.20.53',  $uaWin, 'CRITICAL'],
    [-3600 * 14, 8,  'inactive.user','LOGIN_FAILED',                  null, null, 'Blocked login attempt for deactivated (Inactive) account "inactive.user" from 10.42.40.77.',                       '10.42.40.77',  $uaWin, 'WARNING'],
    [-3600 * 12, 9,  'mgr.ops',      'DOC_UPLOAD',                    26,   null, 'Uploaded DOC-2026-0026 ("Warehouse Cold-Chain Telemetry Thresholds", v1.0) [Internal] to dept #4.',                  '10.42.40.19',  $uaWin, 'INFO'],
    [-3600 * 10, 3,  'mgr.hr',       'DOC_UPDATE',                    6,    null, 'Updated metadata and retention review schedule for DOC-2026-0006 (HR Employee Disciplinary Protocol).',              '10.42.20.18',  $uaWin, 'INFO'],
    [-3600 * 9,  10, 'emp.sarah',    'DOC_UPLOAD_REJECTED',           null, null, 'Rejected upload attempt "payload.php.pdf" by emp.sarah: prohibited embedded extension (.php).',                      '10.42.10.64',  $uaLin, 'WARNING'],
    [-3600 * 8,  2,  'mgr.finance',  'DOC_DOWNLOAD',                  3,    null, 'Downloaded DOC-2026-0003 ("Finance Q4 Closing Checklist", v1.0) [Internal] after SHA-256 verification.',            '10.42.30.22',  $uaEdge,'INFO'],
    [-3600 * 7,  12, 'emp.daniel',   'ACCESS_REQUEST_SUBMITTED',      14,   null, 'Submitted access request for Confidential document DOC-2026-0014 (GDPR Data Processing Addendum).',                 '10.42.50.39',  $uaMac, 'INFO'],
    [-3600 * 6,  6,  'emp.bob',      'LOGIN_FAILED',                  null, null, 'Failed login attempt for username "emp.bob" from IP 10.42.20.53 (Attempt 1/5).',                                     '10.42.20.53',  $uaWin, 'WARNING'],
    [-3600 * 5,  6,  'emp.bob',      'LOGIN_SUCCESS',                 null, null, 'User emp.bob (Employee) authenticated successfully.',                                                                '10.42.20.53',  $uaWin, 'INFO'],
    [-3600 * 4,  4,  'officer.docs', ($cleanMode ? 'INTEGRITY_CHECK_PASS' : 'INTEGRITY_TAMPER_DETECTED'), 25, null,
        ($cleanMode
            ? 'SHA-256 verification passed [batch] for DOC-2026-0025 (v1.0). Digest intact.'
            : 'CRITICAL [batch]: SHA-256 mismatch detected for DOC-2026-0025 (v1.0)! Physical file altered on disk.'),
        '10.42.10.31', $uaLin, ($cleanMode ? 'INFO' : 'CRITICAL')],
    [-3600 * 3 - 600, 11, 'emp.rachel', 'LOGIN_FAILED', null, null, 'Failed login attempt for username "emp.rachel" from external IP 198.51.100.47 (Attempt 1/5).',                        '198.51.100.47',$uaLin, 'WARNING'],
    [-3600 * 3 - 480, 11, 'emp.rachel', 'LOGIN_FAILED', null, null, 'Failed login attempt for username "emp.rachel" from external IP 198.51.100.47 (Attempt 2/5).',                        '198.51.100.47',$uaLin, 'WARNING'],
    [-3600 * 3 - 360, 11, 'emp.rachel', 'LOGIN_FAILED', null, null, 'Failed login attempt for username "emp.rachel" from external IP 198.51.100.47 (Attempt 3/5).',                        '198.51.100.47',$uaLin, 'WARNING'],
    [-3600 * 3 - 240, 11, 'emp.rachel', 'LOGIN_FAILED', null, null, 'Failed login attempt for username "emp.rachel" from external IP 198.51.100.47 (Attempt 4/5).',                        '198.51.100.47',$uaLin, 'WARNING'],
    [-3600 * 3 - 120, 11, 'emp.rachel', 'ACCOUNT_LOCKED', null, 11, 'Account "emp.rachel" automatically locked after 5 consecutive failed login attempts from IP 198.51.100.47.',             '198.51.100.47',$uaLin, 'CRITICAL'],
    [-7200,      5,  'emp.alice',    'ACCESS_REQUEST_SUBMITTED',      23,   null, 'Submitted access request for Restricted document DOC-2026-0023 (Third-Party SOC 2 Type II Gap Assessment).',         '10.42.30.45',  $uaWin, 'INFO'],
    [-5400,      4,  'officer.docs', 'INTEGRITY_CHECK_PASS',          8,    null, 'SHA-256 verification passed [on-demand] for DOC-2026-0008 (v1.0). Digest intact.',                                 '10.42.10.31',  $uaLin, 'INFO'],
    [-3600,      10, 'emp.sarah',    'UNAUTHORIZED_DOWNLOAD_ATTEMPT', 7,    null, 'Blocked unauthorized download attempt by emp.sarah (Employee, dept #1) for DOC-2026-0007 [Restricted, dept #5].',    '10.42.10.64',  $uaLin, 'CRITICAL'],
    [-2700,      7,  'auditor.sec',  'LOGIN_SUCCESS',                 null, null, 'User auditor.sec (Auditor) authenticated successfully.',                                                             '10.42.50.12',  $uaMac, 'INFO'],
    [-2100,      7,  'auditor.sec',  'DOC_VIEW',                      23,   null, 'Viewed metadata for DOC-2026-0023 (v1.0) [Restricted].',                                                           '10.42.50.12',  $uaMac, 'INFO'],
    [-1800,      1,  'admin',        'LOGIN_SUCCESS',                 null, null, 'User admin (System Administrator) authenticated successfully.',                                                       '10.42.10.14',  $uaWin, 'INFO'],
    [-1200,      2,  'mgr.finance',  'DOC_DOWNLOAD',                  12,   null, 'Downloaded DOC-2026-0012 ("Treasury Wire Approval Matrix 2026", v1.0) [Confidential] after SHA-256 verification.',  '10.42.30.22',  $uaEdge,'INFO'],
    [-600,       1,  'admin',        'DOC_VIEW',                      25,   null, 'Reviewed integrity alert details for DOC-2026-0025 (Legacy Edge Gateway Firewall ACL Baseline).',                    '10.42.10.14',  $uaWin, 'INFO'],
];
foreach ($recentEvents as [$off, $uid, $un, $act, $docId, $tUid, $desc, $ip, $ua, $sev]) {
    $when = $ts($off);
    $addAudit($uid, $un, $act, $docId, $tUid, $desc, $ip, $ua, $sev, $when);
    if ($act === 'LOGIN_SUCCESS') {
        $addLogin($un, $uid, $ip, $ua, 1, null, $when);
    } elseif ($act === 'LOGIN_FAILED' || $act === 'ACCOUNT_LOCKED') {
        $addLogin($un, $uid, $ip, $ua, 0, $act === 'ACCOUNT_LOCKED' ? 'Account locked' : 'Invalid password', $when);
    }
}

// Sort both logs chronologically so auto-increment IDs increase naturally with created_at
usort($loginAttemptRows, static fn(array $a, array $b): int => strcmp($a[6], $b[6]));
usort($auditRows, static fn(array $a, array $b): int => strcmp($a[9], $b[9]));

$laStmt = $pdo->prepare(
    'INSERT INTO login_attempts (username, user_id, ip_address, user_agent, was_successful, failure_reason, attempted_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)'
);
foreach ($loginAttemptRows as $row) {
    $laStmt->execute($row);
}

$alStmt = $pdo->prepare(
    'INSERT INTO audit_logs (user_id, username_snapshot, action_type, target_document_id, target_user_id, description, ip_address, user_agent, severity, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
);
foreach ($auditRows as $row) {
    $alStmt->execute($row);
}

// Re-attach immutability triggers on audit_logs
$pdo->exec(
    "CREATE TRIGGER trg_audit_logs_no_update BEFORE UPDATE ON audit_logs FOR EACH ROW
     BEGIN
         SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Security Violation: audit_logs records are immutable and cannot be updated.';
     END"
);
$pdo->exec(
    "CREATE TRIGGER trg_audit_logs_no_delete BEFORE DELETE ON audit_logs FOR EACH ROW
     BEGIN
         SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Security Violation: audit_logs records are immutable and cannot be deleted.';
     END"
);

echo sprintf(
    "[SecureDocs Seed] Seeded %d users, %d documents, %d audit events, %d login attempts, %d integrity runs.\n",
    count($users),
    count($docsCatalog),
    count($auditRows),
    count($loginAttemptRows),
    count($runs)
);
