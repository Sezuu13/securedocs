# SecureDocs — Complete Test Case Walkthrough & Verification Report

**System:** SecureDocs (Enterprise Document Security & Access Management System)  
**Environment:** Windows · XAMPP (Apache + MariaDB + PHP 8.2.12)  
**Automated Suite:** [tests/run_tests.php](file:///c:/xampp/htdocs/securedocs/tests/run_tests.php)  
**Excel Workbook:** [TEST_CASES.xlsx](file:///c:/xampp/htdocs/securedocs/TEST_CASES.xlsx) *(auto-generated on every run)*  
**Execution Command:**
```powershell
& "C:\xampp\php\php.exe" tests\run_tests.php
```
**Latest Automated Run:** **32 / 32 Passed (0 Failed)**

---

## 1. Database & Schema Integrity (`TC-DB-*`)

| Test ID | Test Case | Preconditions / Input | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `TC-DB-001` | PDO disables emulated prepares & uses exceptions | Bootstrap `table_settings/database.php` and call `get_db()` | `ATTR_EMULATE_PREPARES=false`, `ERRMODE=EXCEPTION` | `EMULATE_PREPARES=false, ERRMODE=EXCEPTION` | **PASS** |
| `TC-DB-002` | All 7 core InnoDB tables exist in `securedocs` | MariaDB `securedocs` database imported | `departments`, `users`, `documents`, `document_versions`, `document_permissions`, `login_attempts`, `audit_logs` exist | `7/7 core tables verified` | **PASS** |
| `TC-DB-003` | All 6 seeded accounts exist with valid BCRYPT hashes | Seeded `users` table in MariaDB | All 6 accounts match expected roles, statuses, and `password_verify()` | `6/6 accounts & BCRYPT hashes verified` | **PASS** |
| `TC-DB-004` | SQL Injection payload on username lookup returns 0 rows | Payload: `admin' OR '1'='1' -- ` | Parameterized query treats payload as literal string; 0 rows returned | `0 rows returned` | **PASS** |
| `TC-DB-005` | Immutable `audit_logs` triggers block `UPDATE` and `DELETE` | Attempt `UPDATE` and `DELETE` on existing `audit_logs` row | Both triggers raise SQLSTATE `45000` Security Violation | `UPDATE & DELETE blocked by triggers` | **PASS** |

---

## 2. Authentication, Lockout & Live Login Walkthrough (`TC-AUTH-*`)

| Test ID | Test Case | Preconditions / Input | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `TC-AUTH-001` | `POST login.php` without CSRF token is rejected with HTTP 403 | `POST http://localhost/securedocs/login.php` with missing `csrf_token` | HTTP `403 Forbidden` returned; login blocked | `HTTP 403 Forbidden (CSRF blocked)` | **PASS** |
| `TC-AUTH-002` | Live HTTP SQL Injection login attempt is rejected | `GET login.php` for CSRF cookie, then `POST` `admin' OR '1'='1' -- ` | Login rejected with *"Invalid username or password."* | `HTTP SQLi rejected with Invalid username or password` | **PASS** |
| `TC-AUTH-003` | Deactivated account (`inactive.user`) login is blocked | `attempt_user_login()` with `inactive.user` / `Inactive@Secure2026!` | Returns `ok=false` and blocks deactivated account | `Blocked: This account has been deactivated. Please contact your System Administrator.` | **PASS** |
| `TC-AUTH-004` | Brute-force 5-attempt lockout blocks even valid password until unlocked | 5 failed attempts on `emp.alice`, then 1 valid password attempt, then reset state | Attempt #5 locks account; 6th valid attempt blocked while locked | `5-attempt lockout & valid-password block verified (state restored)` | **PASS** |
| `TC-AUTH-005` | Valid credentials authenticate `emp.alice` cleanly | `attempt_user_login()` with `emp.alice` / `Alice@Secure2026!` | Returns `ok=true` (or `otp_required=true` if 2FA active) | `Password verified + OTP challenge issued` | **PASS** |

---

## 3. RBAC & 4-Tier Classification Matrix (`TC-RBAC-*`)

| Test ID | Test Case | Preconditions / Input | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `TC-RBAC-001` | `Public` documents viewable and downloadable by all active roles | 5 active roles against `Public` document | `can_view_document()` & `can_download_document()` return `true` for all 5 | `5/5 active roles allowed` | **PASS** |
| `TC-RBAC-002` | `Internal` documents enforce department isolation | `emp.alice` (FIN) vs FIN `Internal` & IT `Internal` | FIN `Internal` allowed; IT `Internal` blocked | `Cross-dept Internal isolation verified` | **PASS** |
| `TC-RBAC-003` | `Confidential` documents allow same-dept Manager and block Employees/other depts | `mgr.finance` (FIN) & `emp.alice` (FIN) vs FIN/IT `Confidential` | `mgr.finance` allowed on FIN; `emp.alice` & cross-dept blocked | `Confidential tier enforced` | **PASS** |
| `TC-RBAC-004` | `Restricted` documents block users without explicit ACL entries | `emp.alice`, `mgr.finance`, `officer.docs` vs LEG `Restricted` (no ACL) | `emp.alice` & `mgr.finance` blocked; `officer.docs` retains oversight | `Restricted tier & ACL isolation verified` | **PASS** |
| `TC-RBAC-005` | `Auditor` can view metadata & audit logs, cannot download non-`Public` or delete | `auditor.sec` vs `Confidential` doc, audit logs, reports, delete | View metadata/logs/reports=`true`; download `Confidential`/delete=`false` | `Read-only Auditor controls verified` | **PASS** |
| `TC-RBAC-006` | `System Administrator` separation of duties (cannot delete documents) | `admin` vs user mgmt, audit logs, and document deletion | Manage users & audit logs=`true`; delete document=`false` | `Separation of duties verified` | **PASS** |
| `TC-RBAC-007` | Cross-department & non-owner delete blocked | `mgr.finance` vs IT doc; `emp.alice` vs non-owned FIN doc | `can_delete_document()` returns `false` for both | `Cross-dept & non-owner delete blocked` | **PASS** |

---

## 4. File Security, Malicious Upload Rejection & SHA-256 Integrity (`TC-FILE-*`)

| Test ID | Test Case | Preconditions / Input | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `TC-FILE-001` | Filename sanitizer strips path traversal and unsafe characters | `../../etc/passwd`, `..\\..\\shell.php`, `report<2026>:*.pdf\x00` | Traversal & illegal/control characters stripped | `Path traversal & control chars stripped` | **PASS** |
| `TC-FILE-002` | Text file validator blocks PHP webshell, HTML/XSS, and binary headers | Temp `.txt` files with `<?php`, `<script>`, `MZ` header, clean UTF-8 | Malicious/binary payloads rejected; clean UTF-8 accepted | `Malicious text payloads rejected` | **PASS** |
| `TC-FILE-003` | Magic-byte validator rejects spoofed PHP-as-PDF and accepts real PDF | PHP payload disguised as `.pdf` vs valid `%PDF-1.4` header | Spoofed PHP fails; valid `%PDF-1.4` passes | `Magic-byte validation enforced` | **PASS** |
| `TC-FILE-004` | Protected storage path resolver blocks traversal and resolves valid `.sdoc` | `../config.php`, `arbitrary_name.sdoc`, missing 32-hex, valid 32-hex `.sdoc` | Traversal & invalid names return `null`; valid `.sdoc` resolves | `Traversal blocked, valid .sdoc resolved` | **PASS** |
| `TC-FILE-005` | SHA-256 integrity hashing detects single-byte tampering on disk | Hash file with `sha256`, append unauthorized line, re-hash | Tampered file produces different SHA-256 digest | `SHA-256 tamper detection verified` | **PASS** |
| `TC-FILE-006` | Upload pipeline rejects double-extension (`report.php.pdf`) & spoofed MIME | `validate_and_store_upload()` with `report.php.pdf` | Upload rejected with `ok=false` | `Rejected: Upload rejected: file failed authenticity check.` | **PASS** |

---

## 5. CSRF, XSS, Privacy Masking & Export Safety (`TC-SEC-*`)

| Test ID | Test Case | Preconditions / Input | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `TC-SEC-001` | CSRF token generation, constant-time verification, and rotation | `csrf_token()`, `csrf_verify()`, `csrf_rotate()` | 64-hex token verifies; invalid/empty fails; rotation invalidates old token | `64-hex token + rotation verified` | **PASS** |
| `TC-SEC-002` | Output escaping helper `e()` neutralizes XSS vectors | `<script>alert("xss")</script>` | HTML-encoded output with no raw `<script>` tag | `XSS payload encoded` | **PASS** |
| `TC-SEC-003` | Privacy masking hides peer usernames & host IPs from non-admins | `mask_ip_address()` & `mask_actor_for_role()` for Employee vs Admin | Employee sees masked IP/peer; Admin sees full actor | `Role-based masking verified` | **PASS** |
| `TC-SEC-004` | Zero-dependency PDF & XLSX generators produce valid binary headers | `build_pdf_binary()` & `build_xlsx_binary()` with formula-like cells | Valid `%PDF-1.4` and `PK\x03\x04` OOXML binaries generated | `PDF & XLSX binaries valid` | **PASS** |

---

## 6. Live Apache HTTP Endpoint Checks (`TC-HTTP-*`)

| Test ID | Test Case | Request | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `TC-HTTP-001` | Direct HTTP access to `protected_storage/` returns 403 Forbidden | `GET http://localhost/securedocs/protected_storage/` | HTTP `403 Forbidden` | `HTTP 403 Forbidden` | **PASS** |
| `TC-HTTP-002` | Direct HTTP access to `protected_storage/index.php` returns 403 Forbidden | `GET http://localhost/securedocs/protected_storage/index.php` | HTTP `403 Forbidden` | `HTTP 403 Forbidden` | **PASS** |
| `TC-HTTP-003` | Direct HTTP access to `tests/` directory returns 403 Forbidden | `GET http://localhost/securedocs/tests/run_tests.php` | HTTP `403 Forbidden` | `HTTP 403 Forbidden` | **PASS** |
| `TC-HTTP-004` | Unauthenticated `download.php?doc_id=5` redirects to login without bytes | `GET http://localhost/securedocs/documents/download.php?doc_id=5` | HTTP `302` redirect to `login.php` (or `403`) | `HTTP 302 (blocked)` | **PASS** |
| `TC-HTTP-005` | `login.php` returns HTTP 200 with mandatory security headers | `GET http://localhost/securedocs/login.php` | HTTP `200` + `X-Frame-Options`, `X-Content-Type-Options: nosniff`, `CSP` | `HTTP 200 + X-Frame-Options, nosniff, CSP` | **PASS** |
