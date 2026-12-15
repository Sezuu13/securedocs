# SecureDocs — Local Setup & IAS 1 Defense Testing Guide

**Enterprise Document Security and Access Management System**
Pure Vanilla PHP 8.x · MariaDB / MySQL (PDO) · HTML5 · CSS3 · Vanilla JavaScript (Zero External Frameworks or CDNs)

---

## 1. Local XAMPP Setup Instructions

### Prerequisites
- **XAMPP** with Apache 2.4+, PHP 8.x (extensions enabled: `pdo_mysql`, `fileinfo`, `mbstring`, `openssl`, `hash`), and MySQL / MariaDB 10.4+.
- **Web Browser** (Chrome / Edge / Firefox).
- **Code Editor** (Visual Studio Code).

### Step-by-Step Deployment
1. **Copy the web app folder** into XAMPP's web root (keeping `securedocs.sql` outside `htdocs` so it can never be fetched over HTTP):
   ```powershell
   Copy-Item -Recurse "c:\Users\Administrator\Documents\GitHub\IAS - securedocs\securedocs" "C:\xampp\htdocs\securedocs"
   ```
   *(If updating later, remove the old folder or overwrite cleanly.)*

2. **Start Apache and MySQL** in the **XAMPP Control Panel**.

3. **Import `securedocs.sql` via phpMyAdmin:**
   - Open `http://localhost/phpmyadmin/`.
   - Click the **Import** tab.
   - Choose `c:\Users\Administrator\Documents\GitHub\IAS - securedocs\securedocs.sql`.
   - Click **Go** / **Import**.
   - Confirm the `securedocs` database is created with **7 InnoDB tables** (`departments`, `users`, `documents`, `document_versions`, `document_permissions`, `login_attempts`, `audit_logs`) and **2 immutability triggers** on `audit_logs` (`trg_audit_logs_no_update`, `trg_audit_logs_no_delete`).

4. **Check database configuration (if needed):**
   - File: `securedocs/config/config.php`
   - Default XAMPP settings: `DB_HOST = 127.0.0.1`, `DB_PORT = 3306`, `DB_NAME = securedocs`, `DB_USER = root`, `DB_PASS = ''`.

5. **Open SecureDocs in your browser:**
   ```
   http://localhost/securedocs/
   ```

6. **Verify `protected_storage/` HTTP blocking:**
   - Browse to `http://localhost/securedocs/protected_storage/` — Apache returns **403 Forbidden**.
   - Browse directly to `http://localhost/securedocs/protected_storage/b2c3d4e5f60718293a4b5c6d7e8f0202.sdoc` — Apache returns **403 Forbidden**.
   - *(Note: Every seed file is already placed in `securedocs/protected_storage/` with real matching SHA-256 hashes stored in `securedocs.sql`!)*

---

## 2. Fictional Test Account Credentials (All 5 Roles)

All passwords are stored exclusively as **BCRYPT (cost=12)** hashes in MariaDB.

| Username | Password | Role | Department | Account Status | Purpose in Testing |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `admin` | `Admin@Secure2026!` | System Administrator | IT | Active | Full oversight, user mgmt, unlock accounts, ACL, reports |
| `mgr.finance` | `MgrFin@Secure2026!` | Department Manager | FIN | Active | Finance `Confidential`, Finance delete/archive, NDA (`DOC-2026-0007`) assigned |
| `mgr.hr` | `MgrHr@Secure2026!` | Department Manager | HR | Active | Cross-dept isolation tests (cannot access/delete Finance docs) |
| `officer.docs` | `Officer@Secure2026!` | Document Officer | IT | Active | Upload/categorize/version/archive/verify; cannot delete; assigned `DOC-2026-0008` |
| `emp.alice` | `Alice@Secure2026!` | Employee | FIN | Active | Finance `Internal` + assigned `DOC-2026-0007`; **blocked** from `DOC-2026-0005` & `DOC-2026-0008` |
| `emp.bob` | `Bob@Secure2026!` | Employee | HR | Active | HR `Internal`; **blocked** from Finance `Internal`, `Confidential`, and ALL `Restricted` docs |
| `auditor.sec` | `Auditor@Secure2026!` | Auditor | LEG | Active | Read-only security monitoring, audit logs, integrity checks, printable/CSV reports |
| `inactive.user` | `Inactive@Secure2026!` | Employee | OPS | **Inactive** | Demonstrates deactivated account login block |

---

## 3. Seeded Documents Reference

| ID | Code | Title | Dept | Category | Classification | Version(s) | Protected File on Disk (`protected_storage/`) |
| :---: | :--- | :--- | :---: | :--- | :--- | :---: | :--- |
| 1 | `DOC-2026-0001` | Information Security Policy Handbook | IT | Policies | `Public` | `v1.0` & **`v2.0`** | v1: `a1b2c3d4e5f60718293a4b5c6d7e8f01.sdoc` · v2: `b2c3d4e5f60718293a4b5c6d7e8f0202.sdoc` |
| 2 | `DOC-2026-0002` | Remote Work & Acceptable Use Guidelines | HR | Policies | `Public` | `v1.0` | `c3d4e5f60718293a4b5c6d7e8f030303.sdoc` |
| 3 | `DOC-2026-0003` | Finance Q4 Closing Checklist | FIN | Memos | `Internal` | `v1.0` | `d4e5f60718293a4b5c6d7e8f04040404.sdoc` |
| 4 | `DOC-2026-0004` | IT Network Diagram & Firewall Spec | IT | Technical | `Internal` | `v1.0` | `e5f60718293a4b5c6d7e8f0505050505.sdoc` |
| 5 | `DOC-2026-0005` | Executive Compensation Review 2026 | FIN | Reports | `Confidential` | `v1.0` | `f60718293a4b5c6d7e8f060606060606.sdoc` |
| 6 | `DOC-2026-0006` | HR Employee Disciplinary Protocol | HR | Policies | `Confidential` | `v1.0` | `0718293a4b5c6d7e8f07070707070707.sdoc` |
| 7 | `DOC-2026-0007` | M&A Vendor Acquisition NDA | LEG | Contracts | `Restricted` | `v1.0` | `18293a4b5c6d7e8f0808080808080808.sdoc` *(ACL: `mgr.finance`, `emp.alice`)* |
| 8 | `DOC-2026-0008` | Zero-Trust Penetration Test Findings 2026 | IT | Technical | `Restricted` | `v1.0` | `293a4b5c6d7e8f090909090909090909.sdoc` *(ACL: `officer.docs`)* |

---

## 4. Defense Walkthrough: Simulated Attacks & Verified Defenses

### Attack Demo 1: SQL Injection Attempt on Login
1. Go to `http://localhost/securedocs/login.php`.
2. In **Username**, enter:
   ```sql
   admin' OR '1'='1' -- 
   ```
3. In **Password**, enter anything (e.g., `password123`).
4. Click **Sign In Securely**.
5. **Expected Result:** Login is **rejected** with *"Invalid username or password."*
6. **Defense Explanation:** `config/db.php` sets `PDO::ATTR_EMULATE_PREPARES => false`, and `login.php` uses a parameterized query (`WHERE username = :username`). MySQL treats the entire injection payload as a literal string rather than executable SQL.
7. **Evidence:** Log in as `admin` or `auditor.sec` → open **Security Monitoring** → filter by **Auth & Lockouts** to show the `LOGIN_FAILED` entry capturing the exact payload and IP address.

---

### Attack Demo 2: URL IDOR & Unauthorized Restricted / Confidential Download
1. Sign in as **`emp.alice`** (`Alice@Secure2026!`).
2. Notice in **Document Vault** that `DOC-2026-0005` (*Confidential — Finance*) and `DOC-2026-0008` (*Restricted — IT*) are **not** shown in Authorized Documents (they appear redacted under **Clearance-Locked Records**).
3. Manually tamper with the browser URL:
   - Confidential IDOR test: `http://localhost/securedocs/documents/download.php?doc_id=5`
   - Restricted IDOR test: `http://localhost/securedocs/documents/download.php?doc_id=8`
4. **Expected Result:** Both requests return **HTTP 403 — Unauthorized Download Blocked**. No file bytes are sent.
5. **Evidence:** Sign in as **`auditor.sec`** (`Auditor@Secure2026!`) or **`admin`** → open **Security Monitoring** → click preset pill **Unauthorized & Rejected**. Both attempts appear highlighted in red with severity **`CRITICAL`** and action **`UNAUTHORIZED_DOWNLOAD_ATTEMPT`**, recording actor, target document, timestamp, and IP.

---

### Attack Demo 3: Physical File Tampering on Disk (Caught by SHA-256)
1. First, verify baseline: as `admin` or `officer.docs`, open **Integrity Checks**, verify `DOC-2026-0002` (*Remote Work & Acceptable Use Guidelines*) — status shows **`VERIFIED (Intact)`**.
2. Simulate an attacker/insider modifying a file directly on the server filesystem:
   - Open `C:\xampp\htdocs\securedocs\protected_storage\c3d4e5f60718293a4b5c6d7e8f030303.sdoc` in Notepad (or run in PowerShell):
     ```powershell
     Add-Content "C:\xampp\htdocs\securedocs\protected_storage\c3d4e5f60718293a4b5c6d7e8f030303.sdoc" "`nUNAUTHORIZED TAMPER LINE"
     ```
3. Return to SecureDocs and either:
   - Click **Verify Integrity** on `DOC-2026-0002`, **OR**
   - Attempt to **Download** `DOC-2026-0002` (`download.php?doc_id=2`).
4. **Expected Result:**
   - Download is **immediately halted (HTTP 409)** before any bytes are sent.
   - Red banner displays **`COMPROMISED / TAMPERED`**, showing **Expected Baseline SHA-256 Hash** vs **Recalculated Disk SHA-256 Hash** side by side.
   - Document status updates to **`Compromised`** across the Dashboard, Document Vault, and Reports.
   - A **`CRITICAL`** **`INTEGRITY_TAMPER_DETECTED`** event is logged in `audit_logs`.
5. **Restore after demo:** Copy the clean seed file back from `c:\Users\Administrator\Documents\GitHub\IAS - securedocs\securedocs\protected_storage\c3d4e5f60718293a4b5c6d7e8f030303.sdoc` and re-run **Verify Integrity** to show it return to **`VERIFIED (Intact)`**.

---

### Bonus Scenario Checks (All 7 Mandatory Scenarios)
- **Brute-Force Lockout & Admin Unlock:** Try logging in as `emp.bob` with the wrong password **5 times**. On attempt #5, account locks for **15 minutes** (`ACCOUNT_LOCKED` CRITICAL event). Sign in as `admin` → **User Management** → click **Unlock** on `emp.bob` (`ACCOUNT_UNLOCKED` logged).
- **Deactivated Account Block:** Try signing in as `inactive.user` (`Inactive@Secure2026!`) → blocked immediately and logged as `LOGIN_FAILED`.
- **Malicious File Upload Rejection:** Create a file containing `<?php echo "shell"; ?>`, rename it `invoice.pdf` (spoofed MIME) or `report.php.pdf` (double extension), and try uploading via **Upload Document** → rejected server-side by `finfo_file()` / magic bytes / embedded-extension block, logged as `DOC_UPLOAD_REJECTED`.
- **Cross-Department Delete Block:** Sign in as `emp.bob` (HR) and try accessing `documents/edit.php?id=3` (Finance doc) → HTTP 403 + logged as `UNAUTHORIZED_ACCESS_ATTEMPT`. Even via forged POST `action=delete`, `can_delete_document()` blocks and logs **`CRITICAL`**.
- **Version History Preservation:** Open `DOC-2026-0001` → **Versions** to inspect both `v1.0` (`Prior`) and `v2.0` (`Latest`), each with independent `.sdoc` files, SHA-256 digests, download links, and integrity checks. Upload `v3.0` as `officer.docs` or `admin` to verify `v2.0` automatically becomes `Prior` (`is_latest = 0`) while staying intact.
- **Immutable Audit Trail Database Trigger:** In phpMyAdmin SQL tab, try running `DELETE FROM audit_logs WHERE log_id = 1;` → MariaDB rejects it with:
  `Security Violation: audit_logs records are immutable and cannot be deleted.`
- **Printable & CSV-Safe Reports:** Sign in as `auditor.sec` → **Audit & Access Reports** → click **Print / Save PDF** or **Export CSV** (neutralizes Excel formula-injection characters `=`, `+`, `-`, `@`, logs `REPORT_EXPORTED`).

---

## 5. Security Controls Summary Matrix

| # | Mandatory Control | Implementation File(s) |
| :-: | :--- | :--- |
| 1 | Password Hashing (BCRYPT cost=12) | `includes/auth.php`, `securedocs.sql`, `profile.php`, `admin/users.php` |
| 2 | Brute-Force Lockout (5 attempts / 15 min) + IP Throttle | `login.php`, `login_attempts` table, `admin/users.php` |
| 3 | Server-Side RBAC & 4-Tier ACL Matrix | `includes/auth.php`, enforced on every endpoint |
| 4 | SQL Injection Prevention (`EMULATE_PREPARES => false`) | `config/db.php`, 100% prepared statements across all modules |
| 5 | XSS Prevention (`htmlspecialchars` ENT_QUOTES UTF-8) | `e()` in `includes/logger.php` + strict CSP (zero `unsafe-inline`) |
| 6 | CSRF Protection (`random_bytes(32)` + `hash_equals`) | `includes/csrf.php`, enforced on every POST including logout & keepalive |
| 7 | Session Security (HttpOnly, Strict SameSite, regen ID, 15m timeout) | `includes/auth.php`, `keepalive.php`, `assets/js/validation.js` |
| 8 | Upload Validation (`finfo_file`, magic bytes, 10MB, `.sdoc`, `.htaccess`) | `includes/file_security.php`, `protected_storage/.htaccess` |
| 9 | Immutable Audit Logging & Security Monitoring | `includes/logger.php`, MariaDB triggers, `admin/audit_logs.php`, `admin/reports.php` |
| 10 | Database Integrity (InnoDB, PK, FK, UNIQUE, ENUM, NOT NULL) | `securedocs.sql` |

| Username | Password | Role | Department | Status |
| --- | --- | --- | :---: | --- |
| `admin` | `Admin@Secure2026!` | System Administrator | IT | Active |
| `mgr.finance` | `MgrFin@Secure2026!` | Department Manager | FIN | Active |
| `officer.docs` | `Officer@Secure2026!` | Document Officer | IT | Active |
| `auditor.sec` | `Auditor@Secure2026!` | Auditor | LEG | Active |
| `emp.alice` | `Alice@Secure2026!` | Employee | FIN | Active |
| `inactive.user` | `Inactive@Secure2026!` | Employee | OPS | Inactive |