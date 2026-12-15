# SecureDocs — Complete User Simulation & Navigation Guide

**Enterprise Document Security and Access Management System**
Pure PHP 8.x · MariaDB / MySQL (PDO) · Vanilla HTML5 / CSS3 / JS

This guide explains **how SecureDocs works under the hood**, **how to navigate every screen**, and provides **complete, step-by-step simulations for every user role and seeded account** in the system.

---

## 1. How the System Works (End-to-End Architecture)

SecureDocs enforces **Defense-in-Depth** across four layers on every HTTP request:

1. **Authentication & Session Security (`login.php`, `Auth/SessionAuth.php`, `keepalive.php`)**
   - Passwords are verified against **BCRYPT (`cost=12`)** hashes.
   - **Brute-Force Protection:** `5` failed login attempts lock an account for **`15` minutes** (`account_status = 'Locked'`, `ACCOUNT_LOCKED` logged as `CRITICAL`). An IP-level throttle also blocks excessive failures (`15` attempts per window).
   - **Session Hardening:** `HttpOnly`, `SameSite=Strict`, regenerated session IDs on login, and a **`15`-minute (`900s`) inactivity timeout**. A warning modal appears **`2` minutes (`120s`)** before expiry, letting you click **Stay Signed In** (calls `keepalive.php` with CSRF token).
   - **Active Session Registry:** Users can view and revoke individual or all other active sessions from **My Profile & Security** (`profile.php`).

2. **4-Tier Classification & RBAC/ACL Matrix (`Auth/RolePermissions.php`)**
   - Every document belongs to a **Department** (`IT`, `HR`, `FIN`, `OPS`, `LEG`) and one of **4 Classification Tiers**:
     - **`Public`**: Viewable and downloadable by all authenticated users (including Auditors).
     - **`Internal`**: Viewable and downloadable by users in the **same department** (or users with an explicit ACL grant).
     - **`Confidential`**: Viewable and downloadable by the **Department Manager** of that department, **Document Officers** (same department, owner, or uploader), **System Administrators**, or users with an explicit ACL grant. *(Auditors can inspect metadata only—no physical download.)*
     - **`Restricted`**: Hidden/locked by default even from same-department staff. Accessible **only** to **System Administrators** and users with an active (non-expired) row in `document_permissions` (`can_view = 1`, `can_download = 1`). *(Auditors can inspect metadata only—no physical download.)*
   - **Soft-Deleted (`Deleted`) Documents:** Hidden from all non-oversight roles; only **System Administrators** and **Auditors** can inspect deleted records, and physical downloads are blocked for everyone.

3. **Protected Storage & SHA-256 Integrity (`documents/upload.php`, `documents/download.php`, `documents/verify_integrity.php`)**
   - Uploaded files are validated server-side using `finfo_file()` MIME inspection, magic-byte checks, a `10 MB` size cap, and embedded-extension blocking (e.g., `.php.pdf` is rejected).
   - Files are saved in `protected_storage/` (blocked from direct HTTP access via `.htaccess` -> `403 Forbidden`) using randomized `.sdoc` filenames.
   - Every version stores a **SHA-256 hash** in `document_versions`. Before any download streams bytes—or when **Verify Integrity** is run—SecureDocs recalculates the disk file's SHA-256 hash. If it mismatches, download is **halted (`HTTP 409`)**, the document is marked **`Compromised`** / **`Quarantined`**, and a **`CRITICAL` `INTEGRITY_TAMPER_DETECTED`** event is logged.

4. **Immutable Audit Trail (`Services/AuditLoggerService.php`, `securedocs.sql`)**
   - Every login, failure, lockout, upload, view, download, permission change, integrity check, and report export writes to `audit_logs`.
   - MariaDB triggers (`trg_audit_logs_no_update`, `trg_audit_logs_no_delete`) prevent any `UPDATE` or `DELETE` on `audit_logs` at the database level.

---

## 2. Global Navigation & Shared UI Guide

Once signed in at `http://localhost/securedocs/login.php`, every user sees a **Left Sidebar** and a **Top Header Bar**:

### Sidebar Navigation (Role-Filtered)
| Menu Item | URL | Who Sees It | Purpose |
| :--- | :--- | :--- | :--- |
| **Dashboard** | `index.php` | All 5 roles | Role-tailored overview, KPIs, charts, and quick queues |
| **Document Vault** | `documents/index.php` | All 5 roles | Search, filter, sort, and browse Authorized vs. Clearance-Locked docs |
| **Upload Document** | `documents/upload.php` | Admin, Dept Manager, Doc Officer, Employee | Upload new `.sdoc`-protected records (hidden from Auditor) |
| **Integrity Checks** | `documents/verify_integrity.php` | All 5 roles | Run SHA-256 verification against stored baselines |
| **Security Monitoring** | `admin/audit_logs.php` | Admin, Auditor | Full enterprise audit trail with severity & preset filters |
| **Audit & Access Reports** | `admin/reports.php` | Admin, Auditor | Executive compliance summaries, Print/PDF, and CSV export |
| **User Management** | `admin/users.php` | Admin only | Create/edit accounts, assign roles/depts, unlock, reset passwords |
| **My Profile & Security** | `profile.php` | All 5 roles | Avatar cropper, MFA enrollment, active sessions, password change, explicit ACLs |
| **System Logs** | `documents/system_logs.php` | Admin, Dept Manager, Doc Officer, Auditor | Operational lifecycle logs (scoped by role/department) |

### Top Header Bar Controls
- **Theme Toggle (Sun/Moon icon):** Switches between Light and Dark themes (persisted via `api/theme.php`).
- **Quick CTA Button:** Shows **Upload Doc** for operational roles, or **Audit Reports** for Auditors.
- **User Menu Pill (Top-Right):** Displays your name, role badge, department badge, link to **My Profile & Security**, and **Sign Out** (CSRF-protected `POST` to `logout.php`).

### Inside Key Shared Screens
- **Document Vault (`documents/index.php`):**
  - **Tabs:** Switch between **Authorized Documents** and **Clearance-Locked Records** (redacted view of `Confidential`/`Restricted` items you lack clearance for).
  - **Filters:** Search box, Category, Classification, Department, File Type, Status (`Active`, `Archived`, plus `Deleted` for Admin/Auditor), Sort, and Per-Page (`25`/`50`/`100`).
  - **Export CSV:** Exports selected or filtered authorized rows with Excel formula-injection neutralization.
- **Document Detail (`documents/view.php?id=<doc_id>`):**
  - Action bar dynamically shows **Download**, **Verify Integrity**, **Versions**, **Permissions** (Admin/Dept Manager), and **Manage** (Edit/Archive/Delete).
  - Displays metadata, current SHA-256 hash (with **Copy Hash**), Version History preview, Explicit User Permissions (if authorized), and Document Security & Access Trail.
- **My Profile & Security (`profile.php`):**
  - **Account Identity & Clearance:** Upload/crop profile photo, view employee code/role/dept, and enable MFA.
  - **Active Sessions:** Inspect IP/user-agent/last-active and revoke individual sessions or **Revoke All Other Sessions**.
  - **Change Password:** Enforces minimum `12`-character policy.
  - **Recent Account Security Events** & **Explicitly Assigned Document Clearances**.

---

## 3. Seeded Accounts Reference

| Username | Password | Role | Dept | Status |
| :--- | :--- | :--- | :---: | :--- |
| `admin` | `HOW` | System Administrator | IT | Active |
| `mgr.finance` | `MgrFin@Secure2026!` | Department Manager | FIN | Active |
| `mgr.hr` | `MgrHr@Secure2026!` | Department Manager | HR | Active |
| `mgr.ops` | *(seeded in DB)* | Department Manager | OPS | Active |
| `officer.docs` | `Officer@Secure2026!` | Document Officer | IT | Active |
| `emp.alice` | `Alice@Secure2026!` | Employee | FIN | Active |
| `emp.bob` | `Bob@Secure2026!` | Employee | HR | Active |
| `auditor.sec` | `Auditor@Secure2026!` | Auditor | LEG | Active |
| `inactive.user` | `Inactive@Secure2026!` | Employee | OPS | **Inactive** |
| `emp.rachel` | *(seeded in DB)* | Employee | FIN | **Locked** |

---

## 4. Complete Role-by-Role Simulations

### Simulation A: System Administrator (`admin` / `HOW`)
**Goal:** Operate the Security Operations Center (SOC), manage users/lockouts, oversee governance queues, and audit all documents.

1. **Sign In & SOC Dashboard (`index.php`)**
   - Sign in as `admin`. You land on **Security Posture Overview** (`Security Operations Dashboard`).
   - Top-right quick actions: **Verify Integrity** and **System Logs**.
   - **Governance & Activity Panel:** Use the 3 tabs (**Requests**, **Reviews**, **Locked**) to approve/deny pending access requests, review scheduled items, or unlock locked accounts (e.g., `emp.rachel`) directly from the dashboard.
   - **Telemetry Charts:** Inspect **Security Events Trend** and **Access Activity by Hour** (highlights off-hours `22:00–05:59` activity). Click **Data Table** on any chart to toggle an accessible tabular view.
2. **User & Account Management (`admin/users.php`)**
   - Click **User Management** in the sidebar.
   - **Unlock a Locked Account:** Locate `emp.rachel` (status `Locked`) and click **Unlock** -> resets `failed_login_count` to `0`, sets status to `Active`, and logs `ACCOUNT_UNLOCKED`.
   - **Create a New User:** Use **Create New Enterprise Account** at the bottom, fill in employee code, username, email, full name, role, department, and initial password (`>= 12` chars).
   - **Edit / Deactivate / Reset Password:** Click **Edit** on any user to open the modal, change role/department, toggle Active/Inactive, or issue a password reset.
3. **Full Vault & ACL Control (`documents/index.php` -> `documents/permissions.php`)**
   - Open **Document Vault**. As `admin`, you see all documents across all 5 departments (`Public`, `Internal`, `Confidential`, `Restricted`), and can filter Status by `Deleted` as well.
   - Open `DOC-2026-0007` (*M&A Vendor Acquisition NDA*, `Restricted`) -> click **Permissions** -> grant or revoke `can_view` / `can_download` with an optional expiration date for any user.
4. **Security Monitoring & Reports (`admin/audit_logs.php`, `admin/reports.php`)**
   - Open **Security Monitoring** to filter all `audit_logs` by severity (`INFO`, `WARNING`, `CRITICAL`), action type, or preset pills (e.g., **Unauthorized & Rejected**, **Auth & Lockouts**).
   - Open **Audit & Access Reports** to generate executive summaries, click **Print / Save PDF**, or **Export CSV**.

---

### Simulation B: Department Manager (`mgr.finance` / `MgrFin@Secure2026!` & `mgr.hr` / `MgrHr@Secure2026!`)
**Goal:** Govern department documents, manage `Restricted` ACLs for your department, and verify cross-department isolation.

1. **Department Governance Dashboard (`index.php`)**
   - Sign in as `mgr.finance` (Finance Department). You land on **Department Governance Overview**.
   - Quick actions: **Manage Permissions**, **Verify Dept Integrity**, and **System Logs**.
   - **Department Clearances & Reviews:** Approve or deny access requests scoped to Finance.
   - **Charts:** View **Department Classification Breakdown**, **Department Security Trend**, and **Department Access Activity by Hour**.
2. **Department Document Access & ACL Management**
   - Open **Document Vault**. You see all `Public` docs, Finance `Internal` (`DOC-2026-0003`) & `Confidential` (`DOC-2026-0005`), plus `DOC-2026-0007` (`Restricted` — explicitly assigned to `mgr.finance`).
   - Open a Finance document -> click **Manage** (`documents/edit.php`) to edit metadata, **Archive** (`status = Archived`), or **Delete** (soft-delete).
   - Open **Permissions** (`documents/permissions.php`) on a Finance document to grant/revoke explicit user access.
3. **Cross-Department Isolation Test (`mgr.hr`)**
   - Sign out and sign in as `mgr.hr` (`MgrHr@Secure2026!`).
   - In **Document Vault**, notice Finance's `DOC-2026-0003` (`Internal`) and `DOC-2026-0005` (`Confidential`) are **not** in Authorized Documents.
   - Attempt to open `documents/edit.php?id=5` directly in the address bar -> **Blocked (`HTTP 403`)** and logged as `UNAUTHORIZED_ACCESS_ATTEMPT`.
4. **Department-Scoped System Logs (`documents/system_logs.php`)**
   - Click **System Logs** in the sidebar. Results are strictly filtered server-side to your department (`HR` for `mgr.hr`, `FIN` for `mgr.finance`).

---

### Simulation C: Document Officer (`officer.docs` / `Officer@Secure2026!`)
**Goal:** Maintain document custody, upload new files, manage version history, and run SHA-256 integrity checks—without delete privileges.

1. **Custody & Integrity Dashboard (`index.php`)**
   - Sign in as `officer.docs`. You land on **Document Custody & Integrity Overview**.
   - Quick actions: **Run Integrity Check**, **Upload Document**, **Open Vault**.
   - Review **SHA-256 Verification Run History** and **Custody Classification Breakdown**.
2. **Upload a New Document (`documents/upload.php`)**
   - Click **Upload Document** in the sidebar.
   - Fill in Title, Department (Document Officers can upload to any department), Category, Classification (`Public`, `Internal`, `Confidential`, or `Restricted`), and select a valid file (e.g., `.pdf`, `.docx`, `.txt`, `.csv`, max `10 MB`).
   - Submit -> file is MIME-verified, stored in `protected_storage/<random>.sdoc`, hashed with SHA-256, and logged as `DOC_UPLOADED`.
   - *(Negative test: renaming a `.php` file to `shell.pdf` or `test.php.pdf` is rejected and logged as `DOC_UPLOAD_REJECTED`.)*
3. **Version History Management (`documents/versions.php`)**
   - Open `DOC-2026-0001` (*Information Security Policy Handbook*) -> click **Versions (2)**.
   - Inspect `v1.0` (`Prior`) and `v2.0` (`Latest`), each with its own `.sdoc` file and SHA-256 hash.
   - Upload `v3.0` -> `v2.0` automatically becomes `Prior` (`is_latest = 0`) while remaining downloadable and verifiable.
4. **SHA-256 Integrity Verification (`documents/verify_integrity.php`)**
   - Click **Integrity Checks** in the sidebar.
   - Click **Verify Integrity** on any document (or run a batch check). Intact files show **`VERIFIED (Intact)`**; tampered files show **`COMPROMISED / TAMPERED`** with Expected vs. Actual SHA-256 hashes side by side.
5. **Delete Restriction Check**
   - Open any document -> click **Manage** (`documents/edit.php`). Notice you can **Edit** metadata and **Archive/Restore**, but **Delete is not permitted** for Document Officers (`can_delete_document()` returns `false`).

---

### Simulation D: Employee (`emp.alice` / `Alice@Secure2026!` & `emp.bob` / `Bob@Secure2026!`)
**Goal:** Access authorized workspace documents, manage personal security, and verify strict clearance boundaries.

1. **Personal Workspace Dashboard (`index.php`)**
   - Sign in as `emp.alice` (Finance Department). You land on **My Workspace & Security**.
   - View **My Accessible Documents**, **My Account & Security** card (MFA status, password age, active sessions), **My Document Tiers**, and **My Recent Activity**.
   - Notice **Security Monitoring**, **Audit & Access Reports**, **User Management**, and **System Logs** are **hidden** from the sidebar.
2. **Authorized vs. Clearance-Locked Vault (`documents/index.php`)**
   - Open **Document Vault**.
   - Under **Authorized Documents**, `emp.alice` sees `Public` docs (`DOC-2026-0001`, `DOC-2026-0002`), Finance `Internal` (`DOC-2026-0003`), and `DOC-2026-0007` (*M&A Vendor Acquisition NDA*, `Restricted` — explicitly granted in `document_permissions`).
   - Switch to the **Clearance-Locked Records** tab -> `DOC-2026-0005` (`Confidential` FIN) and `DOC-2026-0008` (`Restricted` IT) appear redacted.
3. **Upload & Self-Owned Lifecycle (`documents/upload.php`)**
   - Open **Upload Document**. Employees can only upload to their **own department** and only as **`Public`** or **`Internal`**.
   - For documents you uploaded yourself (`uploaded_by = your user_id`, `Public`/`Internal`), you can **Edit** or **Delete** them; you cannot edit/delete other users' documents.
4. **IDOR & Cross-Department Block (`emp.bob` / `Bob@Secure2026!`)**
   - Sign in as `emp.bob` (HR Department). `emp.bob` can access HR `Internal` (`DOC-2026-0006` is `Confidential` so it is locked!) and `Public` docs, but **cannot** access Finance `Internal` (`DOC-2026-0003`).
   - Try navigating directly to `documents/download.php?doc_id=5` or `documents/download.php?doc_id=8` -> **Blocked (`HTTP 403`)** with `UNAUTHORIZED_DOWNLOAD_ATTEMPT` logged.
5. **My Profile & Security (`profile.php`)**
   - Click **My Profile & Security** -> inspect **Explicitly Assigned Document Clearances**, upload/crop an avatar, enable MFA, or revoke other sessions.

---

### Simulation E: Auditor (`auditor.sec` / `Auditor@Secure2026!`)
**Goal:** Perform read-only enterprise compliance oversight, inspect audit trails, verify integrity, and export reports without modifying data or downloading sensitive files.

1. **Compliance & Audit Oversight Dashboard (`index.php`)**
   - Sign in as `auditor.sec` (Legal Department). You land on **Compliance & Audit Oversight**.
   - Quick actions: **Open Audit Console**, **Compliance Reports**, **Integrity Status**.
   - Notice **Upload Document** is **absent** from both the sidebar and topbar.
2. **Read-Only Metadata Inspection vs. Download Restriction (`documents/index.php`, `documents/view.php`)**
   - Open **Document Vault**. Auditors can inspect metadata across **all 4 tiers** (including `Confidential`, `Restricted`, and `Deleted` records).
   - Open `DOC-2026-0001` (`Public`) -> **Download** button is available.
   - Open `DOC-2026-0005` (`Confidential`) or `DOC-2026-0007` (`Restricted`) -> **Download** is **blocked**; a notice states: *"Auditor accounts retain read-only metadata, hash, and audit oversight; physical downloads are restricted to Public documents."*
   - **Edit / Manage / Permissions / Upload Version** actions are all disabled for Auditors.
3. **Security Monitoring (`admin/audit_logs.php`)**
   - Click **Security Monitoring** in the sidebar.
   - Use preset filter pills (e.g., **Unauthorized & Rejected**, **Tamper Alerts**, **Auth & Lockouts**) to investigate incidents across all departments.
4. **Audit & Access Reports (`admin/reports.php`)**
   - Click **Audit & Access Reports** -> review executive metrics, click **Print / Save PDF**, or click **Export CSV** (logs `REPORT_EXPORTED` and neutralizes formula characters `=`, `+`, `-`, `@`).
5. **Integrity Status (`documents/verify_integrity.php`)**
   - Run or inspect SHA-256 verification checks across the repository without altering any document metadata.

---

### Simulation F: Deactivated & Locked Account States
1. **Deactivated Account (`inactive.user` / `Inactive@Secure2026!`)**
   - Attempt to sign in at `login.php` -> immediately rejected; `LOGIN_FAILED` is recorded in `audit_logs`.
2. **Locked Account (`emp.rachel` or 5x failed attempts on `emp.bob`)**
   - After `5` failed password attempts, the account enters `Locked` status for `15` minutes (`ACCOUNT_LOCKED` `CRITICAL` event).
   - Only a **System Administrator** (`admin`) can clear the lock early via **User Management** (`admin/users.php` -> **Unlock**) or the Dashboard **Locked** governance tab.

---

## 5. Cross-Role End-to-End Lifecycle Simulation

To see all 5 roles interact in sequence:
1. **Upload & Hash (`officer.docs`):** Upload a new `Confidential` Finance report in `documents/upload.php` -> stored as `.sdoc` with SHA-256 baseline.
2. **Lock Check (`emp.alice`):** Sign in as `emp.alice` -> confirm the new `Confidential` report appears under **Clearance-Locked Records** in `documents/index.php` (cannot download).
3. **Governance & Clearance (`mgr.finance` or `admin`):** Sign in as `mgr.finance` -> open the report -> **Permissions** -> grant `emp.alice` explicit `can_view` + `can_download`.
4. **Verified Access (`emp.alice`):** Sign back in as `emp.alice` -> the report now appears under **Authorized Documents** and downloads cleanly.
5. **Versioning (`officer.docs`):** Sign in as `officer.docs` -> open **Versions** -> upload `v2.0` -> `v1.0` becomes `Prior` and `v2.0` becomes `Latest`.
6. **Compliance Audit (`auditor.sec`):** Sign in as `auditor.sec` -> open **Security Monitoring** (`admin/audit_logs.php`) and **Audit & Access Reports** (`admin/reports.php`) -> confirm the entire chain (`DOC_UPLOADED`, `PERMISSION_GRANTED`, `DOC_DOWNLOADED`, `DOC_VERSION_UPLOADED`) is permanently recorded and exportable.
