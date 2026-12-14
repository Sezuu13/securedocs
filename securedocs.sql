-- =============================================================================
-- SecureDocs: Enterprise Document Security and Access Management System
-- Database Schema & Realistic Fictional Seed Data
-- Target Engine: MariaDB 10.4+ / MySQL 8.0+ (XAMPP / phpMyAdmin Compatible)
-- =============================================================================

CREATE DATABASE IF NOT EXISTS `securedocs`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `securedocs`;

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
SET time_zone = "+08:00";
SET FOREIGN_KEY_CHECKS = 0;

-- Drop triggers first if re-importing
DROP TRIGGER IF EXISTS `trg_audit_logs_no_update`;
DROP TRIGGER IF EXISTS `trg_audit_logs_no_delete`;

-- Drop tables in safe order
DROP TABLE IF EXISTS `audit_logs`;
DROP TABLE IF EXISTS `login_attempts`;
DROP TABLE IF EXISTS `document_permissions`;
DROP TABLE IF EXISTS `document_versions`;
DROP TABLE IF EXISTS `documents`;
DROP TABLE IF EXISTS `users`;
DROP TABLE IF EXISTS `departments`;

SET FOREIGN_KEY_CHECKS = 1;

-- =============================================================================
-- 1. DEPARTMENTS
-- =============================================================================
CREATE TABLE `departments` (
    `department_id`   INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `department_code` VARCHAR(10)  NOT NULL,
    `department_name` VARCHAR(100) NOT NULL,
    `description`     VARCHAR(255) NOT NULL DEFAULT '',
    `created_at`      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`department_id`),
    UNIQUE KEY `uq_department_code` (`department_code`),
    UNIQUE KEY `uq_department_name` (`department_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 2. USERS
-- =============================================================================
CREATE TABLE `users` (
    `user_id`              INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `employee_code`        VARCHAR(20)  NOT NULL,
    `username`             VARCHAR(50)  NOT NULL,
    `email`                VARCHAR(120) NOT NULL,
    `full_name`            VARCHAR(120) NOT NULL,
    `password_hash`        VARCHAR(255) NOT NULL,
    `role`                 ENUM(
                               'System Administrator',
                               'Department Manager',
                               'Document Officer',
                               'Employee',
                               'Auditor'
                           ) NOT NULL,
    `department_id`        INT UNSIGNED NOT NULL,
    `account_status`       ENUM('Active', 'Inactive', 'Locked') NOT NULL DEFAULT 'Active',
    `failed_login_count`   TINYINT UNSIGNED NOT NULL DEFAULT 0,
    `locked_until`         DATETIME NULL DEFAULT NULL,
    `last_login_at`        DATETIME NULL DEFAULT NULL,
    `last_login_ip`        VARCHAR(45) NULL DEFAULT NULL,
    `must_change_password` TINYINT(1) NOT NULL DEFAULT 0,
    `password_changed_at`  DATETIME NULL DEFAULT NULL,
    `created_by`           INT UNSIGNED NULL DEFAULT NULL,
    `created_at`           DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`           DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`user_id`),
    UNIQUE KEY `uq_users_employee_code` (`employee_code`),
    UNIQUE KEY `uq_users_username` (`username`),
    UNIQUE KEY `uq_users_email` (`email`),
    KEY `idx_users_department` (`department_id`),
    KEY `idx_users_role` (`role`),
    KEY `idx_users_status` (`account_status`),
    KEY `idx_users_created_by` (`created_by`),
    CONSTRAINT `fk_users_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`department_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_users_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 3. DOCUMENTS
-- =============================================================================
CREATE TABLE `documents` (
    `document_id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `document_code`         VARCHAR(25)  NOT NULL,
    `title`                 VARCHAR(180) NOT NULL,
    `description`           TEXT         NOT NULL,
    `category`              ENUM('Policies', 'Contracts', 'Reports', 'Memos', 'Technical') NOT NULL,
    `department_id`         INT UNSIGNED NOT NULL,
    `owner_user_id`         INT UNSIGNED NOT NULL,
    `uploaded_by`           INT UNSIGNED NOT NULL,
    `classification`        ENUM('Public', 'Internal', 'Confidential', 'Restricted') NOT NULL,
    `status`                ENUM('Active', 'Archived', 'Deleted') NOT NULL DEFAULT 'Active',
    `integrity_status`      ENUM('Unverified', 'Verified', 'Compromised') NOT NULL DEFAULT 'Verified',
    `last_verified_at`      DATETIME NULL DEFAULT NULL,
    `last_verified_by`      INT UNSIGNED NULL DEFAULT NULL,
    `current_version_label` VARCHAR(20)  NOT NULL DEFAULT 'v1.0',
    `original_filename`     VARCHAR(255) NOT NULL,
    `stored_filename`       VARCHAR(100) NOT NULL,
    `mime_type`             VARCHAR(120) NOT NULL,
    `file_extension`        VARCHAR(15)  NOT NULL,
    `file_size_bytes`       BIGINT UNSIGNED NOT NULL,
    `file_hash`             CHAR(64)     NOT NULL,
    `is_soft_deleted`       TINYINT(1)   NOT NULL DEFAULT 0,
    `deleted_at`            DATETIME NULL DEFAULT NULL,
    `deleted_by`            INT UNSIGNED NULL DEFAULT NULL,
    `created_at`            DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`            DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`document_id`),
    UNIQUE KEY `uq_documents_code` (`document_code`),
    UNIQUE KEY `uq_documents_stored_filename` (`stored_filename`),
    KEY `idx_docs_dept` (`department_id`),
    KEY `idx_docs_owner` (`owner_user_id`),
    KEY `idx_docs_uploader` (`uploaded_by`),
    KEY `idx_docs_classification` (`classification`),
    KEY `idx_docs_category` (`category`),
    KEY `idx_docs_status` (`status`),
    KEY `idx_docs_integrity` (`integrity_status`),
    KEY `idx_docs_deleted_by` (`deleted_by`),
    KEY `idx_docs_verified_by` (`last_verified_by`),
    CONSTRAINT `fk_docs_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`department_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_docs_owner`
        FOREIGN KEY (`owner_user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_docs_uploader`
        FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_docs_verified_by`
        FOREIGN KEY (`last_verified_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT `fk_docs_deleted_by`
        FOREIGN KEY (`deleted_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 4. DOCUMENT VERSIONS
-- Preserves full history: physical file, SHA-256 hash, uploader, timestamp
-- =============================================================================
CREATE TABLE `document_versions` (
    `version_id`        INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `document_id`       INT UNSIGNED NOT NULL,
    `version_number`    VARCHAR(20)  NOT NULL,
    `version_major`     INT UNSIGNED NOT NULL DEFAULT 1,
    `version_minor`     INT UNSIGNED NOT NULL DEFAULT 0,
    `original_filename` VARCHAR(255) NOT NULL,
    `stored_filename`   VARCHAR(100) NOT NULL,
    `mime_type`         VARCHAR(120) NOT NULL,
    `file_extension`    VARCHAR(15)  NOT NULL,
    `file_size_bytes`   BIGINT UNSIGNED NOT NULL,
    `file_hash`         CHAR(64)     NOT NULL,
    `change_summary`    VARCHAR(500) NOT NULL DEFAULT 'Initial document upload.',
    `uploaded_by`       INT UNSIGNED NOT NULL,
    `is_latest`         TINYINT(1)   NOT NULL DEFAULT 1,
    `integrity_status`  ENUM('Unverified', 'Verified', 'Compromised') NOT NULL DEFAULT 'Verified',
    `last_verified_at`  DATETIME NULL DEFAULT NULL,
    `created_at`        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`version_id`),
    UNIQUE KEY `uq_doc_version` (`document_id`, `version_number`),
    UNIQUE KEY `uq_doc_versions_stored_filename` (`stored_filename`),
    KEY `idx_versions_doc_latest` (`document_id`, `is_latest`),
    KEY `idx_versions_uploaded_by` (`uploaded_by`),
    CONSTRAINT `fk_versions_document`
        FOREIGN KEY (`document_id`) REFERENCES `documents` (`document_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_versions_uploader`
        FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 5. DOCUMENT PERMISSIONS (Explicit ACL for Restricted Classification)
-- =============================================================================
CREATE TABLE `document_permissions` (
    `permission_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `document_id`   INT UNSIGNED NOT NULL,
    `user_id`       INT UNSIGNED NOT NULL,
    `can_view`      TINYINT(1)   NOT NULL DEFAULT 1,
    `can_download`  TINYINT(1)   NOT NULL DEFAULT 1,
    `granted_by`    INT UNSIGNED NOT NULL,
    `notes`         VARCHAR(255) NOT NULL DEFAULT '',
    `expires_at`    DATETIME NULL DEFAULT NULL,
    `created_at`    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`permission_id`),
    UNIQUE KEY `uq_doc_user_permission` (`document_id`, `user_id`),
    KEY `idx_perm_user` (`user_id`),
    KEY `idx_perm_granted_by` (`granted_by`),
    CONSTRAINT `fk_perm_document`
        FOREIGN KEY (`document_id`) REFERENCES `documents` (`document_id`)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT `fk_perm_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT `fk_perm_granted_by`
        FOREIGN KEY (`granted_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 6. LOGIN ATTEMPTS (Brute-Force Tracking per Username & IP Address)
-- =============================================================================
CREATE TABLE `login_attempts` (
    `attempt_id`     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `username`       VARCHAR(100) NOT NULL,
    `user_id`        INT UNSIGNED NULL DEFAULT NULL,
    `ip_address`     VARCHAR(45)  NOT NULL,
    `user_agent`     VARCHAR(255) NULL DEFAULT NULL,
    `was_successful` TINYINT(1)   NOT NULL DEFAULT 0,
    `failure_reason` VARCHAR(120) NULL DEFAULT NULL,
    `attempted_at`   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`attempt_id`),
    KEY `idx_login_username_time` (`username`, `attempted_at`),
    KEY `idx_login_ip_time` (`ip_address`, `attempted_at`),
    KEY `idx_login_user_id` (`user_id`),
    CONSTRAINT `fk_login_attempts_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 7. AUDIT LOGS (Append-Only Immutable Security Trail)
-- =============================================================================
CREATE TABLE `audit_logs` (
    `log_id`             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id`            INT UNSIGNED NULL DEFAULT NULL,
    `username_snapshot`  VARCHAR(100) NULL DEFAULT NULL,
    `action_type`        ENUM(
                             'LOGIN_SUCCESS',
                             'LOGIN_FAILED',
                             'ACCOUNT_LOCKED',
                             'ACCOUNT_UNLOCKED',
                             'LOGOUT',
                             'SESSION_TIMEOUT',
                             'PASSWORD_CHANGE',
                             'USER_CREATED',
                             'USER_UPDATED',
                             'USER_STATUS_CHANGED',
                             'ROLE_CHANGED',
                             'DOC_UPLOAD',
                             'DOC_UPLOAD_REJECTED',
                             'DOC_VIEW',
                             'DOC_DOWNLOAD',
                             'DOC_UPDATE',
                             'DOC_VERSION_UPLOAD',
                             'DOC_ARCHIVE',
                             'DOC_RESTORE',
                             'DOC_DELETE',
                             'PERMISSION_GRANTED',
                             'PERMISSION_REVOKED',
                             'INTEGRITY_CHECK_PASS',
                             'INTEGRITY_TAMPER_DETECTED',
                             'UNAUTHORIZED_ACCESS_ATTEMPT',
                             'UNAUTHORIZED_DOWNLOAD_ATTEMPT',
                             'REPORT_EXPORTED'
                         ) NOT NULL,
    `target_document_id` INT UNSIGNED NULL DEFAULT NULL,
    `target_user_id`     INT UNSIGNED NULL DEFAULT NULL,
    `description`        TEXT NOT NULL,
    `ip_address`         VARCHAR(45) NOT NULL,
    `user_agent`         VARCHAR(255) NULL DEFAULT NULL,
    `severity`           ENUM('INFO', 'WARNING', 'CRITICAL') NOT NULL DEFAULT 'INFO',
    `created_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`log_id`),
    KEY `idx_audit_action_time` (`action_type`, `created_at`),
    KEY `idx_audit_severity_time` (`severity`, `created_at`),
    KEY `idx_audit_user_time` (`user_id`, `created_at`),
    KEY `idx_audit_doc_time` (`target_document_id`, `created_at`),
    KEY `idx_audit_target_user` (`target_user_id`),
    KEY `idx_audit_created_at` (`created_at`),
    CONSTRAINT `fk_audit_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT `fk_audit_target_doc`
        FOREIGN KEY (`target_document_id`) REFERENCES `documents` (`document_id`)
        ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT `fk_audit_target_user`
        FOREIGN KEY (`target_user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- SEED DATA: DEPARTMENTS
-- =============================================================================
INSERT INTO `departments` (`department_id`, `department_code`, `department_name`, `description`) VALUES
(1, 'IT',  'Information Technology',  'Enterprise infrastructure, cybersecurity, and application systems.'),
(2, 'HR',  'Human Resources',         'Talent management, employee relations, and workplace policies.'),
(3, 'FIN', 'Finance & Accounting',    'Financial planning, reporting, treasury, and payroll operations.'),
(4, 'OPS', 'Operations',              'Core business operations, vendor logistics, and facilities.'),
(5, 'LEG', 'Legal & Compliance',      'Contracts, regulatory compliance, risk governance, and internal audit.');

-- =============================================================================
-- SEED DATA: USERS (All passwords hashed with BCRYPT cost=12)
-- Credentials are documented in SETUP_AND_DEFENSE_GUIDE.md
-- =============================================================================
INSERT INTO `users` (
    `user_id`, `employee_code`, `username`, `email`, `full_name`,
    `password_hash`, `role`, `department_id`, `account_status`,
    `failed_login_count`, `locked_until`, `last_login_at`, `last_login_ip`,
    `must_change_password`, `password_changed_at`, `created_by`, `created_at`
) VALUES
(1, 'EMP-0001', 'admin',         'admin@securedocs.local',       'Marcus Vance',
 '$2y$12$NFQflmhAWddYua.kKOs8BOKc3enUAXtHFwTrDi79isGeAmViXpmEi',
 'System Administrator', 1, 'Active', 0, NULL, '2026-12-14 08:30:00', '127.0.0.1', 0, '2026-10-01 09:00:00', NULL, '2026-01-05 08:00:00'),

(2, 'EMP-0002', 'mgr.finance',   'elena.rojas@securedocs.local', 'Elena Rojas',
 '$2y$12$yu6L2GF14jAQy7.naVgC0Oz96GfNlN.FOWrS0RT/hXcAgSJ2x1Dby',
 'Department Manager',   3, 'Active', 0, NULL, '2026-12-14 09:05:00', '127.0.0.1', 0, '2026-10-03 10:15:00', 1, '2026-01-10 08:30:00'),

(3, 'EMP-0003', 'mgr.hr',        'david.chen@securedocs.local',  'David Chen',
 '$2y$12$z9UVcGNgh0BlwwrbdGTTc.ChXZk9X4sVeChIx/wLdsEmmQUGTOSvO',
 'Department Manager',   2, 'Active', 0, NULL, '2026-12-13 14:22:00', '127.0.0.1', 0, '2026-10-04 11:00:00', 1, '2026-01-10 08:45:00'),

(4, 'EMP-0004', 'officer.docs',  'nina.patel@securedocs.local',  'Nina Patel',
 '$2y$12$ugWip4eRuT6n6O2/7JxtmeAjK98b3MPvzYLL3y8Qeah.XlGahvvTK',
 'Document Officer',     1, 'Active', 0, NULL, '2026-12-14 09:40:00', '127.0.0.1', 0, '2026-10-12 09:30:00', 1, '2026-01-12 09:00:00'),

(5, 'EMP-0005', 'emp.alice',     'alice.santos@securedocs.local','Alice Santos',
 '$2y$12$i/15Yr6CpBNbwq4n9O4EweZ1RSTXUAuV8JKLDxu1TYxe6qDNgoAVu',
 'Employee',             3, 'Active', 0, NULL, '2026-12-14 10:00:00', '127.0.0.1', 0, '2026-10-15 14:00:00', 1, '2026-01-15 09:00:00'),

(6, 'EMP-0006', 'emp.bob',       'bob.reyes@securedocs.local',   'Bob Reyes',
 '$2y$12$aQrDNKH1y.//OO/6TMYj/O5/wgfiGqWCe/FdSDUeJlMEtKRL3tx5u',
 'Employee',             2, 'Active', 0, NULL, '2026-12-13 16:45:00', '127.0.0.1', 0, '2026-10-16 15:20:00', 1, '2026-01-15 09:15:00'),

(7, 'EMP-0007', 'auditor.sec',   'sofia.lim@securedocs.local',   'Sofia Lim',
 '$2y$12$ZcJ3uMYQvpkfAKv07c89IeyaARTb7cYnnDHJCJjKgUC0CmtZdpcfu',
 'Auditor',              5, 'Active', 0, NULL, '2026-12-14 10:15:00', '127.0.0.1', 0, '2026-10-20 08:45:00', 1, '2026-01-18 10:00:00'),

(8, 'EMP-0008', 'inactive.user', 'carlos.m@securedocs.local',    'Carlos Mendoza',
 '$2y$12$/eA0SSEdaeGYuAIaYMRzeOHGRDjYHTEZGjemgJsynfEpx89y1Jg5O',
 'Employee',             4, 'Inactive', 0, NULL, '2026-09-01 11:10:00', '127.0.0.1', 0, '2026-02-01 09:00:00', 1, '2026-01-20 10:00:00');

-- =============================================================================
-- SEED DATA: DOCUMENTS (Real files stored in /securedocs/protected_storage/)
-- Hashes match exact SHA-256 digests computed from disk files.
-- =============================================================================
INSERT INTO `documents` (
    `document_id`, `document_code`, `title`, `description`, `category`,
    `department_id`, `owner_user_id`, `uploaded_by`, `classification`,
    `status`, `integrity_status`, `last_verified_at`, `last_verified_by`,
    `current_version_label`, `original_filename`, `stored_filename`,
    `mime_type`, `file_extension`, `file_size_bytes`, `file_hash`,
    `is_soft_deleted`, `created_at`, `updated_at`
) VALUES
(1, 'DOC-2026-0001',
 'Information Security Policy Handbook',
 'Enterprise-wide baseline information security policy covering password standards, RBAC enforcement, session hygiene, SHA-256 file integrity, and incident reporting procedures.',
 'Policies', 1, 4, 4, 'Public', 'Active', 'Verified', '2026-12-10 09:30:00', 4,
 'v2.0', 'InfoSec_Policy_Handbook_v2.0.pdf', 'b2c3d4e5f60718293a4b5c6d7e8f0202.sdoc',
 'application/pdf', 'pdf', 1357, '142c0c3ff6d5356133c22e121fda4b05b5373567804afda92b72c7117026819f',
 0, '2026-01-15 09:00:00', '2026-11-01 10:30:00'),

(2, 'DOC-2026-0002',
 'Remote Work & Acceptable Use Guidelines',
 'Standard guidelines for approved corporate devices, encrypted VPN usage, confidential document handling, and remote workspace security practices.',
 'Policies', 2, 3, 4, 'Public', 'Active', 'Verified', '2026-12-10 09:35:00', 4,
 'v1.0', 'Remote_Work_Acceptable_Use_2026.txt', 'c3d4e5f60718293a4b5c6d7e8f030303.sdoc',
 'text/plain', 'txt', 534, '7c066f6bae5809efd2a4807f77a529afa0691b9c6440bb8918048579a47e625e',
 0, '2026-02-12 11:00:00', '2026-02-12 11:00:00'),

(3, 'DOC-2026-0003',
 'Finance Q4 Closing Checklist',
 'Internal operational checklist for Finance & Accounting personnel covering accounts payable reconciliation, payroll accruals, and ledger archiving.',
 'Memos', 3, 2, 2, 'Internal', 'Active', 'Verified', '2026-12-11 13:10:00', 2,
 'v1.0', 'Finance_Q4_Closing_Checklist.txt', 'd4e5f60718293a4b5c6d7e8f04040404.sdoc',
 'text/plain', 'txt', 479, '87392251463211ea57423b59f068e5823d861d098b37bd6f5ee08206453abe2a',
 0, '2026-11-18 14:20:00', '2026-11-18 14:20:00'),

(4, 'DOC-2026-0004',
 'IT Network Diagram & Firewall Spec',
 'Internal network segmentation blueprint detailing workstation, application, and database VLANs along with edge ingress controls.',
 'Technical', 1, 1, 4, 'Internal', 'Active', 'Verified', '2026-12-11 13:15:00', 4,
 'v1.0', 'IT_Network_Firewall_Spec.pdf', 'e5f60718293a4b5c6d7e8f0505050505.sdoc',
 'application/pdf', 'pdf', 1286, '5947e90a3e258c0262e59a126d9ccc56520c0ec31c2aa64a47db5da695b28e15',
 0, '2026-03-22 10:15:00', '2026-03-22 10:15:00'),

(5, 'DOC-2026-0005',
 'Executive Compensation Review 2026',
 'Confidential Finance Department compensation benchmark review prepared for executive board approval. Restricted to Finance management and system administrators.',
 'Reports', 3, 2, 2, 'Confidential', 'Active', 'Verified', '2026-12-12 08:50:00', 2,
 'v1.0', 'Executive_Compensation_Review_2026.pdf', 'f60718293a4b5c6d7e8f060606060606.sdoc',
 'application/pdf', 'pdf', 1319, '34172c8a0843d68f6b13e85965c2ff3f257c747a2a77e96ec3979ecf72a37bcf',
 0, '2026-11-25 16:00:00', '2026-11-25 16:00:00'),

(6, 'DOC-2026-0006',
 'HR Employee Disciplinary Protocol',
 'Confidential Human Resources procedural manual for progressive corrective action, escalation reviews, and access revocation workflows.',
 'Policies', 2, 3, 3, 'Confidential', 'Active', 'Verified', '2026-12-12 09:00:00', 3,
 'v1.0', 'HR_Employee_Disciplinary_Protocol.txt', '0718293a4b5c6d7e8f07070707070707.sdoc',
 'text/plain', 'txt', 553, 'c392cedf08239a79da4072347cd3e77d25fa69a5f19c6a48526ecde7cfc06600',
 0, '2026-04-08 13:45:00', '2026-04-08 13:45:00'),

(7, 'DOC-2026-0007',
 'M&A Vendor Acquisition NDA',
 'Restricted mutual non-disclosure agreement governing due diligence discussions between Meridian Holdings and Northstar Data Corp.',
 'Contracts', 5, 1, 1, 'Restricted', 'Active', 'Verified', '2026-12-12 11:20:00', 1,
 'v1.0', 'MA_Vendor_Acquisition_NDA.pdf', '18293a4b5c6d7e8f0808080808080808.sdoc',
 'application/pdf', 'pdf', 1304, '186899ed50cca179b3fe132ef36c83da3fafa9548202300de776c44fccd17ece',
 0, '2026-10-29 15:10:00', '2026-10-29 15:10:00'),

(8, 'DOC-2026-0008',
 'Zero-Trust Penetration Test Findings 2026',
 'Restricted IT Security assessment summarizing verified security findings, mitigations, and tamper detection test notes.',
 'Technical', 1, 4, 1, 'Restricted', 'Active', 'Verified', '2026-12-13 10:05:00', 4,
 'v1.0', 'Zero_Trust_PenTest_Findings_2026.txt', '293a4b5c6d7e8f090909090909090909.sdoc',
 'text/plain', 'txt', 588, 'a4d6ce3116ca5a437ed6d89dc0e50096972271174e943f8fe477a722dc37ecbc',
 0, '2026-12-01 11:30:00', '2026-12-01 11:30:00');

-- =============================================================================
-- SEED DATA: DOCUMENT VERSIONS (DOC-2026-0001 has BOTH v1.0 and v2.0!)
-- =============================================================================
INSERT INTO `document_versions` (
    `version_id`, `document_id`, `version_number`, `version_major`, `version_minor`,
    `original_filename`, `stored_filename`, `mime_type`, `file_extension`,
    `file_size_bytes`, `file_hash`, `change_summary`, `uploaded_by`,
    `is_latest`, `integrity_status`, `last_verified_at`, `created_at`
) VALUES
(1, 1, 'v1.0', 1, 0, 'InfoSec_Policy_Handbook_v1.0.pdf',   'a1b2c3d4e5f60718293a4b5c6d7e8f01.sdoc', 'application/pdf', 'pdf', 1353, 'd37e3cf2ef20807174689caf1df44d0869ba7ee49c19ba3f3014573b8155cc7b', 'Initial baseline security policy release (v1.0).', 4, 0, 'Verified', '2026-12-10 09:30:00', '2026-01-15 09:00:00'),
(2, 1, 'v2.0', 2, 0, 'InfoSec_Policy_Handbook_v2.0.pdf',   'b2c3d4e5f60718293a4b5c6d7e8f0202.sdoc', 'application/pdf', 'pdf', 1357, '142c0c3ff6d5356133c22e121fda4b05b5373567804afda92b72c7117026819f', 'Upgraded password policy to 12+ chars, added 4-tier clearance & SHA-256 verification rules.', 4, 1, 'Verified', '2026-12-10 09:30:00', '2026-11-01 10:30:00'),
(3, 2, 'v1.0', 1, 0, 'Remote_Work_Acceptable_Use_2026.txt','c3d4e5f60718293a4b5c6d7e8f030303.sdoc', 'text/plain',      'txt',  534, '7c066f6bae5809efd2a4807f77a529afa0691b9c6440bb8918048579a47e625e', 'Initial publication of 2026 remote work guidelines.', 4, 1, 'Verified', '2026-12-10 09:35:00', '2026-02-12 11:00:00'),
(4, 3, 'v1.0', 1, 0, 'Finance_Q4_Closing_Checklist.txt',   'd4e5f60718293a4b5c6d7e8f04040404.sdoc', 'text/plain',      'txt',  479, '87392251463211ea57423b59f068e5823d861d098b37bd6f5ee08206453abe2a', 'Initial Q4 closing checklist for Finance team.', 2, 1, 'Verified', '2026-12-11 13:10:00', '2026-11-18 14:20:00'),
(5, 4, 'v1.0', 1, 0, 'IT_Network_Firewall_Spec.pdf',       'e5f60718293a4b5c6d7e8f0505050505.sdoc', 'application/pdf', 'pdf', 1286, '5947e90a3e258c0262e59a126d9ccc56520c0ec31c2aa64a47db5da695b28e15', 'Initial network VLAN and firewall specification.', 4, 1, 'Verified', '2026-12-11 13:15:00', '2026-03-22 10:15:00'),
(6, 5, 'v1.0', 1, 0, 'Executive_Compensation_Review_2026.pdf','f60718293a4b5c6d7e8f060606060606.sdoc','application/pdf','pdf', 1319, '34172c8a0843d68f6b13e85965c2ff3f257c747a2a77e96ec3979ecf72a37bcf', 'Confidential 2026 executive compensation benchmark.', 2, 1, 'Verified', '2026-12-12 08:50:00', '2026-11-25 16:00:00'),
(7, 6, 'v1.0', 1, 0, 'HR_Employee_Disciplinary_Protocol.txt','0718293a4b5c6d7e8f07070707070707.sdoc','text/plain',    'txt',  553, 'c392cedf08239a79da4072347cd3e77d25fa69a5f19c6a48526ecde7cfc06600', 'Initial HR disciplinary escalation protocol.', 3, 1, 'Verified', '2026-12-12 09:00:00', '2026-04-08 13:45:00'),
(8, 7, 'v1.0', 1, 0, 'MA_Vendor_Acquisition_NDA.pdf',      '18293a4b5c6d7e8f0808080808080808.sdoc', 'application/pdf', 'pdf', 1304, '186899ed50cca179b3fe132ef36c83da3fafa9548202300de776c44fccd17ece', 'Executed mutual NDA for vendor acquisition review.', 1, 1, 'Verified', '2026-12-12 11:20:00', '2026-10-29 15:10:00'),
(9, 8, 'v1.0', 1, 0, 'Zero_Trust_PenTest_Findings_2026.txt','293a4b5c6d7e8f090909090909090909.sdoc','text/plain',     'txt',  588, 'a4d6ce3116ca5a437ed6d89dc0e50096972271174e943f8fe477a722dc37ecbc', 'Penetration test findings report and remediation verification.', 1, 1, 'Verified', '2026-12-13 10:05:00', '2026-12-01 11:30:00');

-- =============================================================================
-- SEED DATA: DOCUMENT PERMISSIONS (Explicit Restricted Document Assignments)
-- DOC 7 (NDA): Assigned to mgr.finance (2) and emp.alice (5). emp.bob (6) & officer.docs (4) DENIED.
-- DOC 8 (PenTest): Assigned to officer.docs (4) only. emp.alice (5) & emp.bob (6) DENIED.
-- =============================================================================
INSERT INTO `document_permissions` (`document_id`, `user_id`, `can_view`, `can_download`, `granted_by`, `notes`, `expires_at`, `created_at`) VALUES
(7, 2, 1, 1, 1, 'Finance due diligence lead authorized for NDA review.', '2027-06-30 23:59:59', '2026-10-29 15:20:00'),
(7, 5, 1, 1, 1, 'Assigned financial analyst assisting M&A valuation.',   '2027-03-31 23:59:59', '2026-10-30 09:00:00'),
(8, 4, 1, 1, 1, 'Primary Document Officer responsible for remediation archive.', NULL, '2026-12-01 11:45:00');

-- =============================================================================
-- SEED DATA: LOGIN ATTEMPTS
-- =============================================================================
INSERT INTO `login_attempts` (`username`, `user_id`, `ip_address`, `user_agent`, `was_successful`, `failure_reason`, `attempted_at`) VALUES
('admin',        1, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 1, NULL, '2026-12-14 08:30:00'),
('mgr.finance',  2, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 1, NULL, '2026-12-14 09:05:00'),
('officer.docs', 4, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 1, NULL, '2026-12-14 09:40:00'),
('emp.bob',      6, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 0, 'Invalid password', '2026-12-13 16:44:12'),
('emp.bob',      6, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 1, NULL, '2026-12-13 16:45:00'),
('emp.alice',    5, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 1, NULL, '2026-12-14 10:00:00'),
('auditor.sec',  7, '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 1, NULL, '2026-12-14 10:15:00');

-- =============================================================================
-- SEED DATA: AUDIT LOGS (Historical Baseline Trail)
-- =============================================================================
INSERT INTO `audit_logs` (
    `user_id`, `username_snapshot`, `action_type`, `target_document_id`,
    `target_user_id`, `description`, `ip_address`, `user_agent`, `severity`, `created_at`
) VALUES
(4, 'officer.docs', 'DOC_UPLOAD', 1, NULL,
 'Uploaded initial document DOC-2026-0001 (Information Security Policy Handbook) v1.0 [Public]. SHA-256 recorded.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-01-15 09:00:00'),

(4, 'officer.docs', 'DOC_VERSION_UPLOAD', 1, NULL,
 'Uploaded revised version v2.0 for DOC-2026-0001. Previous version v1.0 preserved with intact hash.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-11-01 10:30:00'),

(2, 'mgr.finance', 'DOC_UPLOAD', 5, NULL,
 'Uploaded Confidential document DOC-2026-0005 (Executive Compensation Review 2026) v1.0.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-11-25 16:00:00'),

(1, 'admin', 'DOC_UPLOAD', 7, NULL,
 'Uploaded Restricted document DOC-2026-0007 (M&A Vendor Acquisition NDA) v1.0.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-10-29 15:10:00'),

(1, 'admin', 'PERMISSION_GRANTED', 7, 2,
 'Granted Restricted access (view/download) on DOC-2026-0007 to mgr.finance.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-10-29 15:20:00'),

(1, 'admin', 'PERMISSION_GRANTED', 7, 5,
 'Granted Restricted access (view/download) on DOC-2026-0007 to emp.alice.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-10-30 09:00:00'),

(1, 'admin', 'DOC_UPLOAD', 8, NULL,
 'Uploaded Restricted document DOC-2026-0008 (Zero-Trust Penetration Test Findings 2026) v1.0.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-12-01 11:30:00'),

(1, 'admin', 'PERMISSION_GRANTED', 8, 4,
 'Granted Restricted access (view/download) on DOC-2026-0008 to officer.docs.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-12-01 11:45:00'),

(4, 'officer.docs', 'INTEGRITY_CHECK_PASS', 1, NULL,
 'SHA-256 verification passed for DOC-2026-0001 (v2.0). File is intact.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-12-10 09:30:00'),

(2, 'mgr.finance', 'INTEGRITY_CHECK_PASS', 5, NULL,
 'SHA-256 verification passed for DOC-2026-0005 (v1.0). File is intact.',
 '127.0.0.1', 'Seed Initialization', 'INFO', '2026-12-12 08:50:00'),

(6, 'emp.bob', 'LOGIN_FAILED', NULL, NULL,
 'Failed login attempt for username "emp.bob" from IP 127.0.0.1 (Reason: Invalid password). Attempt 1/5.',
 '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'WARNING', '2026-12-13 16:44:12'),

(6, 'emp.bob', 'LOGIN_SUCCESS', NULL, NULL,
 'User emp.bob (Employee) authenticated successfully.',
 '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'INFO', '2026-12-13 16:45:00'),

(1, 'admin', 'LOGIN_SUCCESS', NULL, NULL,
 'User admin (System Administrator) authenticated successfully.',
 '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'INFO', '2026-12-14 08:30:00'),

(2, 'mgr.finance', 'DOC_DOWNLOAD', 3, NULL,
 'Downloaded DOC-2026-0003 (Finance Q4 Closing Checklist, v1.0) after passing RBAC and SHA-256 check.',
 '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'INFO', '2026-12-14 09:12:00'),

(5, 'emp.alice', 'LOGIN_SUCCESS', NULL, NULL,
 'User emp.alice (Employee) authenticated successfully.',
 '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'INFO', '2026-12-14 10:00:00'),

(7, 'auditor.sec', 'LOGIN_SUCCESS', NULL, NULL,
 'User auditor.sec (Auditor) authenticated successfully.',
 '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'INFO', '2026-12-14 10:15:00');

-- =============================================================================
-- DATABASE-LEVEL AUDIT LOG IMMUTABILITY TRIGGERS
-- Prevents silent tampering/deletion of audit history even via raw SQL queries.
-- =============================================================================
DELIMITER $$

CREATE TRIGGER `trg_audit_logs_no_update`
BEFORE UPDATE ON `audit_logs`
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Security Violation: audit_logs records are immutable and cannot be updated.';
END$$

CREATE TRIGGER `trg_audit_logs_no_delete`
BEFORE DELETE ON `audit_logs`
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Security Violation: audit_logs records are immutable and cannot be deleted.';
END$$

DELIMITER ;
