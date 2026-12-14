-- =============================================================================
-- SecureDocs: Enterprise Document Security and Access Management System
-- Extended Database Schema & Realistic Baseline Seed Data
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
DROP TABLE IF EXISTS `audit_acknowledgements`;
DROP TABLE IF EXISTS `api_rate_limits`;
DROP TABLE IF EXISTS `retention_policies`;
DROP TABLE IF EXISTS `integrity_runs`;
DROP TABLE IF EXISTS `user_sessions`;
DROP TABLE IF EXISTS `access_requests`;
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
    `mfa_enabled`          TINYINT(1) NOT NULL DEFAULT 0,
    `mfa_method`           ENUM('None', 'TOTP', 'WebAuthn', 'HardwareKey') NOT NULL DEFAULT 'None',
    `mfa_enrolled_at`      DATETIME NULL DEFAULT NULL,
    `avatar_path`          VARCHAR(120) NULL DEFAULT NULL,
    `avatar_updated_at`    DATETIME NULL DEFAULT NULL,
    `theme_preference`     ENUM('light', 'dark') NULL DEFAULT NULL,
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
    `retention_policy_code` VARCHAR(30)  NOT NULL DEFAULT 'RET-INT-5Y',
    `retention_until`       DATE NULL DEFAULT NULL,
    `review_due_at`         DATETIME NULL DEFAULT NULL,
    `last_reviewed_at`      DATETIME NULL DEFAULT NULL,
    `legal_hold`            TINYINT(1)   NOT NULL DEFAULT 0,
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
    KEY `idx_docs_review_due` (`review_due_at`),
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
    KEY `idx_perm_expires` (`expires_at`),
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
-- 6. LOGIN ATTEMPTS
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
    KEY `idx_login_time_ok` (`attempted_at`, `was_successful`),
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
                             'SESSION_REVOKED',
                             'PASSWORD_CHANGE',
                             'PROFILE_PHOTO_UPDATED',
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
                             'DOC_REVIEWED',
                             'DOCUMENT_QUARANTINED',
                             'PERMISSION_GRANTED',
                             'PERMISSION_REVOKED',
                             'ACCESS_REQUEST_SUBMITTED',
                             'ACCESS_REQUEST_APPROVED',
                             'ACCESS_REQUEST_DENIED',
                             'INTEGRITY_CHECK_PASS',
                             'INTEGRITY_TAMPER_DETECTED',
                             'INCIDENT_ACKNOWLEDGED',
                             'INCIDENT_ASSIGNED',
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
    KEY `idx_audit_action_sev_time` (`action_type`, `severity`, `created_at`),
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
-- 8. USER SESSIONS (Server-Side Active Session Registry & Remote Revocation)
-- =============================================================================
CREATE TABLE `user_sessions` (
    `session_pk`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `session_token_hash` CHAR(64) NOT NULL,
    `user_id`            INT UNSIGNED NOT NULL,
    `device_label`       VARCHAR(120) NOT NULL,
    `browser_family`     VARCHAR(60)  NOT NULL DEFAULT 'Browser',
    `os_family`          VARCHAR(60)  NOT NULL DEFAULT 'Desktop',
    `ip_address`         VARCHAR(45)  NOT NULL,
    `is_revoked`         TINYINT(1)   NOT NULL DEFAULT 0,
    `revoked_at`         DATETIME NULL DEFAULT NULL,
    `revoked_by`         INT UNSIGNED NULL DEFAULT NULL,
    `created_at`         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `last_seen_at`       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `expires_at`         DATETIME     NOT NULL,
    PRIMARY KEY (`session_pk`),
    UNIQUE KEY `uq_session_token_hash` (`session_token_hash`),
    KEY `idx_sessions_user_active` (`user_id`, `is_revoked`, `expires_at`),
    CONSTRAINT `fk_sessions_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT `fk_sessions_revoked_by`
        FOREIGN KEY (`revoked_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 9. ACCESS REQUESTS (Clearance Request & Admin/Manager Approval Queue)
-- =============================================================================
CREATE TABLE `access_requests` (
    `request_id`         INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `document_id`        INT UNSIGNED NOT NULL,
    `requester_user_id`  INT UNSIGNED NOT NULL,
    `requested_download` TINYINT(1)   NOT NULL DEFAULT 0,
    `justification`      VARCHAR(500) NOT NULL,
    `status`             ENUM('Pending', 'Approved', 'Denied') NOT NULL DEFAULT 'Pending',
    `reviewed_by`        INT UNSIGNED NULL DEFAULT NULL,
    `reviewed_at`        DATETIME NULL DEFAULT NULL,
    `decision_notes`     VARCHAR(300) NOT NULL DEFAULT '',
    `created_at`         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`request_id`),
    KEY `idx_ar_status_created` (`status`, `created_at`),
    KEY `idx_ar_doc` (`document_id`),
    KEY `idx_ar_requester` (`requester_user_id`),
    CONSTRAINT `fk_ar_doc`
        FOREIGN KEY (`document_id`) REFERENCES `documents` (`document_id`)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT `fk_ar_requester`
        FOREIGN KEY (`requester_user_id`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT `fk_ar_reviewer`
        FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 10. INTEGRITY RUNS (Batch / Scheduled / On-Demand Verification Runs)
-- =============================================================================
CREATE TABLE `integrity_runs` (
    `run_id`        BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `run_type`      ENUM('Scheduled', 'Batch', 'On-Demand', 'Pre-Download') NOT NULL,
    `initiated_by`  INT UNSIGNED NULL DEFAULT NULL,
    `total_checked` INT UNSIGNED NOT NULL DEFAULT 0,
    `passed_count`  INT UNSIGNED NOT NULL DEFAULT 0,
    `failed_count`  INT UNSIGNED NOT NULL DEFAULT 0,
    `notes`         VARCHAR(255) NOT NULL DEFAULT '',
    `ran_at`        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`run_id`),
    KEY `idx_ir_ran_at` (`ran_at`),
    CONSTRAINT `fk_ir_user`
        FOREIGN KEY (`initiated_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 11. RETENTION POLICIES
-- =============================================================================
CREATE TABLE `retention_policies` (
    `policy_id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `policy_code`         VARCHAR(30)  NOT NULL,
    `classification`      ENUM('Public', 'Internal', 'Confidential', 'Restricted') NOT NULL,
    `retention_years`     TINYINT UNSIGNED NOT NULL,
    `review_cadence_days` SMALLINT UNSIGNED NOT NULL,
    `auto_archive`        TINYINT(1)   NOT NULL DEFAULT 1,
    `compliance_status`   ENUM('Compliant', 'Review Required', 'Legal Hold Active') NOT NULL DEFAULT 'Compliant',
    `last_audited_at`     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`policy_id`),
    UNIQUE KEY `uq_retention_policy_code` (`policy_code`),
    UNIQUE KEY `uq_retention_classification` (`classification`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- 12. API RATE LIMITS (Sliding Fixed-Window Bucket Store)
-- =============================================================================
CREATE TABLE `api_rate_limits` (
    `bucket_key`   CHAR(64)     NOT NULL,
    `hit_count`    INT UNSIGNED NOT NULL DEFAULT 1,
    `window_start` DATETIME     NOT NULL,
    PRIMARY KEY (`bucket_key`),
    KEY `idx_rate_window` (`window_start`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- BASELINE SEED: DEPARTMENTS & USERS (For full 28-doc + 240+ log seed, run scripts/seed_data.php)
-- =============================================================================
INSERT INTO `departments` (`department_id`, `department_code`, `department_name`, `description`) VALUES
(1, 'IT',  'Information Technology',  'Enterprise infrastructure, cybersecurity, and application systems.'),
(2, 'HR',  'Human Resources',         'Talent management, employee relations, and workplace policies.'),
(3, 'FIN', 'Finance & Accounting',    'Financial planning, reporting, treasury, and payroll operations.'),
(4, 'OPS', 'Operations',              'Core business operations, vendor logistics, and facilities.'),
(5, 'LEG', 'Legal & Compliance',      'Contracts, regulatory compliance, risk governance, and internal audit.');

INSERT INTO `retention_policies` (`policy_code`, `classification`, `retention_years`, `review_cadence_days`, `auto_archive`, `compliance_status`, `last_audited_at`) VALUES
('RET-PUB-3Y',   'Public',       3,  365, 1, 'Compliant',         DATE_SUB(NOW(), INTERVAL 3 DAY)),
('RET-INT-5Y',   'Internal',     5,  180, 1, 'Review Required',   DATE_SUB(NOW(), INTERVAL 3 DAY)),
('RET-CONF-7Y',  'Confidential', 7,  90,  1, 'Review Required',   DATE_SUB(NOW(), INTERVAL 3 DAY)),
('RET-REST-10Y', 'Restricted',   10, 60,  0, 'Legal Hold Active', DATE_SUB(NOW(), INTERVAL 3 DAY));

INSERT INTO `users` (
    `user_id`, `employee_code`, `username`, `email`, `full_name`,
    `password_hash`, `role`, `department_id`, `account_status`,
    `failed_login_count`, `locked_until`, `last_login_at`, `last_login_ip`,
    `must_change_password`, `password_changed_at`, `mfa_enabled`, `mfa_method`, `mfa_enrolled_at`,
    `created_by`, `created_at`
) VALUES
(1, 'EMP-0001', 'admin', 'marcus.vance@meridian-sec.internal', 'Marcus Vance',
 '$2y$12$NFQflmhAWddYua.kKOs8BOKc3enUAXtHFwTrDi79isGeAmViXpmEi',
 'System Administrator', 1, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 30 MINUTE), '10.42.10.14', 0, DATE_SUB(NOW(), INTERVAL 42 DAY), 1, 'WebAuthn', DATE_SUB(NOW(), INTERVAL 120 DAY), NULL, DATE_SUB(NOW(), INTERVAL 320 DAY)),
(2, 'EMP-0002', 'mgr.finance', 'elena.rojas@meridian-sec.internal', 'Elena Rojas',
 '$2y$12$yu6L2GF14jAQy7.naVgC0Oz96GfNlN.FOWrS0RT/hXcAgSJ2x1Dby',
 'Department Manager', 3, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 65 MINUTE), '10.42.30.22', 0, DATE_SUB(NOW(), INTERVAL 40 DAY), 1, 'TOTP', DATE_SUB(NOW(), INTERVAL 115 DAY), 1, DATE_SUB(NOW(), INTERVAL 305 DAY)),
(3, 'EMP-0003', 'mgr.hr', 'david.chen@meridian-sec.internal', 'David Chen',
 '$2y$12$z9UVcGNgh0BlwwrbdGTTc.ChXZk9X4sVeChIx/wLdsEmmQUGTOSvO',
 'Department Manager', 2, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 8 HOUR), '10.42.20.18', 0, DATE_SUB(NOW(), INTERVAL 38 DAY), 1, 'TOTP', DATE_SUB(NOW(), INTERVAL 110 DAY), 1, DATE_SUB(NOW(), INTERVAL 305 DAY)),
(4, 'EMP-0004', 'officer.docs', 'nina.patel@meridian-sec.internal', 'Nina Patel',
 '$2y$12$ugWip4eRuT6n6O2/7JxtmeAjK98b3MPvzYLL3y8Qeah.XlGahvvTK',
 'Document Officer', 1, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 90 MINUTE), '10.42.10.31', 0, DATE_SUB(NOW(), INTERVAL 35 DAY), 1, 'HardwareKey', DATE_SUB(NOW(), INTERVAL 100 DAY), 1, DATE_SUB(NOW(), INTERVAL 290 DAY)),
(5, 'EMP-0005', 'emp.alice', 'alice.santos@meridian-sec.internal', 'Alice Santos',
 '$2y$12$i/15Yr6CpBNbwq4n9O4EweZ1RSTXUAuV8JKLDxu1TYxe6qDNgoAVu',
 'Employee', 3, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 2 HOUR), '10.42.30.45', 0, DATE_SUB(NOW(), INTERVAL 31 DAY), 1, 'TOTP', DATE_SUB(NOW(), INTERVAL 95 DAY), 1, DATE_SUB(NOW(), INTERVAL 280 DAY)),
(6, 'EMP-0006', 'emp.bob', 'bob.reyes@meridian-sec.internal', 'Bob Reyes',
 '$2y$12$aQrDNKH1y.//OO/6TMYj/O5/wgfiGqWCe/FdSDUeJlMEtKRL3tx5u',
 'Employee', 2, 'Active', 1, NULL, DATE_SUB(NOW(), INTERVAL 5 HOUR), '10.42.20.53', 0, DATE_SUB(NOW(), INTERVAL 29 DAY), 0, 'None', NULL, 1, DATE_SUB(NOW(), INTERVAL 275 DAY)),
(7, 'EMP-0007', 'auditor.sec', 'sofia.lim@meridian-sec.internal', 'Sofia Lim',
 '$2y$12$ZcJ3uMYQvpkfAKv07c89IeyaARTb7cYnnDHJCJjKgUC0CmtZdpcfu',
 'Auditor', 5, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 45 MINUTE), '10.42.50.12', 0, DATE_SUB(NOW(), INTERVAL 26 DAY), 1, 'WebAuthn', DATE_SUB(NOW(), INTERVAL 90 DAY), 1, DATE_SUB(NOW(), INTERVAL 270 DAY)),
(8, 'EMP-0008', 'inactive.user', 'carlos.mendoza@meridian-sec.internal', 'Carlos Mendoza',
 '$2y$12$/eA0SSEdaeGYuAIaYMRzeOHGRDjYHTEZGjemgJsynfEpx89y1Jg5O',
 'Employee', 4, 'Inactive', 0, NULL, DATE_SUB(NOW(), INTERVAL 92 DAY), '10.42.40.77', 0, DATE_SUB(NOW(), INTERVAL 210 DAY), 0, 'None', NULL, 1, DATE_SUB(NOW(), INTERVAL 265 DAY)),
(9, 'EMP-0009', 'mgr.ops', 'michael.torres@meridian-sec.internal', 'Michael Torres',
 '$2y$12$QNgcLMNRT.G6Dy1Ionxk5u9IWRsGM8i3ep6nyL.O2bRDeioiR.vy6',
 'Department Manager', 4, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 4 HOUR), '10.42.40.19', 0, DATE_SUB(NOW(), INTERVAL 24 DAY), 1, 'TOTP', DATE_SUB(NOW(), INTERVAL 80 DAY), 1, DATE_SUB(NOW(), INTERVAL 250 DAY)),
(10, 'EMP-0010', 'emp.sarah', 'sarah.lin@meridian-sec.internal', 'Sarah Lin',
 '$2y$12$EvjJPq2WRwClxaq8jFSL5uV.Mo4pL9tXi0XNVc5j6ZxBy5XV8iGaO',
 'Employee', 1, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 3 HOUR), '10.42.10.64', 0, DATE_SUB(NOW(), INTERVAL 22 DAY), 1, 'TOTP', DATE_SUB(NOW(), INTERVAL 75 DAY), 1, DATE_SUB(NOW(), INTERVAL 230 DAY)),
(11, 'EMP-0011', 'emp.rachel', 'rachel.kim@meridian-sec.internal', 'Rachel Kim',
 '$2y$12$nRPBJxU2rPwQGhwiaDI2fOqMEsjBrVr1EiljgWDra0mRau1vSwmK6',
 'Employee', 3, 'Locked', 5, DATE_ADD(NOW(), INTERVAL 2 HOUR), DATE_SUB(NOW(), INTERVAL 2 DAY), '10.42.30.88', 0, DATE_SUB(NOW(), INTERVAL 19 DAY), 0, 'None', NULL, 1, DATE_SUB(NOW(), INTERVAL 215 DAY)),
(12, 'EMP-0012', 'emp.daniel', 'daniel.okafor@meridian-sec.internal', 'Daniel Okafor',
 '$2y$12$X2NTWyRZehxNpuOkSP9hpO77XhJ/L3RtPuCHlgdeh3yG9TsLW/l/y',
 'Employee', 5, 'Active', 0, NULL, DATE_SUB(NOW(), INTERVAL 270 MINUTE), '10.42.50.39', 0, DATE_SUB(NOW(), INTERVAL 18 DAY), 1, 'TOTP', DATE_SUB(NOW(), INTERVAL 60 DAY), 1, DATE_SUB(NOW(), INTERVAL 200 DAY));

-- =============================================================================
-- IMMUTABILITY TRIGGERS ON AUDIT LOGS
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

-- =============================================================================
-- 13. AUDIT ACKNOWLEDGEMENTS (Append-Only Incident Review & Assignment)
-- =============================================================================
CREATE TABLE `audit_acknowledgements` (
    `ack_id`          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `log_id`          BIGINT UNSIGNED NOT NULL,
    `status`          ENUM('Acknowledged', 'Assigned', 'Resolved') NOT NULL DEFAULT 'Acknowledged',
    `assigned_to`     INT UNSIGNED NULL DEFAULT NULL,
    `acknowledged_by` INT UNSIGNED NOT NULL,
    `notes`           VARCHAR(500) NOT NULL DEFAULT '',
    `created_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`ack_id`),
    KEY `idx_ack_log_created` (`log_id`, `created_at`),
    KEY `idx_ack_assigned` (`assigned_to`),
    KEY `idx_ack_by` (`acknowledged_by`),
    CONSTRAINT `fk_ack_log`
        FOREIGN KEY (`log_id`) REFERENCES `audit_logs` (`log_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_ack_assigned_to`
        FOREIGN KEY (`assigned_to`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT `fk_ack_by`
        FOREIGN KEY (`acknowledged_by`) REFERENCES `users` (`user_id`)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

DELIMITER $$
CREATE TRIGGER `trg_audit_ack_no_update`
BEFORE UPDATE ON `audit_acknowledgements`
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Security Violation: audit_acknowledgements records are append-only and cannot be updated.';
END$$

CREATE TRIGGER `trg_audit_ack_no_delete`
BEFORE DELETE ON `audit_acknowledgements`
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Security Violation: audit_acknowledgements records are append-only and cannot be deleted.';
END$$
DELIMITER ;
