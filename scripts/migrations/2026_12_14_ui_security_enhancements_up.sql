-- =============================================================================
-- SecureDocs Migration UP: Profile Avatars, Theme Pref, Audit Acknowledgements & Indexes
-- Target Engine: MariaDB 10.4+ / MySQL 8.0+
-- =============================================================================

USE `securedocs`;

-- 1. Add avatar & theme preference columns to users
ALTER TABLE `users`
    ADD COLUMN `avatar_path` VARCHAR(120) NULL DEFAULT NULL AFTER `mfa_enrolled_at`,
    ADD COLUMN `avatar_updated_at` DATETIME NULL DEFAULT NULL AFTER `avatar_path`,
    ADD COLUMN `theme_preference` ENUM('light', 'dark') NULL DEFAULT NULL AFTER `avatar_updated_at`;

-- 2. Extend audit_logs.action_type ENUM for avatar updates, incident workflow & quarantine
ALTER TABLE `audit_logs`
    MODIFY COLUMN `action_type` ENUM(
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
    ) NOT NULL;

-- 3. Append-only Incident Acknowledgement & Assignment table (preserves immutable audit_logs)
CREATE TABLE IF NOT EXISTS `audit_acknowledgements` (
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

-- 4. Composite indexes for sub-2s queries at 10k+ audit rows
CREATE INDEX `idx_audit_action_sev_time` ON `audit_logs` (`action_type`, `severity`, `created_at`);
CREATE INDEX `idx_docs_status_integrity` ON `documents` (`status`, `integrity_status`, `updated_at`);
CREATE INDEX `idx_users_dept_status` ON `users` (`department_id`, `account_status`);
