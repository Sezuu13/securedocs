-- =============================================================================
-- SecureDocs Migration DOWN (Reversible Rollback)
-- =============================================================================

USE `securedocs`;

-- 1. Drop composite indexes
DROP INDEX `idx_users_dept_status` ON `users`;
DROP INDEX `idx_docs_status_integrity` ON `documents`;
DROP INDEX `idx_audit_action_sev_time` ON `audit_logs`;

-- 2. Drop append-only acknowledgement triggers and table
DROP TRIGGER IF EXISTS `trg_audit_ack_no_delete`;
DROP TRIGGER IF EXISTS `trg_audit_ack_no_update`;
DROP TABLE IF EXISTS `audit_acknowledgements`;

-- 3. Revert users columns
ALTER TABLE `users`
    DROP COLUMN `theme_preference`,
    DROP COLUMN `avatar_updated_at`,
    DROP COLUMN `avatar_path`;

-- Note: audit_logs ENUM values added in UP are retained if existing rows reference them,
-- or can be reverted after archiving rows using those action_types.
