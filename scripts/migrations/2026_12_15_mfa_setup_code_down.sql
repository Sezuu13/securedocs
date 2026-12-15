-- Rollback: Remove 4-digit MFA setup code column from users table
ALTER TABLE `users`
    DROP COLUMN `mfa_code_hash`,
    MODIFY COLUMN `mfa_method` ENUM('None', 'TOTP', 'WebAuthn', 'HardwareKey') NOT NULL DEFAULT 'None';
