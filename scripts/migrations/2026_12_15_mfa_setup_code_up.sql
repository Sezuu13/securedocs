-- Migration: Add 4-digit MFA setup code support to users table
ALTER TABLE `users`
    MODIFY COLUMN `mfa_method` ENUM('None', 'SetupCode', 'TOTP', 'WebAuthn', 'HardwareKey') NOT NULL DEFAULT 'None',
    ADD COLUMN `mfa_code_hash` VARCHAR(255) NULL DEFAULT NULL AFTER `mfa_method`;
