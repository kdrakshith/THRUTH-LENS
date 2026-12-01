-- ============================================================
-- TruthLens Database Schema (MySQL 5.7+ / 8.0+ / MariaDB)
-- Digital Image Authentication & Forensic Analysis System
-- ============================================================

CREATE DATABASE IF NOT EXISTS `truthlens_db` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE `truthlens_db`;

-- 1. Registered Images Table
-- Stores metadata, cryptographic SHA-256 hash, perceptual hashes,
-- and deep-learning watermark payload for verified original assets.
CREATE TABLE IF NOT EXISTS `registered_images` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `image_id` VARCHAR(36) NOT NULL UNIQUE COMMENT 'Unique identifier (e.g. TL-20261105-XXXX)',
    `filename` VARCHAR(255) NOT NULL,
    `original_path` VARCHAR(500) NOT NULL,
    `watermarked_path` VARCHAR(500) NOT NULL,
    `sha256_hash` VARCHAR(64) NOT NULL,
    `watermarked_sha256` VARCHAR(64) DEFAULT NULL,
    `phash` VARCHAR(64) NOT NULL,
    `dhash` VARCHAR(64) DEFAULT NULL,
    `watermark_payload` VARCHAR(128) NOT NULL,
    `file_size` BIGINT NOT NULL,
    `width` INT NOT NULL,
    `height` INT NOT NULL,
    `mime_type` VARCHAR(64) NOT NULL,
    `metadata_json` LONGTEXT DEFAULT NULL,
    `registered_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_sha256` (`sha256_hash`),
    INDEX `idx_phash` (`phash`),
    INDEX `idx_registered_at` (`registered_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Forensic Analysis & Verification Records Table
-- Stores comprehensive verification logs, similarity metrics, forensic scores,
-- and links to generated visual heatmaps and PDF reports.
CREATE TABLE IF NOT EXISTS `analysis_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `analysis_id` VARCHAR(36) NOT NULL UNIQUE COMMENT 'Unique analysis report ID (e.g. AN-20261105-XXXX)',
    `query_filename` VARCHAR(255) NOT NULL,
    `query_path` VARCHAR(500) NOT NULL,
    `query_sha256` VARCHAR(64) NOT NULL,
    `query_phash` VARCHAR(64) NOT NULL,
    `matched_registered_id` INT DEFAULT NULL,
    `match_type` VARCHAR(50) NOT NULL DEFAULT 'UNREGISTERED' COMMENT 'EXACT_HASH, ATTACHED_METADATA_MATCH, PHASH_SIMILAR, WATERMARK_RECOVERED, TARGET_SPECIFIED, UNREGISTERED',
    `is_registered_match` TINYINT(1) NOT NULL DEFAULT 0,
    `sha256_match` TINYINT(1) NOT NULL DEFAULT 0,
    `phash_similarity` FLOAT NOT NULL DEFAULT 0.0,
    `watermark_detected` TINYINT(1) NOT NULL DEFAULT 0,
    `watermark_confidence` FLOAT NOT NULL DEFAULT 0.0,
    `extracted_payload` VARCHAR(128) DEFAULT NULL,
    `ssim_score` FLOAT DEFAULT NULL,
    `ela_anomaly_score` FLOAT NOT NULL DEFAULT 0.0,
    `noise_inconsistency_score` FLOAT NOT NULL DEFAULT 0.0,
    `copymove_detected` TINYINT(1) NOT NULL DEFAULT 0,
    `copymove_count` INT NOT NULL DEFAULT 0,
    `ai_manipulation_score` FLOAT NOT NULL DEFAULT 0.0,
    `verdict` VARCHAR(64) NOT NULL,
    `verdict_badge` VARCHAR(32) NOT NULL DEFAULT 'info',
    `confidence_rating` VARCHAR(32) NOT NULL DEFAULT 'Moderate',
    `verdict_summary` TEXT NOT NULL,
    `findings_json` LONGTEXT DEFAULT NULL,
    `report_path` VARCHAR(500) DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_query_sha256` (`query_sha256`),
    INDEX `idx_matched_reg_id` (`matched_registered_id`),
    INDEX `idx_verdict` (`verdict`),
    INDEX `idx_created_at` (`created_at`),
    CONSTRAINT `fk_analysis_registered_image` 
        FOREIGN KEY (`matched_registered_id`) 
        REFERENCES `registered_images` (`id`) 
        ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
