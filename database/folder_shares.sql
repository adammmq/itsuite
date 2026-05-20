-- Folder-level sharing with optional AES-256-GCM encryption
-- Database: itsuiteqayyum
-- Run this in phpMyAdmin or MySQL CLI before using the folder sharing feature.

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";
SET NAMES utf8mb4;

-- --------------------------------------------------------
-- Table: folder_shares
-- Tracks folder-level sharing. Private folders use AES-256-GCM encryption.
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `folder_shares` (
  `share_id` int(11) NOT NULL AUTO_INCREMENT,
  `folder_name` varchar(255) NOT NULL,
  `owner_path` varchar(1024) NOT NULL COMMENT 'owner_slug/relative_folder_path',
  `owner_id` int(11) NOT NULL,
  `share_type` enum('public','private') NOT NULL DEFAULT 'public',
  `aes_key_hex` varchar(128) DEFAULT NULL COMMENT 'AES-256 key as hex for private folders',
  `passcode_hash` varchar(255) DEFAULT NULL COMMENT 'bcrypt hash of 6-digit one-time code',
  `passcode_expires_at` datetime DEFAULT NULL,
  `passcode_attempts` tinyint(3) unsigned NOT NULL DEFAULT 0,
  `email_sent_at` datetime DEFAULT NULL,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`share_id`),
  KEY `owner_id` (`owner_id`),
  KEY `owner_path` (`owner_path`(255)),
  KEY `share_type` (`share_type`),
  KEY `is_active` (`is_active`),
  CONSTRAINT `folder_shares_ibfk_1` FOREIGN KEY (`owner_id`) REFERENCES `users` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------
-- Table: folder_share_members
-- Receivers who are granted access to a shared folder.
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `folder_share_members` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `share_id` int(11) NOT NULL,
  `receiver_id` int(11) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `share_member` (`share_id`,`receiver_id`),
  KEY `receiver_id` (`receiver_id`),
  CONSTRAINT `folder_share_members_ibfk_1` FOREIGN KEY (`share_id`) REFERENCES `folder_shares` (`share_id`) ON DELETE CASCADE,
  CONSTRAINT `folder_share_members_ibfk_2` FOREIGN KEY (`receiver_id`) REFERENCES `users` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

COMMIT;
