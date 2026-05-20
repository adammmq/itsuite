-- Pending "forgot password" notifications for administrators.
-- Run this migration once (phpMyAdmin or mysql CLI).

CREATE TABLE IF NOT EXISTS `password_reset_requests` (
  `user_id` int(11) NOT NULL,
  `requested_at` datetime NOT NULL,
  `resolved_at` datetime DEFAULT NULL,
  PRIMARY KEY (`user_id`),
  KEY `idx_pending` (`resolved_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
