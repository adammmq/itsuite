<?php
declare(strict_types=1);

/**
 * Ensures password_reset_requests exists (forgot-password → admin notifications).
 */
function ensurePasswordResetRequestsTable(PDO $db): void
{
    $db->exec(
        'CREATE TABLE IF NOT EXISTS `password_reset_requests` (
          `user_id` int(11) NOT NULL,
          `requested_at` datetime NOT NULL,
          `resolved_at` datetime DEFAULT NULL,
          PRIMARY KEY (`user_id`),
          KEY `idx_pending` (`resolved_at`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci'
    );
}
