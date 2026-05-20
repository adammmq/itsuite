-- Minimal `company` row for IT Suite (fixes missing table / SMTP / header queries).
-- Run in phpMyAdmin against database `itsuite` if you see "Table 'itsuite.company' doesn't exist".

SET NAMES utf8mb4;

CREATE TABLE IF NOT EXISTS `company` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `company_name` varchar(255) DEFAULT NULL,
  `system_name` varchar(255) DEFAULT NULL,
  `company_email` varchar(100) DEFAULT NULL,
  `company_app_pass` varchar(255) DEFAULT NULL,
  `company_favicon` varchar(255) DEFAULT NULL,
  `company_logo` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `company` (`id`, `company_name`, `system_name`, `company_email`)
VALUES (1, 'IT Suite', 'IT Suite', 'noreply@localhost')
ON DUPLICATE KEY UPDATE
  `company_name` = COALESCE(`company_name`, VALUES(`company_name`)),
  `system_name` = COALESCE(`system_name`, VALUES(`system_name`));
