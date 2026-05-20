-- phpMyAdmin SQL Dump
-- version 5.2.1
-- https://www.phpmyadmin.net/
--
-- Host: 127.0.0.1
-- Generation Time: Apr 21, 2026 at 09:45 AM
-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.2.12

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Database: `itsuiteqayyum`
--

-- --------------------------------------------------------

--
-- Table structure for table `users`
--

CREATE TABLE `users` (
  `user_id` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `email` varchar(100) NOT NULL,
  `password_hash` text NOT NULL,
  `role_id` int(11) DEFAULT 0,
  `status` enum('active','blocked','suspended') DEFAULT 'active',
  `phone_number` varchar(255) DEFAULT NULL,
  `profile_pic` text DEFAULT '1.png',
  `force_password_change` tinyint(1) DEFAULT 0,
  `last_login` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Dumping data for table `users`
--

INSERT INTO `users` (`user_id`, `username`, `email`, `password_hash`, `role_id`, `status`, `phone_number`, `profile_pic`, `force_password_change`, `last_login`, `created_at`, `updated_at`) VALUES
(2, 'FW-B0139', 'muhdluqman3045@gmail.com', '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92', 1, 'active', NULL, 'assets/memoji/1.png', 0, '2026-04-21 15:43:56', '2026-04-19 17:00:35', '2026-04-21 07:43:56'),
(5, 'adamazlan', 'adambazlan4@gmail.com', '83960c74a748f3b27b24aed0a544638f20ffcd0bea1c61b7258684b6efa6b1a0', 1, 'active', NULL, 'assets/memoji/1.png', 0, '2026-04-20 05:41:28', '2026-04-19 19:50:56', '2026-04-21 07:42:17'),
(8, 'brozzane', 'brozzane@gmail.com', '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92', 2, 'active', NULL, 'assets/memoji/1.png', 0, '2026-04-20 05:45:50', '2026-04-19 20:08:56', '2026-04-21 07:42:17'),
(9, 'qistina.iman.mazri', 'qistina.iman.mazri@gmail.com', '952147f33e880b816322d08b766db479ed81c0376a962bddbd3dd7f3aec4def0', 2, 'active', NULL, 'assets/memoji/1.png', 1, NULL, '2026-04-19 20:24:43', '2026-04-21 07:42:17'),
(10, 'najibturbo10', 'najibturbo10@gmail.com', '1f8f91db9bcda22d4387a3b62a68e3ea69af482e2ea20f6453ec8387723ab721', 2, 'active', NULL, 'assets/memoji/1.png', 1, NULL, '2026-04-19 20:44:02', '2026-04-21 07:42:17');

--
-- Indexes for dumped tables
--

--
-- Indexes for table `users`
--
ALTER TABLE `users`
  ADD PRIMARY KEY (`user_id`),
  ADD UNIQUE KEY `username` (`username`),
  ADD UNIQUE KEY `email` (`email`),
  ADD KEY `role_id` (`role_id`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `users`
--
ALTER TABLE `users`
  MODIFY `user_id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=11;

--
-- Constraints for dumped tables
--

--
-- Constraints for table `users`
--
ALTER TABLE `users`
  ADD CONSTRAINT `users_ibfk_1` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`);
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
