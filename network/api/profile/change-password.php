<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    jsonResponse(['status' => 'error', 'message' => 'Method not allowed'], 405);
}

if (!isset($_SESSION['user_id'])) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

$userId = (int) $_SESSION['user_id'];
$currentPassword = isset($_POST['current_password']) ? (string) $_POST['current_password'] : '';
$newPassword = isset($_POST['new_password']) ? (string) $_POST['new_password'] : '';
$confirmPassword = isset($_POST['confirm_password']) ? (string) $_POST['confirm_password'] : '';

if ($currentPassword === '' || $newPassword === '' || $confirmPassword === '') {
    jsonResponse(['status' => 'error', 'message' => 'All password fields are required'], 400);
}

if (strlen($newPassword) < 6) {
    jsonResponse(['status' => 'error', 'message' => 'New password must be at least 6 characters'], 400);
}

if ($newPassword !== $confirmPassword) {
    jsonResponse(['status' => 'error', 'message' => 'New passwords do not match'], 400);
}

try {
    $db = Database::getInstance()->getConnection();

    $stmt = $db->prepare('SELECT user_id, password_hash FROM users WHERE user_id = :user_id LIMIT 1');
    $stmt->execute([':user_id' => $userId]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        jsonResponse(['status' => 'error', 'message' => 'User not found'], 404);
    }

    $storedHash = (string) ($user['password_hash'] ?? '');
    $currentHash = hash('sha256', $currentPassword);
    if ($storedHash === '' || !hash_equals($storedHash, $currentHash)) {
        jsonResponse(['status' => 'error', 'message' => 'Current password is incorrect'], 400);
    }

    $newHash = hash('sha256', $newPassword);
    if (hash_equals($storedHash, $newHash)) {
        jsonResponse(['status' => 'error', 'message' => 'New password must be different from current password'], 400);
    }

    $updateStmt = $db->prepare('UPDATE users SET password_hash = :password_hash, force_password_change = 0 WHERE user_id = :user_id');
    $updateStmt->execute([
        ':password_hash' => $newHash,
        ':user_id' => $userId,
    ]);

    insertAuditLog($userId, 'users', 'Change Password', 'Password changed successfully');

    jsonResponse(['status' => 'success', 'message' => 'Password updated successfully'], 200);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => 'Failed to update password'], 500);
}

