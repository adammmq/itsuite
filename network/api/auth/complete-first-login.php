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

if (!isset($_SESSION['user_id']) || empty($_SESSION['is_authenticated'])) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

if (empty($_SESSION['require_password_change'])) {
    jsonResponse(['status' => 'error', 'message' => 'No forced password change required'], 400);
}

$newPassword = isset($_POST['new_password']) ? (string) $_POST['new_password'] : '';
$confirmPassword = isset($_POST['confirm_password']) ? (string) $_POST['confirm_password'] : '';

if ($newPassword === '' || $confirmPassword === '') {
    jsonResponse(['status' => 'error', 'message' => 'Both password fields are required'], 400);
}
if ($newPassword !== $confirmPassword) {
    jsonResponse(['status' => 'error', 'message' => 'Passwords do not match'], 400);
}
if (strlen($newPassword) < 8) {
    jsonResponse(['status' => 'error', 'message' => 'Password must be at least 8 characters'], 400);
}
if (!preg_match('/[A-Z]/', $newPassword)) {
    jsonResponse(['status' => 'error', 'message' => 'Password must include at least 1 uppercase letter'], 400);
}
if (!preg_match('/[a-z]/', $newPassword)) {
    jsonResponse(['status' => 'error', 'message' => 'Password must include at least 1 lowercase letter'], 400);
}
if (!preg_match('/[^A-Za-z0-9]/', $newPassword)) {
    jsonResponse(['status' => 'error', 'message' => 'Password must include at least 1 symbol'], 400);
}

try {
    $db = Database::getInstance()->getConnection();
    $userId = (int) $_SESSION['user_id'];
    $inviteId = isset($_SESSION['first_login_invite_id']) ? (int) $_SESSION['first_login_invite_id'] : 0;
    $email = (string) ($_SESSION['email'] ?? '');

    $currentStmt = $db->prepare('SELECT password_hash FROM users WHERE user_id = :user_id LIMIT 1');
    $currentStmt->execute([':user_id' => $userId]);
    $current = $currentStmt->fetch(PDO::FETCH_ASSOC);
    if (!$current) {
        jsonResponse(['status' => 'error', 'message' => 'User not found'], 404);
    }

    $newHash = hash('sha256', $newPassword);
    $oldHash = (string) ($current['password_hash'] ?? '');
    if ($oldHash !== '' && hash_equals($oldHash, $newHash)) {
        jsonResponse(['status' => 'error', 'message' => 'New password must be different from temporary password'], 400);
    }

    $db->beginTransaction();

    $columnsStmt = $db->prepare(
        'SELECT COLUMN_NAME FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table_name'
    );
    $columnsStmt->execute([':table_name' => 'users']);
    $availableColumns = array_map('strtolower', array_column($columnsStmt->fetchAll(PDO::FETCH_ASSOC), 'COLUMN_NAME'));

    $setParts = ['password_hash = :password_hash'];
    $params = [
        ':password_hash' => $newHash,
        ':user_id' => $userId,
    ];
    if (in_array('force_password_change', $availableColumns, true)) {
        $setParts[] = 'force_password_change = 0';
    }
    if (in_array('status', $availableColumns, true)) {
        $setParts[] = "status = 'active'";
    }
    if (in_array('updated_at', $availableColumns, true)) {
        $setParts[] = 'updated_at = NOW()';
    }

    $updateUser = $db->prepare(
        'UPDATE users SET ' . implode(', ', $setParts) . ' WHERE user_id = :user_id'
    );
    $updateUser->execute($params);

    $db->exec(
        'CREATE TABLE IF NOT EXISTS `user_invitations` (
            `invite_id` int(11) NOT NULL AUTO_INCREMENT,
            `email` varchar(100) DEFAULT NULL,
            `temp_password` text DEFAULT NULL,
            `invite_token` text DEFAULT NULL,
            `expired_at` datetime DEFAULT NULL,
            `used` tinyint(1) DEFAULT 0,
            `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
            PRIMARY KEY (`invite_id`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci'
    );

    if ($inviteId > 0) {
        $markInvite = $db->prepare('UPDATE user_invitations SET used = 1 WHERE invite_id = :invite_id');
        $markInvite->execute([':invite_id' => $inviteId]);
    } elseif ($email !== '') {
        $markInviteByEmail = $db->prepare('UPDATE user_invitations SET used = 1 WHERE email = :email AND used = 0');
        $markInviteByEmail->execute([':email' => $email]);
    }

    $db->commit();

    unset($_SESSION['require_password_change'], $_SESSION['first_login_invite_id']);
    try {
        insertAuditLog($userId, 'users', 'First Login Password Change', 'User changed temporary password and account activated');
    } catch (Throwable $logErr) {
        error_log('complete-first-login.php audit log warning: ' . $logErr->getMessage());
    }

    jsonResponse(['status' => 'success', 'message' => 'Password updated successfully'], 200);
} catch (Throwable $e) {
    if (isset($db) && $db instanceof PDO && $db->inTransaction()) {
        $db->rollBack();
    }
    error_log('complete-first-login.php: ' . $e->getMessage());
    jsonResponse(['status' => 'error', 'message' => 'Failed to complete first login password update'], 500);
}

