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
$email = isset($_POST['email']) ? trim((string) $_POST['email']) : '';
$phoneNumber = isset($_POST['phone_number']) ? trim((string) $_POST['phone_number']) : '';
$profilePic = isset($_POST['profile_pic']) ? trim((string) $_POST['profile_pic']) : '';
$fullname = isset($_POST['fullname']) ? trim((string) $_POST['fullname']) : '';

if ($email === '') {
    jsonResponse(['status' => 'error', 'message' => 'Email is required'], 400);
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    jsonResponse(['status' => 'error', 'message' => 'Invalid email format'], 400);
}

try {
    $db = Database::getInstance()->getConnection();

    $stmt = $db->prepare('SELECT user_id FROM users WHERE user_id = :user_id LIMIT 1');
    $stmt->execute([':user_id' => $userId]);
    if (!$stmt->fetch(PDO::FETCH_ASSOC)) {
        jsonResponse(['status' => 'error', 'message' => 'User not found'], 404);
    }

    $emailStmt = $db->prepare('SELECT user_id FROM users WHERE email = :email AND user_id <> :user_id LIMIT 1');
    $emailStmt->execute([
        ':email' => $email,
        ':user_id' => $userId,
    ]);
    if ($emailStmt->fetch(PDO::FETCH_ASSOC)) {
        jsonResponse(['status' => 'error', 'message' => 'Email is already used by another account'], 400);
    }

    $currentStmt = $db->prepare('SELECT profile_pic FROM users WHERE user_id = :user_id LIMIT 1');
    $currentStmt->execute([':user_id' => $userId]);
    $current = $currentStmt->fetch(PDO::FETCH_ASSOC);
    $profilePicToSave = (string) ($current['profile_pic'] ?? '');

    if ($profilePic !== '') {
        $safeProfilePic = basename($profilePic);
        if (!preg_match('/^[a-zA-Z0-9._-]+\.(png|jpg|jpeg|webp|svg)$/i', $safeProfilePic)) {
            jsonResponse(['status' => 'error', 'message' => 'Invalid profile picture'], 400);
        }
        $memojiPath = APP_ROOT . '/assets/memoji/' . $safeProfilePic;
        if (!is_file($memojiPath)) {
            jsonResponse(['status' => 'error', 'message' => 'Selected memoji image not found'], 400);
        }
        $profilePicToSave = $safeProfilePic;
    }

    $columnsStmt = $db->prepare(
        'SELECT COLUMN_NAME FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table_name'
    );
    $columnsStmt->execute([':table_name' => 'users']);
    $availableColumns = array_map('strtolower', array_column($columnsStmt->fetchAll(PDO::FETCH_ASSOC), 'COLUMN_NAME'));
    $hasFullnameColumn = in_array('fullname', $availableColumns, true);
    $hasPhoneColumn = in_array('phone_number', $availableColumns, true);
    $hasProfilePicColumn = in_array('profile_pic', $availableColumns, true);

    $setParts = ['email = :email'];
    $params = [
        ':email' => $email,
        ':user_id' => $userId,
    ];
    if ($hasPhoneColumn) {
        $setParts[] = 'phone_number = :phone_number';
        $params[':phone_number'] = $phoneNumber !== '' ? $phoneNumber : null;
    }
    if ($hasProfilePicColumn) {
        $setParts[] = 'profile_pic = :profile_pic';
        $params[':profile_pic'] = $profilePicToSave !== '' ? $profilePicToSave : null;
    }
    if ($hasFullnameColumn) {
        $setParts[] = 'fullname = :fullname';
        $params[':fullname'] = $fullname !== '' ? $fullname : null;
    }

    $updateStmt = $db->prepare(
        'UPDATE users SET ' . implode(', ', $setParts) . ' WHERE user_id = :user_id'
    );
    $updateStmt->execute($params);

    $_SESSION['email'] = $email;

    insertAuditLog($userId, 'users', 'Update Profile', 'Profile information updated');

    jsonResponse([
        'status' => 'success',
        'message' => 'Profile updated successfully',
        'email' => $email,
        'phone_number' => $phoneNumber,
        'fullname' => $fullname,
        'profile_pic' => $profilePicToSave,
    ], 200);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => 'Failed to update profile'], 500);
}

