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
$memojiFile = isset($_POST['memoji_file']) ? trim((string) $_POST['memoji_file']) : '';

try {
    $db = Database::getInstance()->getConnection();

    $stmt = $db->prepare('SELECT profile_pic FROM users WHERE user_id = :user_id LIMIT 1');
    $stmt->execute([':user_id' => $userId]);
    $current = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$current) {
        jsonResponse(['status' => 'error', 'message' => 'User not found'], 404);
    }

    $oldProfilePic = (string) ($current['profile_pic'] ?? '');
    $newProfilePic = $oldProfilePic;
    $profilePicUrl = '';

    if (isset($_FILES['profile_pic']) && (int) ($_FILES['profile_pic']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
        $file = $_FILES['profile_pic'];
        $tmpName = (string) ($file['tmp_name'] ?? '');
        $fileSize = (int) ($file['size'] ?? 0);
        $originalName = (string) ($file['name'] ?? '');

        if ($fileSize <= 0 || $fileSize > (5 * 1024 * 1024)) {
            jsonResponse(['status' => 'error', 'message' => 'Image size must be between 1 byte and 5MB'], 400);
        }
        if (!is_uploaded_file($tmpName)) {
            jsonResponse(['status' => 'error', 'message' => 'Invalid upload'], 400);
        }

        $ext = strtolower((string) pathinfo($originalName, PATHINFO_EXTENSION));
        if (!in_array($ext, ['jpg', 'jpeg', 'png', 'gif', 'webp'], true)) {
            jsonResponse(['status' => 'error', 'message' => 'Only JPG, PNG, GIF, WEBP are allowed'], 400);
        }

        $uploadDir = APP_ROOT . '/assets/uploads/storage/profile-user';
        if (!is_dir($uploadDir) && !mkdir($uploadDir, 0777, true) && !is_dir($uploadDir)) {
            jsonResponse(['status' => 'error', 'message' => 'Could not prepare upload directory'], 500);
        }

        $newFilename = 'profile_' . $userId . '_' . date('YmdHis') . '_' . bin2hex(random_bytes(4)) . '.' . $ext;
        $destination = $uploadDir . '/' . $newFilename;
        if (!move_uploaded_file($tmpName, $destination)) {
            jsonResponse(['status' => 'error', 'message' => 'Could not save uploaded image'], 500);
        }

        $newProfilePic = $newFilename;
        $profilePicUrl = rtrim(APP_URL, '/') . '/assets/uploads/storage/profile-user/' . rawurlencode($newFilename);
    } elseif ($memojiFile !== '') {
        $safeMemoji = basename($memojiFile);
        if (!preg_match('/^[a-zA-Z0-9._-]+\.(png|jpg|jpeg|webp|svg)$/i', $safeMemoji)) {
            jsonResponse(['status' => 'error', 'message' => 'Invalid memoji file'], 400);
        }
        $memojiPath = APP_ROOT . '/assets/memoji/' . $safeMemoji;
        if (!is_file($memojiPath)) {
            jsonResponse(['status' => 'error', 'message' => 'Memoji file not found'], 404);
        }
        $newProfilePic = $safeMemoji;
        $profilePicUrl = rtrim(APP_URL, '/') . '/assets/memoji/' . rawurlencode($safeMemoji);
    } else {
        jsonResponse(['status' => 'error', 'message' => 'No image or memoji provided'], 400);
    }

    $upd = $db->prepare('UPDATE users SET profile_pic = :profile_pic WHERE user_id = :user_id');
    $upd->execute([
        ':profile_pic' => $newProfilePic,
        ':user_id' => $userId,
    ]);

    // Remove old uploaded file only if it was in upload folder and replaced by another file.
    if ($oldProfilePic !== '' && $oldProfilePic !== $newProfilePic) {
        $oldPath = APP_ROOT . '/assets/uploads/storage/profile-user/' . basename($oldProfilePic);
        if (is_file($oldPath)) {
            @unlink($oldPath);
        }
    }

    insertAuditLog($userId, 'users', 'Update Profile Picture', 'Profile picture updated');

    jsonResponse([
        'status' => 'success',
        'message' => 'Profile picture updated successfully',
        'profile_pic' => $newProfilePic,
        'profile_pic_url' => $profilePicUrl,
    ]);
} catch (Throwable $e) {
    error_log('update-picture.php: ' . $e->getMessage());
    jsonResponse(['status' => 'error', 'message' => 'Failed to update profile picture'], 500);
}

