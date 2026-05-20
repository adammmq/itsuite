<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';

header('Content-Type: application/json');

if (!isset($_SESSION['user_id'])) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

try {
    $db = Database::getInstance()->getConnection();
    $stmt = $db->prepare(
        'SELECT user_id, username, email, phone_number, profile_pic, status
         FROM users
         WHERE user_id = :user_id
         LIMIT 1'
    );
    $stmt->execute([':user_id' => (int) $_SESSION['user_id']]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        jsonResponse(['status' => 'error', 'message' => 'User not found'], 404);
    }

    $profilePic = trim((string) ($user['profile_pic'] ?? ''));
    $profilePicUrl = '';
    if ($profilePic !== '') {
        if (preg_match('/^https?:\/\//i', $profilePic)) {
            $profilePicUrl = $profilePic;
        } else {
            $normalized = str_replace('\\', '/', ltrim($profilePic, '/'));
            $basename = basename($normalized);
            $candidates = [];

            if (strpos($normalized, 'assets/') === 0) {
                $candidates[] = $normalized;
            }

            // Legacy DB values may store "assets/profile/<file>".
            if (preg_match('#^assets/profile/(.+)$#i', $normalized, $m)) {
                $candidates[] = 'assets/uploads/storage/profile-user/' . basename((string) $m[1]);
            }

            // Legacy memoji values in DB: assets/memoji/1.png -> assets/memoji/memoji-1.svg
            if (preg_match('#^assets/memoji/(\d+)\.(png|jpg|jpeg|webp|svg)$#i', $normalized, $m)) {
                $idx = (string) $m[1];
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.svg';
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.png';
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.jpg';
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.jpeg';
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.webp';
            }

            // Filename-only fallback support.
            $candidates[] = 'assets/memoji/' . $basename;
            if (preg_match('/^(\d+)\.(png|jpg|jpeg|webp|svg)$/i', $basename, $m)) {
                $idx = (string) $m[1];
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.svg';
                $candidates[] = 'assets/memoji/memoji-' . $idx . '.png';
            }
            $candidates[] = 'assets/uploads/storage/profile-user/' . $basename;

            $candidates = array_values(array_unique($candidates));
            foreach ($candidates as $relativePath) {
                $fullPath = APP_ROOT . '/' . $relativePath;
                if (is_file($fullPath)) {
                    $profilePicUrl = rtrim(APP_URL, '/') . '/' . $relativePath;
                    break;
                }
            }
        }
    }

    $user['profile_pic_url'] = $profilePicUrl;

    jsonResponse([
        'status' => 'success',
        'user' => $user,
    ], 200);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => 'Failed to fetch current user'], 500);
}

