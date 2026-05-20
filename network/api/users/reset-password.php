<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';
require_once __DIR__ . '/../../../php/includes/single_session.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed']);
    exit;
}

if (!isset($_SESSION['user_id'])) {
    http_response_code(401);
    echo json_encode(['status' => 'error', 'message' => 'Unauthorized']);
    exit;
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    http_response_code(401);
    echo json_encode(['status' => 'error', 'message' => 'Session expired']);
    exit;
}

if (!isCurrentUserAdmin()) {
    http_response_code(403);
    echo json_encode(['status' => 'error', 'message' => 'Only administrators can reset passwords']);
    exit;
}

$adminId = (int) $_SESSION['user_id'];
$targetId = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;

if ($targetId <= 0) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Invalid user']);
    exit;
}

if ($targetId === $adminId) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Use Profile to change your own password']);
    exit;
}

function generateTemporaryPassword(int $length = 12): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
    $maxIndex = strlen($alphabet) - 1;
    $password = '';
    for ($i = 0; $i < $length; $i++) {
        $password .= $alphabet[random_int(0, $maxIndex)];
    }
    return $password;
}

try {
    $db = Database::getInstance()->getConnection();

    $check = $db->prepare('SELECT user_id, username, email FROM users WHERE user_id = ? LIMIT 1');
    $check->execute([$targetId]);
    $row = $check->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        http_response_code(404);
        echo json_encode(['status' => 'error', 'message' => 'User not found']);
        exit;
    }

    $plain = generateTemporaryPassword(12);
    $hash = hash('sha256', $plain);

    $upd = $db->prepare(
        'UPDATE users SET password_hash = ?, force_password_change = 1, updated_at = NOW() WHERE user_id = ?'
    );
    $upd->execute([$hash, $targetId]);

    itsuiteSingleSessionClearToken($targetId);

    $_SESSION['itsuite_reset_temp_pw'] = $_SESSION['itsuite_reset_temp_pw'] ?? [];
    $_SESSION['itsuite_reset_temp_pw'][$targetId] = [
        'password' => $plain,
        'expires_at' => time() + 600,
    ];

    $uname = (string) ($row['username'] ?? '');
    insertAuditLog(
        $adminId,
        'users',
        'Reset password',
        "Temporary password set for user {$uname} (ID {$targetId}); user must change password on next login"
    );

    echo json_encode([
        'status' => 'success',
        'message' => 'Password reset. Share the temporary password with the user securely.',
        'temporary_password' => $plain,
        'username' => $uname,
    ]);
} catch (Throwable $e) {
    error_log('reset-password.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Could not reset password']);
}
