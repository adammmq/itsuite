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
    echo json_encode(['status' => 'error', 'message' => 'Only administrators can clear login attempts']);
    exit;
}

$adminId  = (int) $_SESSION['user_id'];
$targetId = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;

if ($targetId <= 0) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Invalid user']);
    exit;
}

try {
    $db = Database::getInstance()->getConnection();

    $check = $db->prepare('SELECT user_id, username FROM users WHERE user_id = :uid LIMIT 1');
    $check->execute([':uid' => $targetId]);
    $user = $check->fetch(PDO::FETCH_ASSOC);
    if (!$user) {
        http_response_code(404);
        echo json_encode(['status' => 'error', 'message' => 'User not found']);
        exit;
    }

    // Insert a synthetic success record — this resets the consecutive-failed counter
    // without deleting historical data (getConsecutiveFailedLoginAttempts stops at first success).
    $ins = $db->prepare(
        'INSERT INTO login_attempts (user_id, ip_address, user_agent, status)
         VALUES (:uid, :ip, :ua, "success")'
    );
    $ins->execute([
        ':uid' => $targetId,
        ':ip'  => '0.0.0.0',
        ':ua'  => 'Admin reset by user_id=' . $adminId,
    ]);

    $username = (string) ($user['username'] ?? '');
    insertAuditLog(
        $adminId,
        'users',
        'Clear login attempts',
        "Cleared failed login lock for user {$username} (ID {$targetId})"
    );

    echo json_encode(['status' => 'success', 'message' => "Login lock cleared for {$username}. They can sign in again."]);
} catch (Throwable $e) {
    error_log('clear-login-attempts.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Could not clear login attempts']);
}
