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
    echo json_encode(['status' => 'error', 'message' => 'Only administrators can unblock IPs']);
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

    // Collect all distinct IPs this user has logged in from
    $ipStmt = $db->prepare(
        'SELECT DISTINCT ip_address FROM login_attempts
         WHERE user_id = :uid AND ip_address IS NOT NULL AND ip_address != "" AND ip_address != "0.0.0.0"'
    );
    $ipStmt->execute([':uid' => $targetId]);
    $ips = $ipStmt->fetchAll(PDO::FETCH_COLUMN);

    if (empty($ips)) {
        echo json_encode(['status' => 'error', 'message' => 'No login IP found for this user']);
        exit;
    }

    // Build placeholders for IN clause
    $placeholders = implode(',', array_fill(0, count($ips), '?'));
    $unblockStmt = $db->prepare(
        "UPDATE blocked_ips SET status = 'removed', removed_at = NOW()
         WHERE ip_address IN ({$placeholders}) AND status = 'active'"
    );
    $unblockStmt->execute($ips);
    $affected = $unblockStmt->rowCount();

    $username = (string) ($user['username'] ?? '');
    insertAuditLog(
        $adminId,
        'users',
        'Unblock IP',
        "Unblocked {$affected} IP block(s) for user {$username} (ID {$targetId}): " . implode(', ', $ips)
    );

    if ($affected === 0) {
        echo json_encode(['status' => 'success', 'message' => 'No active IP blocks found for this user.']);
    } else {
        echo json_encode(['status' => 'success', 'message' => "Unblocked {$affected} IP block(s) for {$username}."]);
    }
} catch (Throwable $e) {
    error_log('unblock-ip.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Could not unblock IP']);
}
