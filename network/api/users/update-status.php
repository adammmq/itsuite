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
    echo json_encode(['status' => 'error', 'message' => 'Only administrators can manage users']);
    exit;
}

$adminId = (int) $_SESSION['user_id'];
$targetId = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;
$status = isset($_POST['status']) ? strtolower(trim((string) $_POST['status'])) : '';

if ($targetId <= 0) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Invalid user']);
    exit;
}

if ($targetId === $adminId) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'You cannot change your own account status here']);
    exit;
}

if (!in_array($status, ['active', 'blocked'], true)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Status must be active or blocked']);
    exit;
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

    $upd = $db->prepare('UPDATE users SET status = ?, updated_at = NOW() WHERE user_id = ?');
    $upd->execute([$status, $targetId]);

    if ($status === 'blocked') {
        itsuiteSingleSessionClearToken($targetId);
    }

    $label = (string) ($row['username'] ?? '');
    insertAuditLog(
        $adminId,
        'users',
        $status === 'blocked' ? 'Block user' : 'Unblock user',
        ($status === 'blocked' ? 'Blocked' : 'Unblocked') . " user {$label} (ID {$targetId})"
    );

    echo json_encode([
        'status' => 'success',
        'message' => $status === 'blocked' ? 'User blocked. They can no longer sign in.' : 'User unblocked. They can sign in again.',
    ]);
} catch (Throwable $e) {
    error_log('update-status.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Could not update user status']);
}
