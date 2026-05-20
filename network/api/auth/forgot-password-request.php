<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/password_reset_requests_table.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed']);
    exit;
}

$identifier = isset($_POST['identifier']) ? trim((string) $_POST['identifier']) : '';
if ($identifier === '') {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Enter your email or username']);
    exit;
}

// Rate limit: one request per minute per browser session
$now = time();
$last = isset($_SESSION['itsuite_forgot_pw_last']) ? (int) $_SESSION['itsuite_forgot_pw_last'] : 0;
if ($now - $last < 60) {
    echo json_encode([
        'status' => 'success',
        'message' => 'If an account matches, an administrator has been notified.',
    ]);
    exit;
}

$generic = [
    'status' => 'success',
    'message' => 'If an account matches, an administrator has been notified.',
];

try {
    $db = Database::getInstance()->getConnection();
    ensurePasswordResetRequestsTable($db);

    // Same resolution as login.php so a value that signs in also notifies here.
    $stmt = $db->prepare(
        'SELECT user_id, status FROM users WHERE username = ? OR email = ? LIMIT 1'
    );
    $stmt->execute([$identifier, $identifier]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($row && ($row['status'] ?? '') !== 'blocked') {
        $uid = (int) ($row['user_id'] ?? 0);
        if ($uid > 0) {
            $ins = $db->prepare(
                'INSERT INTO password_reset_requests (user_id, requested_at, resolved_at) VALUES (?, NOW(), NULL)
                 ON DUPLICATE KEY UPDATE requested_at = VALUES(requested_at), resolved_at = NULL'
            );
            $ins->execute([$uid]);
        }
    }
} catch (Throwable $e) {
    error_log('forgot-password-request: ' . $e->getMessage());
}

$_SESSION['itsuite_forgot_pw_last'] = $now;
echo json_encode($generic);
