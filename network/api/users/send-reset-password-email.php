<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\Exception as MailerException;

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';
require_once __DIR__ . '/../../../php/includes/password_reset_requests_table.php';
require_once __DIR__ . '/../../../php/includes/single_session.php';
require_once __DIR__ . '/../../../php/includes/password_reset_mail.php';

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
    echo json_encode(['status' => 'error', 'message' => 'Only administrators can send this email']);
    exit;
}

if (trim(SMTP_PASSWORD) === '' || trim(SMTP_USERNAME) === '') {
    echo json_encode([
        'status' => 'error',
        'code' => 'smtp_not_configured',
        'message' => 'Outgoing email is not configured. Open Settings (admin) and set Company Email and App Password.',
    ], 400);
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
    echo json_encode(['status' => 'error', 'message' => 'Use Profile for your own account']);
    exit;
}

$slot = $_SESSION['itsuite_reset_temp_pw'][$targetId] ?? null;
if (!is_array($slot) || !isset($slot['password'], $slot['expires_at'])) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Reset the password again — the temporary password session expired.']);
    exit;
}

if ((int) $slot['expires_at'] < time()) {
    unset($_SESSION['itsuite_reset_temp_pw'][$targetId]);
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Temporary password expired. Click Reset password again.']);
    exit;
}

$plain = (string) $slot['password'];

try {
    $db = Database::getInstance()->getConnection();
    ensurePasswordResetRequestsTable($db);
    $check = $db->prepare('SELECT user_id, username, email, status FROM users WHERE user_id = ? LIMIT 1');
    $check->execute([$targetId]);
    $row = $check->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        http_response_code(404);
        echo json_encode(['status' => 'error', 'message' => 'User not found']);
        exit;
    }

    $email = trim((string) ($row['email'] ?? ''));
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        http_response_code(400);
        echo json_encode(['status' => 'error', 'message' => 'User has no valid email address']);
        exit;
    }

    $uname = (string) ($row['username'] ?? '');

    sendPasswordResetEmail($email, $uname, $plain);

    unset($_SESSION['itsuite_reset_temp_pw'][$targetId]);

    try {
        $db->prepare('UPDATE password_reset_requests SET resolved_at = NOW() WHERE user_id = ? AND resolved_at IS NULL')->execute([$targetId]);
    } catch (Throwable $e) {
        // table may be missing
    }

    insertAuditLog(
        $adminId,
        'users',
        'Send reset password email',
        "Sent temporary password email to {$email} (user {$uname}, ID {$targetId})"
    );

    echo json_encode([
        'status' => 'success',
        'message' => 'Email sent to the user.',
    ]);
} catch (MailerException $e) {
    error_log('send-reset-password-email: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Could not send email. Check SMTP settings.']);
} catch (Throwable $e) {
    error_log('send-reset-password-email: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Could not send email']);
}
