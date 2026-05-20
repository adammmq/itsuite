<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\Exception as MailerException;
use PHPMailer\PHPMailer\PHPMailer;

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/autoload.php';
require_once __DIR__ . '/../../../php/includes/functions.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    jsonResponse(['status' => 'error', 'message' => 'Method not allowed'], 405);
}

if (!isset($_SESSION['user_id'])) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

if (!isCurrentUserAdmin()) {
    jsonResponse(['status' => 'error', 'message' => 'Only administrators can invite users'], 403);
}

if (trim(SMTP_PASSWORD) === '' || trim(SMTP_USERNAME) === '') {
    jsonResponse([
        'status' => 'error',
        'code' => 'smtp_not_configured',
        'message' => 'Outgoing email is not configured. Open Settings (admin) and set Company Email to your Gmail address and Company App Password to a Gmail App Password, then save. Or set environment variables IT_SUITE_SMTP_USER and IT_SUITE_SMTP_PASSWORD.',
    ], 400);
}

$email = isset($_POST['email']) ? trim((string) $_POST['email']) : '';
$roleIdRaw = isset($_POST['role_id']) ? trim((string) $_POST['role_id']) : '2';

if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    jsonResponse(['status' => 'error', 'message' => 'A valid email address is required'], 400);
}

$roleId = (int) $roleIdRaw;
if (!in_array($roleId, [1, 2], true)) {
    jsonResponse(['status' => 'error', 'message' => 'Invalid role'], 400);
}

function generateTemporaryPassword(int $length = 10): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
    $maxIndex = strlen($alphabet) - 1;
    $password = '';
    for ($i = 0; $i < $length; $i++) {
        $password .= $alphabet[random_int(0, $maxIndex)];
    }
    return $password;
}

function buildUsernameFromEmail(string $email): string
{
    $localPart = strtolower((string) strstr($email, '@', true));
    $localPart = preg_replace('/[^a-z0-9._-]/', '', $localPart);
    $localPart = trim((string) $localPart, '._-');
    return $localPart !== '' ? $localPart : 'user';
}

function buildFullNameFromEmail(string $email): string
{
    $localPart = (string) strstr($email, '@', true);
    $pretty = str_replace(['.', '_', '-'], ' ', $localPart);
    $pretty = trim(preg_replace('/\s+/', ' ', $pretty) ?? '');
    return $pretty !== '' ? ucwords($pretty) : 'New User';
}

function ensureUniqueUsername(PDO $db, string $baseUsername): string
{
    $base = $baseUsername !== '' ? $baseUsername : 'user';
    $candidate = $base;
    $counter = 1;
    $stmt = $db->prepare('SELECT user_id FROM users WHERE username = ? LIMIT 1');
    while (true) {
        $stmt->execute([$candidate]);
        if (!$stmt->fetch(PDO::FETCH_ASSOC)) {
            return $candidate;
        }
        $candidate = $base . $counter;
        $counter++;
    }
}

function ensureUserStorageFolder(string $username, int $userId): void
{
    $slug = strtolower((string) preg_replace('/[^a-zA-Z0-9_-]/', '_', trim($username)));
    $slug = trim($slug, '_-');
    if ($slug === '') {
        $slug = 'user_' . $userId;
    }

    $baseStorage = APP_ROOT . '/assets/uploads/storage';
    if (!is_dir($baseStorage) && !@mkdir($baseStorage, 0755, true) && !is_dir($baseStorage)) {
        throw new RuntimeException('Could not prepare storage base directory.');
    }

    $userDir = $baseStorage . '/' . $slug;
    if (!is_dir($userDir) && !@mkdir($userDir, 0755, true) && !is_dir($userDir)) {
        throw new RuntimeException('Could not create user storage folder.');
    }

    // Always prepare default shared folder for new users.
    $sharedDir = $userDir . '/Shared';
    if (!is_dir($sharedDir) && !@mkdir($sharedDir, 0755, true) && !is_dir($sharedDir)) {
        throw new RuntimeException('Could not create default Shared folder.');
    }
}

function sendInviteEmail(string $toEmail, string $username, string $plainPassword): void
{
    $loginUrl = APP_INDEX . '?page=login';
    $h = static function (string $s): string {
        return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
    };

    $mail = new PHPMailer(true);
    $mail->isSMTP();
    $mail->Host = SMTP_HOST;
    $mail->SMTPAuth = true;
    $mail->Username = SMTP_USERNAME;
    $mail->Password = SMTP_PASSWORD;
    $mail->SMTPSecure = SMTP_SECURE;
    $mail->Port = SMTP_PORT;
    $mail->CharSet = 'UTF-8';
    $mail->SMTPOptions = [
        'ssl' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ],
        'tls' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ],
    ];

    // Gmail requires the From address to match the authenticated Google account.
    $hostLower = strtolower((string) SMTP_HOST);
    if (strpos($hostLower, 'gmail') !== false) {
        $mail->setFrom(SMTP_USERNAME, SMTP_FROM_NAME);
    } else {
        $fromEmail = SMTP_FROM_EMAIL !== '' ? SMTP_FROM_EMAIL : SMTP_USERNAME;
        $mail->setFrom($fromEmail, SMTP_FROM_NAME);
    }
    $mail->addAddress($toEmail);
    $mail->isHTML(true);
    $mail->Subject = 'Welcome to ' . APP_NAME . ' — Your Account Details';

    $logoPath = APP_ROOT . '/assets/email/it-suite-logo.png';
    $logoHtml = '';
    if (is_file($logoPath) && is_readable($logoPath)) {
        $mail->addEmbeddedImage($logoPath, 'it_suite_logo', 'it-suite-logo.png');
        $logoHtml = '<p style="margin:0 0 24px 0;">'
            . '<img src="cid:it_suite_logo" alt="' . $h(APP_NAME) . '" width="260" '
            . 'style="max-width:100%;height:auto;display:block;border:0;" />'
            . '</p>';
    }

    $mailto = 'mailto:' . $toEmail;
    $mail->Body = '<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1f2937;background:#f8fafc;">'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;">'
        . '<tr><td style="padding:28px 28px 8px 28px;">'
        . $logoHtml
        . '<p style="margin:0 0 12px 0;">Hello,</p>'
        . '<p style="margin:0 0 12px 0;">Welcome to <strong>' . $h(APP_NAME) . '</strong>!</p>'
        . '<p style="margin:0 0 16px 0;">An administrator has created an account for you. Please find your login details below:</p>'
        . '<p style="margin:0 0 8px 0;"><strong>Sign-in Email:</strong> <a href="' . $h($mailto) . '" style="color:#4f46e5;">' . $h($toEmail) . '</a></p>'
        . '<p style="margin:0 0 4px 0;font-size:13px;color:#64748b;">(mail to: <a href="' . $h($mailto) . '" style="color:#4f46e5;">' . $h($toEmail) . '</a>)</p>'
        . '<p style="margin:16px 0 8px 0;"><strong>Username:</strong> ' . $h($username) . '</p>'
        . '<p style="margin:0 0 20px 0;"><strong>Temporary Password:</strong> ' . $h($plainPassword) . '</p>'
        . '<p style="margin:0 0 24px 0;"><a href="' . $h($loginUrl) . '" style="display:inline-block;background:#1e1b4b;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;">Open Sign-In Page</a></p>'
        . '<p style="margin:0 0 12px 0;">For security purposes, please log in as soon as possible and update your password via your <strong>Profile</strong> settings.</p>'
        . '<p style="margin:0 0 12px 0;">If you experience any issues accessing your account, feel free to contact our support team.</p>'
        . '<p style="margin:24px 0 0 0;color:#64748b;">Best regards,<br><strong>' . $h(APP_NAME) . ' Team</strong></p>'
        . '</td></tr></table></body></html>';

    $mail->AltBody = "Hello,\n\n"
        . 'Welcome to ' . APP_NAME . "!\n\n"
        . "An administrator has created an account for you. Please find your login details below:\n\n"
        . "Sign-in Email: {$toEmail}\n"
        . "(mail to: {$toEmail})\n\n"
        . "Username: {$username}\n"
        . "Temporary Password: {$plainPassword}\n\n"
        . "Sign in here: {$loginUrl}\n\n"
        . "For security purposes, please log in as soon as possible and update your password via your *Profile* settings.\n\n"
        . "If you experience any issues accessing your account, feel free to contact our support team.\n\n"
        . "Best regards,\n"
        . APP_NAME . " Team\n";

    $mail->send();
}

function ensureUserInvitationsTable(PDO $db): void
{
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
}

function ensurePendingUserStatusSupported(PDO $db): void
{
    $stmt = $db->prepare(
        "SELECT COLUMN_TYPE
         FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE()
           AND TABLE_NAME = 'users'
           AND COLUMN_NAME = 'status'
         LIMIT 1"
    );
    $stmt->execute();
    $columnType = strtolower((string) $stmt->fetchColumn());
    if ($columnType === '' || strpos($columnType, 'enum(') !== 0) {
        return;
    }
    if (strpos($columnType, "'pending'") !== false) {
        return;
    }
    // Append pending while preserving known existing statuses.
    $db->exec(
        "ALTER TABLE users
         MODIFY status ENUM('active','blocked','suspended','pending') DEFAULT 'active'"
    );
}

try {
    $db = Database::getInstance()->getConnection();
    ensureUserInvitationsTable($db);
    ensurePendingUserStatusSupported($db);

    $roleStmt = $db->prepare('SELECT 1 FROM roles WHERE role_id = ? LIMIT 1');
    $roleStmt->execute([$roleId]);
    if ($roleStmt->fetchColumn() === false) {
        jsonResponse([
            'status' => 'error',
            'message' => 'That role is not set up in the database. Ensure rows exist in the roles table (e.g. Admin and Staff).',
        ], 400);
    }

    $dup = $db->prepare('SELECT user_id FROM users WHERE email = :email LIMIT 1');
    $dup->execute([':email' => $email]);
    if ($dup->fetch(PDO::FETCH_ASSOC)) {
        jsonResponse(['status' => 'error', 'message' => 'That email is already registered'], 400);
    }

    $plainPassword = generateTemporaryPassword(10);
    $passwordHash = hash('sha256', $plainPassword);
    $username = ensureUniqueUsername($db, buildUsernameFromEmail($email));
    $fullname = buildFullNameFromEmail($email);

    $db->beginTransaction();

    $insert = $db->prepare(
        'INSERT INTO users (username, email, password_hash, role_id, status, force_password_change, created_at, updated_at)
         VALUES (:username, :email, :password_hash, :role_id, :status, 1, NOW(), NOW())'
    );
    $insert->execute([
        ':username' => $username,
        ':email' => $email,
        ':password_hash' => $passwordHash,
        ':role_id' => $roleId,
        ':status' => 'pending',
    ]);

    $newId = (int) $db->lastInsertId();
    if ($newId <= 0) {
        throw new RuntimeException('Could not create user');
    }

    // Keep only one active (unused) invitation per email.
    $expireOld = $db->prepare('UPDATE user_invitations SET used = 1 WHERE email = :email AND used = 0');
    $expireOld->execute([':email' => $email]);

    $inviteToken = bin2hex(random_bytes(24));
    $expiresAt = (new DateTimeImmutable('today 23:59:59'))->format('Y-m-d H:i:s');
    $inv = $db->prepare(
        'INSERT INTO user_invitations (email, temp_password, invite_token, expired_at, used)
         VALUES (:email, :temp_password, :invite_token, :expired_at, 0)'
    );
    $inv->execute([
        ':email' => $email,
        ':temp_password' => $plainPassword,
        ':invite_token' => $inviteToken,
        ':expired_at' => $expiresAt,
    ]);

    // Auto-create personal storage folder: assets/uploads/storage/<username>
    ensureUserStorageFolder($username, $newId);

    sendInviteEmail($email, $username, $plainPassword);

    $db->commit();

    $adminId = (int) $_SESSION['user_id'];
    insertAuditLog($adminId, 'users', 'Add user', "Added {$email} (username {$username}) with temporary password invitation");

    jsonResponse([
        'status' => 'success',
        'message' => 'Invitation sent. The user will receive an email with a temporary password.',
        'user_id' => $newId,
    ], 200);
} catch (MailerException $e) {
    if (isset($db) && $db instanceof PDO && $db->inTransaction()) {
        $db->rollBack();
    }
    $detail = $e->getMessage();
    error_log('Invite user mail error: ' . $detail);
    $hint = 'Check Settings → Company Email + App Password (Gmail: use an App Password, not your normal password). Ensure IT_SUITE_SMTP_USER / IT_SUITE_SMTP_PASSWORD if using env vars.';
    $message = 'Could not send email. ' . $hint;
    if (defined('DEBUG_MODE') && DEBUG_MODE && $detail !== '') {
        $message .= ' (' . $detail . ')';
    }
    jsonResponse([
        'status' => 'error',
        'code' => 'smtp_send_failed',
        'message' => $message,
    ], 500);
} catch (Throwable $e) {
    if (isset($db) && $db instanceof PDO && $db->inTransaction()) {
        $db->rollBack();
    }
    error_log('Invite user error: ' . $e->getMessage());
    jsonResponse([
        'status' => 'error',
        'message' => defined('DEBUG_MODE') && DEBUG_MODE ? $e->getMessage() : 'Could not complete invitation.',
    ], 500);
}
