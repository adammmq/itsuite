<?php
declare(strict_types=1);

require_once __DIR__ . '/_bootstrap.php';
require_once __DIR__ . '/../../../php/includes/secure_file_mail.php';

sfmApiRequirePost();
$userId = sfmApiRequireAuth();
sfmApiRequireCsrf();

$folderId = (int) ($_POST['folder_id'] ?? 0);
if ($folderId <= 0) {
    jsonResponse(['status' => 'error', 'message' => 'Invalid folder'], 400);
}

$db = Database::getInstance()->getConnection();
sfmEnsureSchema($db);

$folder = sfmFolderById($db, $folderId);
if (!$folder || !sfmUserIsFolderOwner($folder, $userId) || !sfmFolderIsPrivate($folder)) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 403);
}

if (trim(SMTP_PASSWORD) === '' || trim(SMTP_USERNAME) === '') {
    jsonResponse([
        'status' => 'error',
        'code' => 'smtp_not_configured',
        'message' => 'Email is not configured. Set SMTP credentials in Settings.',
    ], 400);
}

$pending = $_SESSION['sfm_pending_codes'][$folderId] ?? null;
$codes = null;
if (is_array($pending) && (int) ($pending['owner_id'] ?? 0) === $userId && (int) ($pending['expires'] ?? 0) > time()) {
    $codes = $pending['codes'] ?? null;
}

if (!is_array($codes) || $codes === []) {
    $stmt = $db->prepare('SELECT user_id FROM folder_permissions WHERE folder_id = ? AND can_access = 1');
    $stmt->execute([$folderId]);
    $recipientIds = array_map(static fn(array $r): int => (int) $r['user_id'], $stmt->fetchAll(PDO::FETCH_ASSOC) ?: []);
    try {
        $codes = sfmIssueRecipientCodes($db, $folderId, $userId, $recipientIds);
    } catch (Throwable $e) {
        jsonResponse(['status' => 'error', 'message' => $e->getMessage()], 400);
    }
}

try {
    $sent = sfmSendPasscodesToRecipients($db, $folderId, $userId, $codes);
    unset($_SESSION['sfm_pending_codes'][$folderId]);
    jsonResponse([
        'status' => 'success',
        'message' => $sent > 0 ? "Passcode email sent to {$sent} recipient(s)." : 'No emails sent (check recipient email addresses).',
        'sent' => $sent,
    ]);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => $e->getMessage()], 500);
}
