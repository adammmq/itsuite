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

$stmt = $db->prepare('SELECT user_id FROM folder_permissions WHERE folder_id = ? AND can_access = 1');
$stmt->execute([$folderId]);
$recipientIds = array_map(static fn(array $r): int => (int) $r['user_id'], $stmt->fetchAll(PDO::FETCH_ASSOC) ?: []);

try {
    $codes = sfmIssueRecipientCodes($db, $folderId, $userId, $recipientIds);
    $labels = [];
    foreach ($codes as $uid => $plain) {
        $u = sfmGetUserEmail($db, (int) $uid);
        $labels[] = [
            'user_id' => (int) $uid,
            'username' => (string) ($u['username'] ?? ('User #' . $uid)),
            'code' => $plain,
        ];
    }
    sfmSecurityEvent($db, $userId, 'Passcodes Regenerated', 'Medium', 'New codes for folder #' . $folderId, 'Logged');
    jsonResponse([
        'status' => 'success',
        'message' => 'New access codes generated. Send emails when ready.',
        'expires_at' => date('c', time() + SFM_OTP_EMAIL_TTL),
        'recipients' => $labels,
    ]);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => $e->getMessage()], 400);
}
