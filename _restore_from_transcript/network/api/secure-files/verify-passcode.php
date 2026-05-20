<?php
declare(strict_types=1);

require_once __DIR__ . '/_bootstrap.php';

sfmApiRequirePost();
$userId = sfmApiRequireAuth();
sfmApiRequireCsrf();

$folderId = (int) ($_POST['folder_id'] ?? 0);
$passcode = trim((string) ($_POST['passcode'] ?? ''));

if ($folderId <= 0 || !preg_match('/^\d{6}$/', $passcode)) {
    jsonResponse(['status' => 'error', 'message' => 'Invalid request'], 400);
}

$db = Database::getInstance()->getConnection();
sfmEnsureSchema($db);

if (sfmIsVerifyLocked($folderId, $userId)) {
    jsonResponse(['status' => 'error', 'message' => 'Too many attempts. Try again later.', 'locked' => true], 429);
}

if (sfmVerifyRecipientPasscode($db, $folderId, $userId, $passcode)) {
    jsonResponse([
        'status' => 'success',
        'message' => 'Access granted for ' . (int) (SFM_ACCESS_SESSION_TTL / 60) . ' minutes.',
        'session_ttl' => SFM_ACCESS_SESSION_TTL,
    ]);
}

jsonResponse(['status' => 'error', 'message' => 'Invalid or expired access code.'], 403);
