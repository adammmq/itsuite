<?php
declare(strict_types=1);

require_once __DIR__ . '/_bootstrap.php';

$userId = sfmApiRequireAuth();
$fileId = (int) ($_GET['file_id'] ?? 0);
$passcode = trim((string) ($_GET['passcode'] ?? $_POST['passcode'] ?? ''));
$inline = isset($_GET['inline']) && (string) $_GET['inline'] === '1';

if ($fileId <= 0) {
    http_response_code(400);
    exit('Invalid file');
}

$db = Database::getInstance()->getConnection();
sfmEnsureSchema($db);

$file = sfmFileById($db, $fileId);
if (!$file) {
    http_response_code(404);
    exit('Not found');
}

$folderId = (int) ($file['folder_id'] ?? 0);
$folder = sfmFolderById($db, $folderId);
if (!$folder || !sfmUserCanAccessFolder($db, $folderId, $userId)) {
    sfmSecurityEvent($db, $userId, 'Unauthorized Vault Access', 'High', 'Download denied file #' . $fileId, 'Access Blocked');
    http_response_code(403);
    exit('Unauthorized');
}

$isEncrypted = sfmFileIsEncrypted($file);
if ($isEncrypted && !sfmUserCanDecryptFolder($db, $folder, $userId)) {
    if ($passcode !== '' && preg_match('/^\d{6}$/', $passcode) && !sfmIsVerifyLocked($folderId, $userId)) {
        sfmVerifyRecipientPasscode($db, $folderId, $userId, $passcode);
    }
    if (!sfmUserCanDecryptFolder($db, $folder, $userId)) {
        http_response_code(403);
        exit('Passcode required');
    }
}

try {
    if ($isEncrypted) {
        sfmStreamDecryptedFile($db, $file, $userId, $inline);
        exit;
    }

    $relPath = sfmFileStorageRelativePath($file);
    $abs = APP_ROOT . '/assets/uploads/storage/' . str_replace('/', DIRECTORY_SEPARATOR, $relPath);
    if (!is_file($abs)) {
        throw new RuntimeException('File missing on disk.');
    }

    $filename = sfmSafeDownloadFilename((string) ($file['file_name'] ?? basename($abs)));
    $mime = sfmMimeForFilename($filename);
    $size = filesize($abs);
    $disposition = $inline ? 'inline' : 'attachment';

    header('Content-Type: ' . $mime);
    header('X-Content-Type-Options: nosniff');
    header(
        'Content-Disposition: ' . $disposition . '; filename="' . str_replace('"', '', $filename) . '"; filename*=UTF-8\'\'' . rawurlencode($filename)
    );
    if ($size !== false && $size > 0) {
        header('Content-Length: ' . $size);
    }
    header('Cache-Control: no-store, no-cache, must-revalidate');
    readfile($abs);
    sfmLogActivity($db, $userId, $fileId, $folderId, $inline ? 'File preview' : 'File download', 'Success');
} catch (Throwable $e) {
    if ($e->getMessage() === 'INTEGRITY_MISMATCH') {
        sfmSecurityEvent($db, $userId, 'Integrity Failure', 'Critical', 'Hash mismatch file #' . $fileId, 'Download Blocked');
        http_response_code(409);
        exit('Integrity check failed');
    }
    http_response_code(500);
    exit(defined('DEBUG_MODE') && DEBUG_MODE ? $e->getMessage() : 'Unable to process file');
}
