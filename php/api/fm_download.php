<?php
declare(strict_types=1);

/**
 * Secure file download/stream endpoint for folder shares.
 *
 * Usage: GET php/api/fm_download.php?token={32-hex-char token}
 *
 * Token is issued by the fm_ajax=verify_passcode endpoint and stored
 * in the PHP session. It is single-use and expires after 60 seconds.
 * For public folders the token is issued without a passcode check.
 */

require_once dirname(__DIR__, 2) . '/config/config.php';
require_once dirname(__DIR__, 2) . '/config/database.php';
require_once dirname(__DIR__, 2) . '/php/includes/functions.php';
require_once dirname(__DIR__, 2) . '/php/includes/single_session.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    http_response_code(403);
    exit('Forbidden');
}

$token = trim((string) ($_GET['token'] ?? ''));
if ($token === '' || !preg_match('/^[0-9a-f]{32}$/', $token)) {
    http_response_code(400);
    exit('Invalid request');
}

$sessionKey = 'fm_dl_' . $token;
$tokenData  = $_SESSION[$sessionKey] ?? null;

if (!is_array($tokenData) || ((int) ($tokenData['expires'] ?? 0)) < time()) {
    http_response_code(410);
    exit('Token expired or not found. Please re-enter your passcode.');
}

// Consume the token immediately (single-use)
unset($_SESSION[$sessionKey]);

$shareId       = (int) ($tokenData['share_id'] ?? 0);
$fileName      = basename((string) ($tokenData['file_name'] ?? ''));
$openInline    = (bool) ($tokenData['inline'] ?? false);
$currentUserId = (int) $_SESSION['user_id'];

if ($shareId <= 0 || $fileName === '') {
    http_response_code(400);
    exit('Invalid token data');
}

try {
    $db = Database::getInstance()->getConnection();

    // Load share record
    $stmt = $db->prepare('SELECT * FROM folder_shares WHERE share_id = :sid AND is_active = 1 LIMIT 1');
    $stmt->execute([':sid' => $shareId]);
    $share = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!is_array($share)) {
        http_response_code(404);
        exit('Share not found');
    }

    // Verify access: must be owner or a member
    $isOwner  = (int) $share['owner_id'] === $currentUserId;
    $isMember = false;
    if (!$isOwner) {
        $chk = $db->prepare(
            'SELECT 1 FROM folder_share_members WHERE share_id = :sid AND receiver_id = :uid LIMIT 1'
        );
        $chk->execute([':sid' => $shareId, ':uid' => $currentUserId]);
        $isMember = (bool) $chk->fetchColumn();
    }

    if (!$isOwner && !$isMember) {
        http_response_code(403);
        exit('Access denied');
    }

    // Resolve the file path (always inside the OWNER's storage)
    $ownerPath = (string) $share['owner_path']; // e.g. "alice/ProjectAlpha"
    $slashPos  = strpos($ownerPath, '/');
    $ownerSlug = $slashPos !== false ? substr($ownerPath, 0, $slashPos) : $ownerPath;
    $folderRel = $slashPos !== false ? substr($ownerPath, $slashPos + 1) : '';

    // Sanitize slug and folder path
    $ownerSlug = preg_replace('/[^a-zA-Z0-9_\-]/', '', $ownerSlug);
    if ($ownerSlug === '') {
        http_response_code(400);
        exit('Invalid share path');
    }

    $ownerStorageRoot = APP_ROOT . '/assets/uploads/storage/' . $ownerSlug;
    $folderAbsPath    = rtrim($ownerStorageRoot, DIRECTORY_SEPARATOR)
        . ($folderRel !== '' ? DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $folderRel) : '');
    $fileAbsPath      = $folderAbsPath . DIRECTORY_SEPARATOR . $fileName;

    // Security: realpath check — file must be inside owner's storage
    $realBase = realpath($ownerStorageRoot);
    $realFile = realpath($fileAbsPath);

    if ($realBase === false || $realFile === false || strpos($realFile . DIRECTORY_SEPARATOR, $realBase . DIRECTORY_SEPARATOR) !== 0) {
        http_response_code(403);
        exit('Access denied');
    }

    if (!is_file($fileAbsPath)) {
        http_response_code(404);
        exit('File not found');
    }

    $rawData = @file_get_contents($fileAbsPath);
    if ($rawData === false) {
        http_response_code(500);
        exit('Could not read file');
    }

    $isPrivate  = $share['share_type'] === 'private';
    $aesKeyHex  = (string) ($share['aes_key_hex'] ?? '');
    $outputData = $rawData;

    // Decrypt if the folder is private and has an AES key
    if ($isPrivate && $aesKeyHex !== '') {
        // Binary format: [12 bytes IV][16 bytes GCM tag][ciphertext]
        if (strlen($rawData) < 28) {
            http_response_code(500);
            exit('File is corrupted or not encrypted');
        }
        $iv         = substr($rawData, 0, 12);
        $tag        = substr($rawData, 12, 16);
        $ciphertext = substr($rawData, 28);
        $key        = hex2bin($aesKeyHex);
        $plaintext  = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($plaintext === false) {
            http_response_code(500);
            exit('Decryption failed — the file may be corrupted');
        }
        $outputData = $plaintext;
    }

    // Determine MIME type
    $ext = strtolower((string) pathinfo($fileName, PATHINFO_EXTENSION));
    $mimeMap = [
        'jpg'  => 'image/jpeg',  'jpeg' => 'image/jpeg',
        'png'  => 'image/png',   'gif'  => 'image/gif',
        'webp' => 'image/webp',  'svg'  => 'image/svg+xml',
        'bmp'  => 'image/bmp',   'tif'  => 'image/tiff',
        'tiff' => 'image/tiff',  'pdf'  => 'application/pdf',
        'txt'  => 'text/plain',  'csv'  => 'text/csv',
        'html' => 'text/html',   'htm'  => 'text/html',
        'doc'  => 'application/msword',
        'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'xls'  => 'application/vnd.ms-excel',
        'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'zip'  => 'application/zip',
    ];

    $inlineTypes = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'pdf', 'txt', 'csv'];
    $mime        = $mimeMap[$ext] ?? 'application/octet-stream';
    $disposition = ($openInline && in_array($ext, $inlineTypes, true)) ? 'inline' : 'attachment';

    while (ob_get_level()) {
        ob_end_clean();
    }

    header('Content-Type: ' . $mime);
    header('Content-Disposition: ' . $disposition . '; filename="' . addslashes($fileName) . '"');
    header('Content-Length: ' . strlen($outputData));
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('X-Content-Type-Options: nosniff');

    echo $outputData;

} catch (Throwable $e) {
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/plain');
    }
    exit('Server error');
}
