<?php
declare(strict_types=1);

require_once __DIR__ . '/security_monitor.php';

const SFM_DANGEROUS_EXTENSIONS = ['exe', 'bat', 'cmd', 'com', 'msi', 'php', 'phtml', 'js', 'jse', 'vbs', 'sh', 'ps1', 'scr', 'jar', 'dll'];
const SFM_OTP_EMAIL_TTL = 86400;
const SFM_ACCESS_SESSION_TTL = 900;
const SFM_VERIFY_MAX_ATTEMPTS = 5;
const SFM_VERIFY_LOCKOUT_SEC = 900;

function sfmFilesTable(): string
{
    return 'secure_files';
}

function sfmMasterKeyPath(): string
{
    return CONFIG_PATH . DIRECTORY_SEPARATOR . '.sfm_master.key';
}

function sfmMasterKey(): string
{
    static $key = null;
    if ($key !== null) {
        return $key;
    }
    $path = sfmMasterKeyPath();
    if (is_file($path) && filesize($path) >= 32) {
        $raw = file_get_contents($path);
        if (is_string($raw) && strlen($raw) >= 32) {
            $key = substr($raw, 0, 32);
            return $key;
        }
    }
    $key = random_bytes(32);
    if (!is_dir(CONFIG_PATH)) {
        @mkdir(CONFIG_PATH, 0755, true);
    }
    file_put_contents($path, $key);
    @chmod($path, 0600);
    return $key;
}

function sfmTableExists(PDO $db, string $table): bool
{
    return smTableExists($db, $table);
}

function sfmColumnExists(PDO $db, string $table, string $column): bool
{
    return smColumnExists($db, $table, $column);
}

function sfmAddColumnIfMissing(PDO $db, string $table, string $column, string $definition): void
{
    if (!sfmTableExists($db, $table) || sfmColumnExists($db, $table, $column)) {
        return;
    }
    try {
        $db->exec("ALTER TABLE `{$table}` ADD COLUMN `{$column}` {$definition}");
    } catch (PDOException $e) {
        if (!str_contains($e->getMessage(), 'Duplicate column')) {
            throw $e;
        }
    }
}

function sfmEnsureSchema(PDO $db): void
{
    securityMonitorEnsureSchema($db);

    $db->exec(
        "CREATE TABLE IF NOT EXISTS folders (
            id INT(11) NOT NULL AUTO_INCREMENT,
            folder_name VARCHAR(255) NOT NULL,
            description TEXT DEFAULT NULL,
            owner_id INT(11) NOT NULL,
            storage_path VARCHAR(500) NOT NULL,
            sharing_type ENUM('public','private') NOT NULL DEFAULT 'public',
            encrypted TINYINT(1) NOT NULL DEFAULT 0,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uq_storage_path (storage_path),
            KEY idx_owner_id (owner_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );
    sfmAddColumnIfMissing($db, 'folders', 'storage_path', "VARCHAR(500) NOT NULL DEFAULT ''");
    sfmAddColumnIfMissing($db, 'folders', 'sharing_type', "ENUM('public','private') NOT NULL DEFAULT 'public'");
    sfmAddColumnIfMissing($db, 'folders', 'encrypted', 'TINYINT(1) NOT NULL DEFAULT 0');

    $db->exec(
        "CREATE TABLE IF NOT EXISTS folder_permissions (
            id INT(11) NOT NULL AUTO_INCREMENT,
            folder_id INT(11) NOT NULL,
            user_id INT(11) NOT NULL,
            can_access TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uq_folder_user (folder_id, user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );

    $db->exec(
        "CREATE TABLE IF NOT EXISTS folder_access_codes (
            id INT(11) NOT NULL AUTO_INCREMENT,
            folder_id INT(11) NOT NULL,
            user_id INT(11) NOT NULL,
            code_hash VARCHAR(255) NOT NULL,
            expires_at DATETIME NOT NULL,
            sent_at DATETIME DEFAULT NULL,
            revoked_at DATETIME DEFAULT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_folder_user (folder_id, user_id),
            KEY idx_expires (expires_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );

    $ft = sfmFilesTable();
    $db->exec(
        "CREATE TABLE IF NOT EXISTS `{$ft}` (
            id INT(11) NOT NULL AUTO_INCREMENT,
            folder_id INT(11) NOT NULL,
            file_name VARCHAR(255) NOT NULL,
            disk_name VARCHAR(255) NOT NULL,
            storage_relative_path VARCHAR(500) NOT NULL,
            file_hash CHAR(64) NOT NULL,
            aes_nonce VARBINARY(32) DEFAULT NULL,
            encryption_key_enc TEXT DEFAULT NULL,
            encryption_type VARCHAR(40) NOT NULL DEFAULT 'Public',
            file_size BIGINT NOT NULL DEFAULT 0,
            uploaded_by INT(11) NOT NULL,
            integrity_status ENUM('Verified','Warning','Tampered') NOT NULL DEFAULT 'Verified',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_folder_id (folder_id),
            KEY idx_disk_name (disk_name)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );
    sfmAddColumnIfMissing($db, $ft, 'disk_name', "VARCHAR(255) NOT NULL DEFAULT ''");
    sfmAddColumnIfMissing($db, $ft, 'storage_relative_path', "VARCHAR(500) NOT NULL DEFAULT ''");
    if (sfmColumnExists($db, $ft, 'encrypted_file_path')) {
        try {
            $db->exec(
                "UPDATE `{$ft}` SET disk_name = SUBSTRING_INDEX(REPLACE(encrypted_file_path, '\\\\', '/'), '/', -1)
                 WHERE (disk_name = '' OR disk_name IS NULL) AND encrypted_file_path IS NOT NULL AND encrypted_file_path <> ''"
            );
            $db->exec(
                "UPDATE `{$ft}` SET storage_relative_path = REPLACE(encrypted_file_path, '\\\\', '/')
                 WHERE (storage_relative_path = '' OR storage_relative_path IS NULL) AND encrypted_file_path IS NOT NULL AND encrypted_file_path <> ''"
            );
        } catch (Throwable $e) {
            error_log('sfm legacy migration: ' . $e->getMessage());
        }
    }

    $db->exec(
        "CREATE TABLE IF NOT EXISTS file_activity_logs (
            id INT(11) NOT NULL AUTO_INCREMENT,
            user_id INT(11) DEFAULT NULL,
            file_id INT(11) DEFAULT NULL,
            folder_id INT(11) DEFAULT NULL,
            action VARCHAR(120) NOT NULL,
            status VARCHAR(60) NOT NULL DEFAULT 'Success',
            ip_address VARCHAR(64) DEFAULT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );
}

function sfmNormalizeFileRow(array $row): array
{
    $legacy = trim(str_replace('\\', '/', (string) ($row['encrypted_file_path'] ?? '')));
    if (trim((string) ($row['storage_relative_path'] ?? '')) === '' && $legacy !== '') {
        $row['storage_relative_path'] = $legacy;
    }
    if (trim((string) ($row['disk_name'] ?? '')) === '') {
        $rel = trim(str_replace('\\', '/', (string) ($row['storage_relative_path'] ?? '')));
        $row['disk_name'] = $rel !== '' ? basename($rel) : ($legacy !== '' ? basename($legacy) : '');
    }
    return $row;
}

function sfmFileDiskName(array $file): string
{
    return (string) (sfmNormalizeFileRow($file)['disk_name'] ?? '');
}

function sfmFileStorageRelativePath(array $file): string
{
    return trim(str_replace('\\', '/', (string) (sfmNormalizeFileRow($file)['storage_relative_path'] ?? '')));
}

function sfmIsDangerousExtension(string $filename): bool
{
    $ext = strtolower((string) pathinfo($filename, PATHINFO_EXTENSION));
    return $ext !== '' && in_array($ext, SFM_DANGEROUS_EXTENSIONS, true);
}

function sfmGenerateSixDigitCode(): string
{
    return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

function sfmAesEncrypt(string $plain, string $key32, ?string &$nonceOut = null): string
{
    $nonce = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key32, OPENSSL_RAW_DATA, $nonce, $tag, '', 16);
    if ($cipher === false) {
        throw new RuntimeException('Encryption failed.');
    }
    $nonceOut = $nonce;
    return $cipher . $tag;
}

function sfmAesDecrypt(string $payload, string $key32, string $nonce12): string
{
    if (strlen($nonce12) !== 12) {
        throw new RuntimeException('Invalid nonce length.');
    }
    if (strlen($payload) < 16) {
        throw new RuntimeException('Invalid ciphertext.');
    }
    $tag = substr($payload, -16);
    $cipher = substr($payload, 0, -16);
    $plain = openssl_decrypt($cipher, 'aes-256-gcm', $key32, OPENSSL_RAW_DATA, $nonce12, $tag);
    if ($plain === false) {
        throw new RuntimeException('Decryption failed.');
    }
    return $plain;
}

function sfmWrapKey(string $fileKey32): string
{
    $mk = sfmMasterKey();
    $nonce = random_bytes(12);
    $tag = '';
    $wrapped = openssl_encrypt($fileKey32, 'aes-256-gcm', $mk, OPENSSL_RAW_DATA, $nonce, $tag, '', 16);
    if ($wrapped === false) {
        throw new RuntimeException('Key wrap failed.');
    }
    return base64_encode($nonce . $wrapped . $tag);
}

function sfmUnwrapKey(string $stored): string
{
    $raw = base64_decode($stored, true);
    if ($raw === false || strlen($raw) < 28) {
        throw new RuntimeException('Invalid wrapped key.');
    }
    $nonce = substr($raw, 0, 12);
    $payload = substr($raw, 12);
    $mk = sfmMasterKey();
    return sfmAesDecrypt($payload, $mk, $nonce);
}

function sfmEncodeNonce(string $nonce12): string
{
    return base64_encode($nonce12);
}

function sfmDecodeNonce(string $stored): string
{
    $stored = trim($stored);
    if ($stored === '') {
        throw new RuntimeException('Missing AES nonce.');
    }
    $b64 = base64_decode($stored, true);
    if ($b64 !== false && strlen($b64) === 12) {
        return $b64;
    }
    if (strlen($stored) === 12) {
        return $stored;
    }
    throw new RuntimeException('Invalid AES nonce format.');
}

function sfmFolderById(PDO $db, int $folderId): ?array
{
    if (!sfmTableExists($db, 'folders')) {
        return null;
    }
    $stmt = $db->prepare('SELECT * FROM folders WHERE id = ? LIMIT 1');
    $stmt->execute([$folderId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

function sfmFolderByStoragePath(PDO $db, string $storagePath): ?array
{
    if (!sfmTableExists($db, 'folders')) {
        return null;
    }
    $path = strtolower(trim(str_replace('\\', '/', $storagePath), '/'));
    $stmt = $db->prepare('SELECT * FROM folders WHERE LOWER(storage_path) = ? LIMIT 1');
    $stmt->execute([$path]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

function sfmUserCanAccessFolder(PDO $db, int $folderId, int $userId): bool
{
    $folder = sfmFolderById($db, $folderId);
    if (!$folder) {
        return false;
    }
    if ((int) $folder['owner_id'] === $userId) {
        return true;
    }
    if (function_exists('isCurrentUserAdmin') && isCurrentUserAdmin()) {
        return true;
    }
    $stmt = $db->prepare('SELECT 1 FROM folder_permissions WHERE folder_id = ? AND user_id = ? AND can_access = 1 LIMIT 1');
    $stmt->execute([$folderId, $userId]);
    return (bool) $stmt->fetchColumn();
}

function sfmFolderIsPrivate(array $folder): bool
{
    return ($folder['sharing_type'] ?? '') === 'private' || (int) ($folder['encrypted'] ?? 0) === 1;
}

function sfmUserIsFolderOwner(array $folder, int $userId): bool
{
    return (int) ($folder['owner_id'] ?? 0) === $userId;
}

function sfmSessionKey(int $folderId): string
{
    return 'sfm_access_' . $folderId;
}

function sfmPasscodeSessionOk(int $folderId, int $userId): bool
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    $slot = $_SESSION[sfmSessionKey($folderId)] ?? null;
    if (!is_array($slot)) {
        return false;
    }
    if ((int) ($slot['user_id'] ?? 0) !== $userId) {
        return false;
    }
    return (int) ($slot['expires'] ?? 0) > time();
}

function sfmGrantPasscodeSession(int $folderId, int $userId): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    $_SESSION[sfmSessionKey($folderId)] = [
        'user_id' => $userId,
        'expires' => time() + SFM_ACCESS_SESSION_TTL,
    ];
}

function sfmVerifyLockKey(int $folderId, int $userId): string
{
    return 'sfm_lock_' . $folderId . '_' . $userId;
}

function sfmVerifyAttemptKey(int $folderId, int $userId): string
{
    return 'sfm_attempts_' . $folderId . '_' . $userId;
}

function sfmIsVerifyLocked(int $folderId, int $userId): bool
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    return (int) ($_SESSION[sfmVerifyLockKey($folderId, $userId)] ?? 0) > time();
}

function sfmRecordFailedVerify(int $folderId, int $userId): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    $key = sfmVerifyAttemptKey($folderId, $userId);
    $attempts = (int) ($_SESSION[$key] ?? 0) + 1;
    $_SESSION[$key] = $attempts;
    if ($attempts >= SFM_VERIFY_MAX_ATTEMPTS) {
        $_SESSION[sfmVerifyLockKey($folderId, $userId)] = time() + SFM_VERIFY_LOCKOUT_SEC;
        $_SESSION[$key] = 0;
    }
}

function sfmClearVerifyAttempts(int $folderId, int $userId): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    unset($_SESSION[sfmVerifyAttemptKey($folderId, $userId)], $_SESSION[sfmVerifyLockKey($folderId, $userId)]);
}

function sfmUserCanDecryptFolder(PDO $db, array $folder, int $userId): bool
{
    if (sfmUserIsFolderOwner($folder, $userId)) {
        return true;
    }
    if (!sfmFolderIsPrivate($folder)) {
        return sfmUserCanAccessFolder($db, (int) $folder['id'], $userId);
    }
    return sfmPasscodeSessionOk((int) $folder['id'], $userId);
}

function sfmRevokeFolderCodes(PDO $db, int $folderId): void
{
    $db->prepare('UPDATE folder_access_codes SET revoked_at = NOW() WHERE folder_id = ? AND revoked_at IS NULL')->execute([$folderId]);
}

/**
 * Issue per-recipient OTP codes. Returns map user_id => plaintext (for owner UI / email only).
 *
 * @param int[] $recipientIds
 * @return array<int, string>
 */
function sfmIssueRecipientCodes(PDO $db, int $folderId, int $ownerId, array $recipientIds): array
{
    sfmEnsureSchema($db);
    $folder = sfmFolderById($db, $folderId);
    if (!$folder || !sfmUserIsFolderOwner($folder, $ownerId) || !sfmFolderIsPrivate($folder)) {
        throw new RuntimeException('Invalid folder for passcode issuance.');
    }

    sfmRevokeFolderCodes($db, $folderId);
    $expiresAt = date('Y-m-d H:i:s', time() + SFM_OTP_EMAIL_TTL);
    $issued = [];
    $ins = $db->prepare(
        'INSERT INTO folder_access_codes (folder_id, user_id, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, NOW())'
    );

    foreach (array_unique(array_map('intval', $recipientIds)) as $uid) {
        if ($uid <= 0 || $uid === $ownerId) {
            continue;
        }
        if (!sfmUserCanAccessFolder($db, $folderId, $uid)) {
            continue;
        }
        $plain = sfmGenerateSixDigitCode();
        $ins->execute([$folderId, $uid, password_hash($plain, PASSWORD_BCRYPT), $expiresAt]);
        $issued[$uid] = $plain;
    }

    if ($issued === []) {
        throw new RuntimeException('No valid recipients for passcode issuance.');
    }

    return $issued;
}

function sfmVerifyRecipientPasscode(PDO $db, int $folderId, int $userId, string $code): bool
{
    sfmEnsureSchema($db);
    $folder = sfmFolderById($db, $folderId);
    if (!$folder || !sfmFolderIsPrivate($folder)) {
        return false;
    }
    if (sfmUserIsFolderOwner($folder, $userId)) {
        return true;
    }
    if (!sfmUserCanAccessFolder($db, $folderId, $userId)) {
        return false;
    }
    if (sfmIsVerifyLocked($folderId, $userId)) {
        return false;
    }
    if (!preg_match('/^\d{6}$/', $code)) {
        sfmRecordFailedVerify($folderId, $userId);
        return false;
    }

    $stmt = $db->prepare(
        'SELECT * FROM folder_access_codes
         WHERE folder_id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > NOW()
         ORDER BY id DESC'
    );
    $stmt->execute([$folderId, $userId]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
    foreach ($rows as $row) {
        if (password_verify($code, (string) ($row['code_hash'] ?? ''))) {
            sfmClearVerifyAttempts($folderId, $userId);
            sfmGrantPasscodeSession($folderId, $userId);
            sfmLogActivity($db, $userId, null, $folderId, 'Passcode verified', 'Success');
            return true;
        }
    }

    sfmRecordFailedVerify($folderId, $userId);
    sfmLogActivity($db, $userId, null, $folderId, 'Failed passcode attempt', 'Blocked');
    sfmSecurityEvent($db, $userId, 'Failed OTP Verification', 'High', 'Invalid passcode for folder #' . $folderId, 'Access Blocked');
    return false;
}

function sfmRegisterSecureFolder(
    PDO $db,
    int $ownerId,
    string $folderName,
    string $storagePath,
    string $sharingType,
    array $staffIds
): int {
    sfmEnsureSchema($db);
    $sharingType = $sharingType === 'private' ? 'private' : 'public';
    $encrypted = $sharingType === 'private' ? 1 : 0;
    $storagePath = strtolower(trim(str_replace('\\', '/', $storagePath), '/'));

    $stmt = $db->prepare(
        'INSERT INTO folders (folder_name, description, owner_id, storage_path, sharing_type, encrypted, created_at)
         VALUES (?, ?, ?, ?, ?, ?, NOW())'
    );
    $stmt->execute([$folderName, '', $ownerId, $storagePath, $sharingType, $encrypted]);
    $folderId = (int) $db->lastInsertId();

    $perm = $db->prepare('INSERT INTO folder_permissions (folder_id, user_id, can_access, created_at) VALUES (?, ?, 1, NOW())');
    foreach (array_unique(array_map('intval', $staffIds)) as $uid) {
        if ($uid > 0 && $uid !== $ownerId) {
            $perm->execute([$folderId, $uid]);
        }
    }

    sfmLogActivity($db, $ownerId, null, $folderId, 'Folder sharing configured (' . $sharingType . ')', 'Success');
    if (function_exists('insertAuditLog')) {
        insertAuditLog($ownerId, 'file-manager', 'Create secure folder', 'Folder "' . $folderName . '" (' . $sharingType . ')');
    }
    return $folderId;
}

function sfmFileById(PDO $db, int $fileId): ?array
{
    $ft = sfmFilesTable();
    $stmt = $db->prepare(
        "SELECT sf.*, f.sharing_type, f.encrypted, f.owner_id, f.storage_path AS folder_storage_path
         FROM `{$ft}` sf INNER JOIN folders f ON f.id = sf.folder_id WHERE sf.id = ? LIMIT 1"
    );
    $stmt->execute([$fileId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? sfmNormalizeFileRow($row) : null;
}

function sfmFilesForFolder(PDO $db, int $folderId): array
{
    $ft = sfmFilesTable();
    $stmt = $db->prepare("SELECT * FROM `{$ft}` WHERE folder_id = ?");
    $stmt->execute([$folderId]);
    $map = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
        $row = sfmNormalizeFileRow($row);
        $disk = strtolower(sfmFileDiskName($row));
        if ($disk !== '') {
            $map[$disk] = $row;
        }
    }
    return $map;
}

function sfmSharedFoldersForUser(PDO $db, int $userId): array
{
    if (!sfmTableExists($db, 'folders')) {
        return [];
    }
    $stmt = $db->prepare(
        "SELECT f.*, u.username AS owner_name
         FROM folders f
         INNER JOIN folder_permissions fp ON fp.folder_id = f.id AND fp.user_id = ? AND fp.can_access = 1
         LEFT JOIN users u ON u.user_id = f.owner_id
         WHERE f.owner_id <> ?
         ORDER BY f.created_at DESC"
    );
    $stmt->execute([$userId, $userId]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
}

function sfmUploadIntoFolder(
    PDO $db,
    array $folder,
    int $userId,
    string $tmpPath,
    string $originalName,
    string $absoluteDir
): int {
    if (!sfmUserCanAccessFolder($db, (int) $folder['id'], $userId)) {
        throw new RuntimeException('Unauthorized.');
    }
    if (sfmIsDangerousExtension($originalName)) {
        sfmSecurityEvent($db, $userId, 'Dangerous File Blocked', 'High', 'Blocked upload: ' . $originalName, 'Upload Blocked');
        throw new RuntimeException('Dangerous file type is not allowed.');
    }

    $raw = file_get_contents($tmpPath);
    if ($raw === false) {
        throw new RuntimeException('Unable to read upload.');
    }

    $hash = hash('sha256', $raw);
    $isPrivate = sfmFolderIsPrivate($folder);
    $safeBase = basename($originalName);
    $diskName = $safeBase;
    $nonce = null;
    $keyEnc = null;
    $encType = 'Public';

    if ($isPrivate) {
        $fileKey = random_bytes(32);
        $nonceStr = '';
        $encrypted = sfmAesEncrypt($raw, $fileKey, $nonceStr);
        $keyEnc = sfmWrapKey($fileKey);
        $nonce = sfmEncodeNonce($nonceStr);
        $diskName = pathinfo($safeBase, PATHINFO_FILENAME) . '.enc';
        $encType = 'AES-256-GCM';
        file_put_contents(rtrim($absoluteDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $diskName, $encrypted);
    } else {
        file_put_contents(rtrim($absoluteDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $diskName, $raw);
    }

    $storageRel = (string) $folder['storage_path'] . '/' . $diskName;
    $ft = sfmFilesTable();
    $insertCols = ['folder_id', 'file_name', 'disk_name', 'storage_relative_path', 'file_hash', 'aes_nonce', 'encryption_key_enc', 'encryption_type', 'file_size', 'uploaded_by', 'integrity_status'];
    $insertVals = [(int) $folder['id'], $safeBase, $diskName, $storageRel, $hash, $nonce, $keyEnc, $encType, strlen($raw), $userId, 'Verified'];
    if (sfmColumnExists($db, $ft, 'encrypted_file_path')) {
        $insertCols[] = 'encrypted_file_path';
        $insertVals[] = $storageRel;
    }
    $ph = implode(', ', array_fill(0, count($insertVals), '?'));
    $db->prepare(
        'INSERT INTO `' . $ft . '` (' . implode(', ', $insertCols) . ', created_at) VALUES (' . $ph . ', NOW())'
    )->execute($insertVals);

    $fileId = (int) $db->lastInsertId();
    sfmLogActivity($db, $userId, $fileId, (int) $folder['id'], 'File upload', 'Success');
    if (function_exists('insertAuditLog')) {
        insertAuditLog($userId, 'file-manager', 'Upload file', 'Uploaded ' . $safeBase . ' to secure folder');
    }
    return $fileId;
}

function sfmFileIsEncrypted(array $file): bool
{
    $type = strtolower(trim((string) ($file['encryption_type'] ?? '')));
    if (str_contains($type, 'aes') || str_contains($type, 'gcm')) {
        return true;
    }
    return str_ends_with(strtolower(sfmFileDiskName($file)), '.enc');
}

function sfmMimeForFilename(string $filename): string
{
    $ext = strtolower((string) pathinfo($filename, PATHINFO_EXTENSION));
    $map = [
        'pdf' => 'application/pdf',
        'doc' => 'application/msword',
        'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'xls' => 'application/vnd.ms-excel',
        'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'png' => 'image/png',
        'jpg' => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'gif' => 'image/gif',
        'webp' => 'image/webp',
        'svg' => 'image/svg+xml',
        'txt' => 'text/plain',
        'csv' => 'text/csv',
        'zip' => 'application/zip',
    ];
    return $map[$ext] ?? 'application/octet-stream';
}

function sfmSafeDownloadFilename(string $filename): string
{
    $name = basename(str_replace(["\0", '"', "\r", "\n"], '', $filename));
    return $name !== '' ? $name : 'download';
}

function sfmDecryptToTempFile(array $file): array
{
    $relPath = sfmFileStorageRelativePath($file);
    if ($relPath === '') {
        throw new RuntimeException('Encrypted file path missing in database.');
    }
    $abs = APP_ROOT . '/assets/uploads/storage/' . str_replace('/', DIRECTORY_SEPARATOR, $relPath);
    if (!is_file($abs)) {
        throw new RuntimeException('Encrypted file missing on disk.');
    }
    $encrypted = file_get_contents($abs);
    if ($encrypted === false) {
        throw new RuntimeException('Unable to read encrypted file.');
    }

    $plain = $encrypted;
    if (sfmFileIsEncrypted($file)) {
        $nonce = sfmDecodeNonce((string) ($file['aes_nonce'] ?? ''));
        $plain = sfmAesDecrypt($encrypted, sfmUnwrapKey((string) ($file['encryption_key_enc'] ?? '')), $nonce);
    }

    $original = strtolower((string) ($file['file_hash'] ?? ''));
    $current = hash('sha256', $plain);
    if ($original !== '' && !hash_equals($original, $current)) {
        throw new RuntimeException('INTEGRITY_MISMATCH');
    }

    $tmp = tempnam(sys_get_temp_dir(), 'sfm_dec_');
    if ($tmp === false) {
        throw new RuntimeException('Unable to create temporary file.');
    }
    if (file_put_contents($tmp, $plain) === false) {
        @unlink($tmp);
        throw new RuntimeException('Unable to write temporary decrypted file.');
    }

    $filename = sfmSafeDownloadFilename((string) ($file['file_name'] ?? 'download'));
    return [
        'path' => $tmp,
        'filename' => $filename,
        'mime' => sfmMimeForFilename($filename),
        'size' => strlen($plain),
    ];
}

function sfmStreamDecryptedFile(PDO $db, array $file, int $userId, bool $inline = false): void
{
    $folderId = (int) ($file['folder_id'] ?? 0);
    $folder = sfmFolderById($db, $folderId);
    if (!$folder || !sfmUserCanDecryptFolder($db, $folder, $userId)) {
        throw new RuntimeException('Access denied.');
    }

    $dec = sfmDecryptToTempFile($file);
    $tmp = $dec['path'];
    $filename = $dec['filename'];
    $mime = $dec['mime'];
    $size = (int) $dec['size'];
    $disposition = $inline ? 'inline' : 'attachment';

    header('Content-Type: ' . $mime);
    header('X-Content-Type-Options: nosniff');
    header(
        'Content-Disposition: ' . $disposition . '; filename="' . str_replace('"', '', $filename) . '"; filename*=UTF-8\'\'' . rawurlencode($filename)
    );
    if ($size > 0) {
        header('Content-Length: ' . $size);
    }
    header('Cache-Control: no-store, no-cache, must-revalidate');

    readfile($tmp);
    @unlink($tmp);

    sfmLogActivity($db, $userId, (int) ($file['id'] ?? 0), $folderId, $inline ? 'File preview (decrypted)' : 'File download (decrypted)', 'Success');
    if (function_exists('insertAuditLog')) {
        insertAuditLog($userId, 'file-manager', $inline ? 'Preview file' : 'Download file', ($inline ? 'Previewed ' : 'Downloaded ') . $filename);
    }
}

function sfmEnrichEntries(array $entries, array $secureByDisk, bool $folderIsPrivate): array
{
    $out = [];
    foreach ($entries as $entry) {
        if (!empty($entry['is_dir'])) {
            $out[] = $entry;
            continue;
        }
        $disk = strtolower((string) $entry['name']);
        if (!isset($secureByDisk[$disk])) {
            if ($folderIsPrivate && str_ends_with($disk, '.enc')) {
                continue;
            }
            $out[] = $entry;
            continue;
        }
        $meta = $secureByDisk[$disk];
        $entry['disk_name'] = sfmFileDiskName($meta);
        $entry['name'] = (string) $meta['file_name'];
        $entry['secure_file_id'] = (int) $meta['id'];
        $entry['encryption_type'] = (string) $meta['encryption_type'];
        $entry['is_secure'] = sfmFileIsEncrypted($meta);
        $entry['is_locked'] = $entry['is_secure'];
        $entry['extension'] = strtolower((string) pathinfo((string) $meta['file_name'], PATHINFO_EXTENSION));
        $out[] = $entry;
    }
    return $out;
}

function sfmLogActivity(PDO $db, ?int $userId, ?int $fileId, ?int $folderId, string $action, string $status = 'Success'): void
{
    if (!sfmTableExists($db, 'file_activity_logs')) {
        return;
    }
    try {
        $db->prepare(
            'INSERT INTO file_activity_logs (user_id, file_id, folder_id, action, status, ip_address, created_at)
             VALUES (?, ?, ?, ?, ?, ?, NOW())'
        )->execute([$userId, $fileId, $folderId, $action, $status, securityMonitorClientIp()]);
    } catch (Throwable $e) {
        error_log('sfmLogActivity: ' . $e->getMessage());
    }
}

function sfmSecurityEvent(PDO $db, ?int $userId, string $eventType, string $severity, string $description, string $actionTaken = 'Logged for Review'): void
{
    securityMonitorLogEvent($db, $userId, 'File Manager', $eventType, $severity, $description, $actionTaken, 'Open', securityMonitorClientIp());
}

function sfmMarkCodesSent(PDO $db, int $folderId, array $userIds): void
{
    if ($userIds === []) {
        return;
    }
    $placeholders = implode(',', array_fill(0, count($userIds), '?'));
    $params = array_merge([$folderId], array_map('intval', $userIds));
    $db->prepare(
        "UPDATE folder_access_codes SET sent_at = NOW()
         WHERE folder_id = ? AND user_id IN ({$placeholders}) AND revoked_at IS NULL"
    )->execute($params);
}

function sfmGetUserEmail(PDO $db, int $userId): ?array
{
    $stmt = $db->prepare('SELECT user_id, username, email FROM users WHERE user_id = ? LIMIT 1');
    $stmt->execute([$userId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}
