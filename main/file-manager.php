<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

function fmNormalizeRelativePath(string $raw): string
{
    $path = str_replace('\\', '/', trim($raw));
    $path = trim($path, '/');
    if ($path === '') {
        return '';
    }

    $parts = explode('/', $path);
    $safe = [];
    foreach ($parts as $part) {
        if ($part === '' || $part === '.' || $part === '..') {
            continue;
        }
        $safe[] = $part;
    }
    return implode('/', $safe);
}

function fmAbsolutePath(string $baseStoragePath, string $relativePath): string
{
    $safeRelative = fmNormalizeRelativePath($relativePath);
    return rtrim($baseStoragePath, DIRECTORY_SEPARATOR) . ($safeRelative !== '' ? DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $safeRelative) : '');
}

function fmIsInsideBase(string $baseStoragePath, string $absolutePath): bool
{
    $base = rtrim(str_replace('\\', '/', realpath($baseStoragePath) ?: $baseStoragePath), '/');
    $target = str_replace('\\', '/', $absolutePath);
    return strpos($target, $base) === 0;
}

function fmDeleteRecursive(string $absolutePath): bool
{
    if (is_file($absolutePath) || is_link($absolutePath)) {
        return @unlink($absolutePath);
    }
    if (!is_dir($absolutePath)) {
        return false;
    }
    $items = scandir($absolutePath);
    if ($items === false) {
        return false;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $child = $absolutePath . DIRECTORY_SEPARATOR . $item;
        if (!fmDeleteRecursive($child)) {
            return false;
        }
    }
    return @rmdir($absolutePath);
}

function fmAllowedUploadExtensions(): array
{
    return [
        'txt', 'csv',
        'xls', 'xlsx',
        'doc', 'docx',
        'pdf',
        'zip',
        'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'tif', 'tiff',
    ];
}

function fmIsUploadExtensionAllowed(string $filename): bool
{
    $ext = strtolower((string) pathinfo($filename, PATHINFO_EXTENSION));
    return $ext !== '' && in_array($ext, fmAllowedUploadExtensions(), true);
}

function fmIsUploadMimeAllowed(string $filename, string $mime): bool
{
    $ext = strtolower((string) pathinfo($filename, PATHINFO_EXTENSION));
    $m = strtolower(trim($mime));
    if ($ext === '' || $m === '') {
        return false;
    }

    if (in_array($ext, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'tif', 'tiff'], true)) {
        return str_starts_with($m, 'image/') || in_array($m, ['text/xml', 'application/xml'], true);
    }

    if (in_array($ext, ['txt', 'csv'], true)) {
        return str_starts_with($m, 'text/') || in_array($m, ['application/csv', 'application/octet-stream'], true);
    }

    if ($ext === 'pdf') {
        return $m === 'application/pdf';
    }

    if ($ext === 'zip') {
        return in_array($m, ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'], true);
    }

    if (in_array($ext, ['doc', 'docx', 'xls', 'xlsx'], true)) {
        return in_array($m, [
            'application/msword',
            'application/vnd.ms-word',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'application/vnd.ms-excel',
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            'application/vnd.ms-office',
            'application/zip',
            'application/octet-stream',
        ], true);
    }

    return false;
}

function fmScanWithClamAv(string $filePath, string &$reason): ?bool
{
    if (!function_exists('exec')) {
        return null;
    }

    $candidates = [
        'clamscan',
        'C:\\Program Files\\ClamAV\\clamscan.exe',
        'C:\\Program Files\\ClamAV\\clamdscan.exe',
    ];

    foreach ($candidates as $binary) {
        $binaryCmd = $binary;
        if (str_contains($binaryCmd, ' ')) {
            $binaryCmd = '"' . str_replace('"', '\"', $binaryCmd) . '"';
        }
        $fileArg = '"' . str_replace('"', '\"', $filePath) . '"';
        $cmd = $binaryCmd . ' --no-summary --infected ' . $fileArg . ' 2>&1';
        $output = [];
        $exitCode = 0;
        @exec($cmd, $output, $exitCode);
        $joined = trim((string) implode("\n", $output));
        $joinedLc = strtolower($joined);

        if ($exitCode === 9009 || str_contains(strtolower($joined), 'not recognized')) {
            continue;
        }

        if ($exitCode === 0) {
            return true;
        }
        if ($exitCode === 1) {
            // Only block when ClamAV explicitly marks file as infected.
            if (str_contains($joinedLc, ' found') || str_contains($joinedLc, 'found')) {
                $reason = 'Threat detected by ClamAV.';
                return false;
            }
            // Some Windows/runtime errors can still return exit code 1.
            continue;
        }
        if ($exitCode === 2) {
            continue;
        }

        if ($joinedLc !== '' && (str_contains($joinedLc, 'can\'t open') || str_contains($joinedLc, 'no such file'))) {
            continue;
        }
    }

    return null;
}

function fmHeuristicThreatScan(string $tmpPath, string $filename, string $mime, string &$reason): bool
{
    $ext = strtolower((string) pathinfo($filename, PATHINFO_EXTENSION));

    if (in_array($ext, ['txt', 'csv', 'svg'], true) || str_starts_with(strtolower($mime), 'text/')) {
        $chunk = @file_get_contents($tmpPath, false, null, 0, 1024 * 1024);
        if (is_string($chunk) && $chunk !== '') {
            $lc = strtolower($chunk);
            $patterns = [
                '<?php', 'eval(base64_decode', 'powershell -enc', 'wscript.shell', 'cmd.exe /c',
                'mshta', 'readme_decrypt', 'decrypt instructions', 'ransom', '.onion',
            ];
            foreach ($patterns as $p) {
                if (str_contains($lc, $p)) {
                    $reason = 'Suspicious malware/ransomware signature found.';
                    return false;
                }
            }
        }
    }

    if (class_exists('ZipArchive') && in_array($ext, ['zip', 'docx', 'xlsx'], true)) {
        $zip = new ZipArchive();
        if ($zip->open($tmpPath) === true) {
            $dangerExt = ['exe', 'dll', 'js', 'jse', 'vbs', 'vbe', 'bat', 'cmd', 'ps1', 'scr', 'com', 'msi', 'jar'];
            $ransomHints = ['readme_decrypt', 'decrypt', 'ransom', 'recover-files', 'how_to_restore'];
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $entry = (string) $zip->getNameIndex($i);
                if ($entry === '') {
                    continue;
                }
                $entryLc = strtolower($entry);
                $entryExt = strtolower((string) pathinfo($entryLc, PATHINFO_EXTENSION));
                if ($entryExt !== '' && in_array($entryExt, $dangerExt, true)) {
                    $zip->close();
                    $reason = 'Archive contains potentially dangerous executable/script files.';
                    return false;
                }
                foreach ($ransomHints as $hint) {
                    if (str_contains($entryLc, $hint)) {
                        $zip->close();
                        $reason = 'Archive contains suspicious ransomware-related file names.';
                        return false;
                    }
                }
            }
            $zip->close();
        }
    }

    return true;
}

function fmReadableSize(int $bytes): string
{
    if ($bytes < 1024) {
        return $bytes . ' B';
    }
    $units = ['KB', 'MB', 'GB', 'TB'];
    $size = (float) $bytes;
    $unitIndex = -1;
    while ($size >= 1024 && $unitIndex < count($units) - 1) {
        $size /= 1024;
        $unitIndex++;
    }
    return number_format($size, $size >= 10 ? 1 : 2) . ' ' . $units[$unitIndex];
}

function fmFolderIconName(string $folderName): string
{
    $colors = ['blue', 'red', 'green', 'yellow', 'orange', 'purple', 'lime', 'gray'];
    $hash = crc32(strtolower(trim($folderName)));
    $index = (int) ($hash % count($colors));
    return $colors[$index];
}

function fmSanitizeFolderIcon(string $icon): string
{
    $clean = strtolower((string) preg_replace('/[^a-zA-Z0-9_-]/', '', trim($icon)));
    return $clean !== '' ? $clean : 'blue';
}

function fmDefaultFolderColors(): array
{
    return ['blue', 'red', 'green', 'yellow', 'orange', 'purple', 'lime', 'gray'];
}

function fmBuildFolderIconCatalog(string $iconDir): array
{
    $catalog = [];
    if (!is_dir($iconDir)) {
        return $catalog;
    }
    $items = scandir($iconDir);
    if (!is_array($items)) {
        return $catalog;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $full = rtrim($iconDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $item;
        if (!is_file($full)) {
            continue;
        }
        $ext = strtolower((string) pathinfo($item, PATHINFO_EXTENSION));
        if (!in_array($ext, ['png', 'svg', 'webp'], true)) {
            continue;
        }
        $base = strtolower((string) pathinfo($item, PATHINFO_FILENAME));
        if (preg_match('/^macos-folder-([a-z]+)128x128@2x$/', $base, $m)) {
            $key = fmSanitizeFolderIcon((string) ($m[1] ?? ''));
        } else {
            $key = fmSanitizeFolderIcon($base);
        }
        if ($key === '') {
            continue;
        }
        $catalog[$key] = $item;
    }
    return $catalog;
}

function fmResolveFolderIconUrl(string $iconKey, string $fallbackFolderName, array $catalog): string
{
    $key = fmSanitizeFolderIcon($iconKey);
    $app = rtrim(APP_URL, '/');
    if (isset($catalog[$key])) {
        return $app . '/assets/icons/folder/' . rawurlencode($catalog[$key]);
    }

    $fallbackColor = fmFolderIconName($fallbackFolderName);
    $fallbackFile = 'macos-folder-' . $fallbackColor . '128x128@2x.svg';
    return $app . '/assets/icons/folder/' . rawurlencode($fallbackFile);
}

function fmFolderIconMapPath(string $storageRoot): string
{
    return rtrim($storageRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.folder-icons.json';
}

function fmLoadFolderIconMap(string $storageRoot): array
{
    $file = fmFolderIconMapPath($storageRoot);
    if (!is_file($file)) {
        return [];
    }
    $raw = @file_get_contents($file);
    if (!is_string($raw) || trim($raw) === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        return [];
    }
    $result = [];
    foreach ($decoded as $relative => $iconKey) {
        $safeRelative = fmNormalizeRelativePath((string) $relative);
        if ($safeRelative === '') {
            continue;
        }
        $result[$safeRelative] = fmSanitizeFolderIcon((string) $iconKey);
    }
    return $result;
}

function fmSaveFolderIconMap(string $storageRoot, array $map): bool
{
    $normalized = [];
    foreach ($map as $relative => $iconKey) {
        $safeRelative = fmNormalizeRelativePath((string) $relative);
        if ($safeRelative === '') {
            continue;
        }
        $normalized[$safeRelative] = fmSanitizeFolderIcon((string) $iconKey);
    }
    ksort($normalized, SORT_NATURAL | SORT_FLAG_CASE);
    $encoded = json_encode($normalized, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    if (!is_string($encoded)) {
        return false;
    }
    return @file_put_contents(fmFolderIconMapPath($storageRoot), $encoded) !== false;
}

function fmDeleteFolderIconSubtree(array &$map, string $baseRelative): void
{
    $base = fmNormalizeRelativePath($baseRelative);
    if ($base === '') {
        return;
    }
    foreach (array_keys($map) as $key) {
        if ($key === $base || str_starts_with($key, $base . '/')) {
            unset($map[$key]);
        }
    }
}

function fmMoveFolderIconSubtree(array &$map, string $oldRelative, string $newRelative): void
{
    $old = fmNormalizeRelativePath($oldRelative);
    $new = fmNormalizeRelativePath($newRelative);
    if ($old === '' || $new === '') {
        return;
    }
    $updates = [];
    foreach ($map as $key => $iconKey) {
        if ($key === $old || str_starts_with($key, $old . '/')) {
            $suffix = (string) substr($key, strlen($old));
            $suffix = ltrim($suffix, '/');
            $target = $new . ($suffix !== '' ? '/' . $suffix : '');
            $updates[$target] = fmSanitizeFolderIcon((string) $iconKey);
            unset($map[$key]);
        }
    }
    foreach ($updates as $target => $iconKey) {
        $map[$target] = $iconKey;
    }
}

function fmWriteAudit(string $action, string $description): void
{
    $userId = (int) ($_SESSION['user_id'] ?? 0);
    if ($userId <= 0 || trim($action) === '') {
        return;
    }
    try {
        insertAuditLog($userId, 'file-manager', $action, $description);
    } catch (Throwable $e) {
        // Never block file-manager flow on logging failure.
    }
}

function fmGetDb(): ?PDO
{
    static $db = null;
    static $ready = false;
    if ($ready) {
        return $db;
    }
    $ready = true;
    try {
        $db = Database::getInstance()->getConnection();
    } catch (Throwable $e) {
        $db = null;
    }
    return $db;
}

function fmGetTableColumns(PDO $db, string $table): array
{
    static $cache = [];
    $key = strtolower($table);
    if (isset($cache[$key])) {
        return $cache[$key];
    }
    $stmt = $db->prepare(
        "SELECT COLUMN_NAME
         FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table_name"
    );
    $stmt->execute([':table_name' => $table]);
    $rows = $stmt->fetchAll(PDO::FETCH_COLUMN);
    $cols = [];
    foreach ($rows as $name) {
        $cols[strtolower((string) $name)] = true;
    }
    $cache[$key] = $cols;
    return $cols;
}

function fmHasColumn(PDO $db, string $table, string $column): bool
{
    $cols = fmGetTableColumns($db, $table);
    return isset($cols[strtolower($column)]);
}

function fmCurrentUserCanShare(PDO $db, int $userId): bool
{
    if ($userId <= 0) {
        return false;
    }
    try {
        $stmt = $db->prepare(
            "SELECT u.user_id
             FROM users u
             WHERE u.user_id = :user_id
             LIMIT 1"
        );
        $stmt->execute([':user_id' => $userId]);
        return (bool) $stmt->fetchColumn();
    } catch (Throwable $e) {
        return isset($_SESSION['user_id']) && (int) $_SESSION['user_id'] > 0;
    }
}

function fmGetShareUsers(PDO $db, int $currentUserId): array
{
    try {
        $stmt = $db->prepare(
            "SELECT u.user_id, u.username, u.email, u.profile_pic
             FROM users u
             LEFT JOIN roles r ON r.role_id = u.role_id
             WHERE u.user_id <> :current_user_id
               AND u.role_id <> 1
               AND LOWER(COALESCE(u.status, 'active')) = 'active'
             ORDER BY u.username ASC"
        );
        $stmt->execute([':current_user_id' => $currentUserId]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        if (!is_array($rows)) {
            return [];
        }
        foreach ($rows as &$row) {
            $row['profile_pic_url'] = fmResolveUserProfilePicUrl((string) ($row['profile_pic'] ?? ''));
        }
        unset($row);
        return $rows;
    } catch (Throwable $e) {
        try {
            // Fallback for schemas without profile_pic.
            $stmt = $db->prepare(
                "SELECT u.user_id, u.username, u.email
                 FROM users u
                 LEFT JOIN roles r ON r.role_id = u.role_id
                 WHERE u.user_id <> :current_user_id
                   AND u.role_id <> 1
                   AND LOWER(COALESCE(u.status, 'active')) = 'active'
                 ORDER BY u.username ASC"
            );
            $stmt->execute([':current_user_id' => $currentUserId]);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            if (!is_array($rows)) {
                return [];
            }
            foreach ($rows as &$row) {
                $row['profile_pic_url'] = '';
            }
            unset($row);
            return $rows;
        } catch (Throwable $ignored) {
            return [];
        }
    }
}

function fmGetShareUsersRaw(PDO $db, int $currentUserId): array
{
    try {
        $stmt = $db->prepare(
            "SELECT u.user_id, u.username, u.email
             FROM users u
             WHERE u.user_id <> :uid
               AND u.role_id <> 1
               AND LOWER(COALESCE(u.status, 'active')) = 'active'
             ORDER BY u.username ASC"
        );
        $stmt->execute([':uid' => $currentUserId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
    } catch (Throwable $e) {
        return [];
    }
}

function fmResolveUserProfilePicUrl(string $rawProfilePic): string
{
    $raw = trim($rawProfilePic);
    if ($raw === '') {
        return '';
    }
    $appUrl = rtrim(APP_URL, '/');
    if (preg_match('/^https?:\/\//i', $raw)) {
        return $raw;
    }
    if (preg_match('/^\/?assets\//i', $raw)) {
        return $appUrl . '/' . ltrim($raw, '/');
    }
    return $appUrl . '/assets/uploads/storage/profile-user/' . rawurlencode($raw);
}

function fmReceiverIsAllowed(PDO $db, int $receiverId): bool
{
    if ($receiverId <= 0) {
        return false;
    }
    try {
        $stmt = $db->prepare(
            "SELECT u.user_id
             FROM users u
             LEFT JOIN roles r ON r.role_id = u.role_id
             WHERE u.user_id = :receiver_id
               AND u.role_id <> 1
               AND LOWER(COALESCE(u.status, 'active')) = 'active'
             LIMIT 1"
        );
        $stmt->execute([':receiver_id' => $receiverId]);
        return (bool) $stmt->fetchColumn();
    } catch (Throwable $e) {
        return false;
    }
}

function fmBuildUserStorageSlug(string $username, int $userId): string
{
    $slug = strtolower((string) preg_replace('/[^a-zA-Z0-9_-]/', '_', trim($username)));
    $slug = trim($slug, '_-');
    if ($slug === '') {
        $slug = 'user_' . $userId;
    }
    return $slug;
}

function fmGetUserById(PDO $db, int $userId): ?array
{
    if ($userId <= 0) {
        return null;
    }
    try {
        $stmt = $db->prepare('SELECT user_id, username, email FROM users WHERE user_id = :user_id LIMIT 1');
        $stmt->execute([':user_id' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    } catch (Throwable $e) {
        return null;
    }
}

function fmResolveUniqueFilePath(string $dir, string $fileName): string
{
    $safeName = basename($fileName);
    $base = (string) pathinfo($safeName, PATHINFO_FILENAME);
    $ext = (string) pathinfo($safeName, PATHINFO_EXTENSION);
    $candidate = rtrim($dir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $safeName;
    if (!file_exists($candidate)) {
        return $candidate;
    }
    $counter = 1;
    while ($counter <= 9999) {
        $nextName = $base . ' (' . $counter . ')' . ($ext !== '' ? '.' . $ext : '');
        $candidate = rtrim($dir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $nextName;
        if (!file_exists($candidate)) {
            return $candidate;
        }
        $counter++;
    }
    return rtrim($dir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . uniqid($base . '_', true) . ($ext !== '' ? '.' . $ext : '');
}

function fmDetectMimeType(string $absolutePath): string
{
    if (!function_exists('finfo_open')) {
        return '';
    }
    $finfo = @finfo_open(FILEINFO_MIME_TYPE);
    if (!$finfo) {
        return '';
    }
    $mime = (string) (@finfo_file($finfo, $absolutePath) ?: '');
    @finfo_close($finfo);
    return $mime;
}

function fmSha256(string $absolutePath): string
{
    $h = @hash_file('sha256', $absolutePath);
    return is_string($h) ? strtolower($h) : '';
}

function fmRegisterFileRecord(PDO $db, string $fileName, string $relativeFilePath, int $fileSize, int $uploadedBy, string $scanStatus = 'clean', string $scanReason = ''): int
{
    $columns = fmGetTableColumns($db, 'files');
    if ($columns === []) {
        throw new RuntimeException('files table is not available.');
    }

    $absolute = APP_ROOT . '/assets/uploads/storage/' . str_replace('/', DIRECTORY_SEPARATOR, $relativeFilePath);
    $mime = fmDetectMimeType($absolute);
    $sha = fmSha256($absolute);

    $insertMap = [];
    if (isset($columns['file_name'])) $insertMap['file_name'] = $fileName;
    if (isset($columns['file_path'])) $insertMap['file_path'] = $relativeFilePath;
    if (isset($columns['file_size'])) $insertMap['file_size'] = $fileSize;
    if (isset($columns['uploaded_by'])) $insertMap['uploaded_by'] = $uploadedBy;
    if (isset($columns['mime_type'])) $insertMap['mime_type'] = $mime !== '' ? $mime : null;
    if (isset($columns['file_hash_sha256'])) $insertMap['file_hash_sha256'] = $sha !== '' ? $sha : null;
    if (isset($columns['storage_zone'])) $insertMap['storage_zone'] = 'shared';
    if (isset($columns['scan_status'])) $insertMap['scan_status'] = $scanStatus;
    if (isset($columns['scan_reason'])) $insertMap['scan_reason'] = $scanReason !== '' ? $scanReason : null;
    if (isset($columns['scan_engine'])) $insertMap['scan_engine'] = 'clamav+heuristic';
    if (isset($columns['scan_signature_version'])) $insertMap['scan_signature_version'] = null;
    if (isset($columns['scanned_at'])) $insertMap['scanned_at'] = date('Y-m-d H:i:s');
    if (isset($columns['is_deleted'])) $insertMap['is_deleted'] = 0;

    if ($insertMap === []) {
        throw new RuntimeException('No compatible columns found in files table.');
    }

    $fields = array_keys($insertMap);
    $placeholders = array_map(static fn(string $f): string => ':' . $f, $fields);
    $sql = 'INSERT INTO files (' . implode(', ', $fields) . ') VALUES (' . implode(', ', $placeholders) . ')';
    $stmt = $db->prepare($sql);
    $params = [];
    foreach ($insertMap as $k => $v) {
        $params[':' . $k] = $v;
    }
    $stmt->execute($params);
    return (int) $db->lastInsertId();
}

function fmInsertFileShare(PDO $db, int $fileId, int $senderId, int $receiverId, string $status, string $scanStatus, string $scanReason = ''): int
{
    $columns = fmGetTableColumns($db, 'file_shares');
    if ($columns === []) {
        throw new RuntimeException('file_shares table is not available.');
    }

    $insertMap = [];
    if (isset($columns['file_id'])) $insertMap['file_id'] = $fileId;
    if (isset($columns['sender_id'])) $insertMap['sender_id'] = $senderId;
    if (isset($columns['receiver_id'])) $insertMap['receiver_id'] = $receiverId;
    if (isset($columns['status'])) $insertMap['status'] = $status;
    if (isset($columns['scan_status'])) $insertMap['scan_status'] = $scanStatus;
    if (isset($columns['scan_reason'])) $insertMap['scan_reason'] = $scanReason !== '' ? $scanReason : null;

    if ($insertMap === []) {
        throw new RuntimeException('No compatible columns found in file_shares table.');
    }

    $fields = array_keys($insertMap);
    $placeholders = array_map(static fn(string $f): string => ':' . $f, $fields);
    $sql = 'INSERT INTO file_shares (' . implode(', ', $fields) . ') VALUES (' . implode(', ', $placeholders) . ')';
    $stmt = $db->prepare($sql);
    $params = [];
    foreach ($insertMap as $k => $v) {
        $params[':' . $k] = $v;
    }
    $stmt->execute($params);
    return (int) $db->lastInsertId();
}

function fmInsertFileAccessLog(PDO $db, int $fileId, int $userId, string $action, string $result = 'success', string $details = '', ?int $shareId = null): void
{
    $columns = fmGetTableColumns($db, 'file_access_logs');
    if ($columns === []) {
        return;
    }

    $insertMap = [];
    if (isset($columns['share_id'])) $insertMap['share_id'] = $shareId;
    if (isset($columns['file_id'])) $insertMap['file_id'] = $fileId;
    if (isset($columns['user_id'])) $insertMap['user_id'] = $userId;
    if (isset($columns['action'])) $insertMap['action'] = $action;
    if (isset($columns['result'])) $insertMap['result'] = $result;
    if (isset($columns['ip_address'])) {
        if (!function_exists('getClientIpAddress')) {
            require_once __DIR__ . '/../php/includes/functions.php';
        }
        $insertMap['ip_address'] = getClientIpAddress();
    }
    if (isset($columns['user_agent'])) $insertMap['user_agent'] = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
    if (isset($columns['session_ref'])) $insertMap['session_ref'] = session_id() !== '' ? session_id() : null;
    if (isset($columns['details'])) $insertMap['details'] = $details !== '' ? $details : null;
    if ($insertMap === []) {
        return;
    }

    $fields = array_keys($insertMap);
    $placeholders = array_map(static fn(string $f): string => ':' . $f, $fields);
    $sql = 'INSERT INTO file_access_logs (' . implode(', ', $fields) . ') VALUES (' . implode(', ', $placeholders) . ')';
    $stmt = $db->prepare($sql);
    $params = [];
    foreach ($insertMap as $k => $v) {
        $params[':' . $k] = $v;
    }
    $stmt->execute($params);
}

// ─────────────────────────────────────────────────────────────────────────────
// AES-256-GCM Helpers
// ─────────────────────────────────────────────────────────────────────────────

function fmAesEncrypt(string $plaintext, string $aesKeyHex): string
{
    $key = hex2bin($aesKeyHex);
    $iv  = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) {
        throw new RuntimeException('AES-256-GCM encryption failed.');
    }
    // Binary format: [12 bytes IV][16 bytes GCM tag][ciphertext]
    return $iv . $tag . $ciphertext;
}

function fmAesDecrypt(string $data, string $aesKeyHex): string|false
{
    if (strlen($data) < 28) {
        return false;
    }
    $iv         = substr($data, 0, 12);
    $tag        = substr($data, 12, 16);
    $ciphertext = substr($data, 28);
    $key        = hex2bin($aesKeyHex);
    return openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function fmGenerateAesKey(): string
{
    return bin2hex(random_bytes(32));
}

function fmGeneratePasscode(): string
{
    return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

// ─────────────────────────────────────────────────────────────────────────────
// Folder Share DB Helpers
// ─────────────────────────────────────────────────────────────────────────────

function fmCreateFolderShare(PDO $db, int $ownerId, string $ownerPath, string $folderName, string $shareType, array $receiverIds): int
{
    $aesKeyHex = ($shareType === 'private') ? fmGenerateAesKey() : null;
    $stmt = $db->prepare(
        "INSERT INTO folder_shares (folder_name, owner_path, owner_id, share_type, aes_key_hex, is_active)
         VALUES (:folder_name, :owner_path, :owner_id, :share_type, :aes_key_hex, 1)"
    );
    $stmt->execute([
        ':folder_name' => $folderName,
        ':owner_path'  => $ownerPath,
        ':owner_id'    => $ownerId,
        ':share_type'  => $shareType,
        ':aes_key_hex' => $aesKeyHex,
    ]);
    $shareId = (int) $db->lastInsertId();
    $ins = $db->prepare('INSERT IGNORE INTO folder_share_members (share_id, receiver_id) VALUES (:sid, :rid)');
    foreach ($receiverIds as $rid) {
        $rid = (int) $rid;
        if ($rid > 0 && $rid !== $ownerId) {
            $ins->execute([':sid' => $shareId, ':rid' => $rid]);
        }
    }
    return $shareId;
}

function fmRefreshFolderPasscode(PDO $db, int $shareId): string
{
    $passcode = fmGeneratePasscode();
    $hash     = password_hash($passcode, PASSWORD_BCRYPT);
    $expires  = date('Y-m-d H:i:s', time() + 600);
    $db->prepare(
        "UPDATE folder_shares
         SET passcode_hash = :hash, passcode_expires_at = :exp, passcode_attempts = 0, email_sent_at = NULL
         WHERE share_id = :sid AND share_type = 'private'"
    )->execute([':hash' => $hash, ':exp' => $expires, ':sid' => $shareId]);
    return $passcode;
}

function fmVerifyFolderPasscode(PDO $db, int $shareId, string $passcode, int $maxAttempts = 5): bool
{
    $stmt = $db->prepare(
        "SELECT passcode_hash, passcode_expires_at, passcode_attempts
         FROM folder_shares
         WHERE share_id = :sid AND is_active = 1 AND share_type = 'private'"
    );
    $stmt->execute([':sid' => $shareId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row)) {
        return false;
    }
    if ((int) $row['passcode_attempts'] >= $maxAttempts) {
        return false;
    }
    if ($row['passcode_expires_at'] === null || strtotime((string) $row['passcode_expires_at']) < time()) {
        return false;
    }
    if (!password_verify($passcode, (string) $row['passcode_hash'])) {
        $db->prepare('UPDATE folder_shares SET passcode_attempts = passcode_attempts + 1 WHERE share_id = :sid')
           ->execute([':sid' => $shareId]);
        return false;
    }
    return true;
}

function fmIsFolderShareMember(PDO $db, int $shareId, int $userId): bool
{
    $stmt = $db->prepare('SELECT 1 FROM folder_share_members WHERE share_id = :sid AND receiver_id = :uid LIMIT 1');
    $stmt->execute([':sid' => $shareId, ':uid' => $userId]);
    return (bool) $stmt->fetchColumn();
}

function fmGetFolderShareById(PDO $db, int $shareId): ?array
{
    $stmt = $db->prepare('SELECT * FROM folder_shares WHERE share_id = :sid AND is_active = 1 LIMIT 1');
    $stmt->execute([':sid' => $shareId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

function fmGetFolderShareByOwnerPath(PDO $db, string $ownerPath): ?array
{
    $stmt = $db->prepare('SELECT * FROM folder_shares WHERE owner_path = :path AND is_active = 1 LIMIT 1');
    $stmt->execute([':path' => $ownerPath]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/**
 * Active folder shares owned by the user, keyed by lowercase owner_path.
 *
 * @return array<string, array{share_id: int, share_type: string}>
 */
function fmGetOwnerFolderSharesMap(PDO $db, int $ownerId): array
{
    if ($ownerId <= 0) {
        return [];
    }
    $stmt = $db->prepare(
        'SELECT share_id, owner_path, share_type
         FROM folder_shares
         WHERE owner_id = :owner_id AND is_active = 1'
    );
    $stmt->execute([':owner_id' => $ownerId]);
    $map = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $key = strtolower(trim((string) ($row['owner_path'] ?? '')));
        if ($key === '') {
            continue;
        }
        $map[$key] = [
            'share_id' => (int) ($row['share_id'] ?? 0),
            'share_type' => (string) ($row['share_type'] ?? 'public'),
        ];
    }
    return $map;
}

function fmFolderShareBadgeOverlay(string $shareType): string
{
    if ($shareType === 'private') {
        return '<span class="fm-folder-share-badge fm-folder-share-badge--private" title="Private shared folder (encrypted)">'
            . '<svg class="w-3 h-3 text-white" fill="currentColor" viewBox="0 0 20 20" aria-hidden="true">'
            . '<path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/>'
            . '</svg></span>';
    }
    if ($shareType === 'public') {
        return '<span class="fm-folder-share-badge fm-folder-share-badge--public" title="Public shared folder">'
            . '<svg class="w-3 h-3 text-white" fill="currentColor" viewBox="0 0 20 20" aria-hidden="true">'
            . '<path d="M10 12a2 2 0 100-4 2 2 0 000 4z"/>'
            . '<path fill-rule="evenodd" d="M.458 10C1.732 5.943 5.522 3 10 3s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S1.732 14.057.458 10zM14 10a4 4 0 11-8 0 4 4 0 018 0z" clip-rule="evenodd"/>'
            . '</svg></span>';
    }
    return '';
}

function fmFolderShareLabel(string $shareType): string
{
    return match ($shareType) {
        'private' => 'Private · Shared',
        'public' => 'Public · Shared',
        default => '',
    };
}

function fmGetSharedFoldersForUser(PDO $db, int $userId): array
{
    $stmt = $db->prepare(
        "SELECT fs.share_id, fs.folder_name, fs.owner_path, fs.share_type,
                fs.passcode_expires_at, fs.email_sent_at, fs.created_at,
                u.username AS owner_username
         FROM folder_shares fs
         INNER JOIN folder_share_members fsm ON fsm.share_id = fs.share_id
         INNER JOIN users u ON u.user_id = fs.owner_id
         WHERE fsm.receiver_id = :uid AND fs.is_active = 1
         ORDER BY fs.created_at DESC"
    );
    $stmt->execute([':uid' => $userId]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
}

function fmGetShareMemberInfo(PDO $db, int $shareId): array
{
    $stmt = $db->prepare(
        "SELECT u.user_id, u.username, u.email
         FROM users u
         INNER JOIN folder_share_members fsm ON fsm.receiver_id = u.user_id
         WHERE fsm.share_id = :sid"
    );
    $stmt->execute([':sid' => $shareId]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
}

function fmMarkShareEmailSent(PDO $db, int $shareId): void
{
    $db->prepare('UPDATE folder_shares SET email_sent_at = NOW() WHERE share_id = :sid')
       ->execute([':sid' => $shareId]);
}

// ─────────────────────────────────────────────────────────────────────────────

$pageTitle = 'File Manager';
$rawUsername = trim((string) ($_SESSION['username'] ?? ''));
$userStorageSlug = strtolower((string) preg_replace('/[^a-zA-Z0-9_-]/', '_', $rawUsername));
$userStorageSlug = trim($userStorageSlug, '_-');
if ($userStorageSlug === '') {
    $userStorageSlug = 'user_' . (string) ((int) ($_SESSION['user_id'] ?? 0));
}

$storageRoot = APP_ROOT . '/assets/uploads/storage/' . $userStorageSlug;
$userStorageWebBase = rtrim(APP_URL, '/') . '/assets/uploads/storage/' . rawurlencode($userStorageSlug);
$folderIconDir = APP_ROOT . '/assets/icons/folder';
$defaultFolderIconColors = fmDefaultFolderColors();
$folderIconCatalog = fmBuildFolderIconCatalog($folderIconDir);
$folderIconOptions = [];
foreach ($folderIconCatalog as $iconKey => $iconFilename) {
    $folderIconOptions[] = [
        'key' => $iconKey,
        'url' => rtrim(APP_URL, '/') . '/assets/icons/folder/' . rawurlencode($iconFilename),
        'is_default' => in_array($iconKey, $defaultFolderIconColors, true),
    ];
}
$relativePath = fmNormalizeRelativePath((string) ($_GET['path'] ?? ''));
$flashMessage = '';
$flashType = 'success';
$currentUserId = (int) ($_SESSION['user_id'] ?? 0);
$fileDb = fmGetDb();
$canShareBySession = $currentUserId > 0;
$canShareToUsers = $fileDb instanceof PDO ? fmCurrentUserCanShare($fileDb, $currentUserId) : $canShareBySession;
$shareUsers = ($canShareToUsers && $fileDb instanceof PDO) ? fmGetShareUsers($fileDb, $currentUserId) : [];

if (!is_dir($storageRoot)) {
    @mkdir($storageRoot, 0755, true);
}
$folderIconMap = fmLoadFolderIconMap($storageRoot);

// ─────────────────────────────────────────────────────────────────────────────
// AJAX endpoint — must come before the POST redirect handler
// ─────────────────────────────────────────────────────────────────────────────
if (isset($_GET['fm_ajax'])) {
    ob_start();
    ini_set('display_errors', '0'); // prevent PHP warnings from corrupting JSON
    try {
    header('Content-Type: application/json; charset=utf-8');
    $ajaxAction = trim((string) ($_GET['fm_ajax'] ?? ''));

    if (!($fileDb instanceof PDO) || $currentUserId <= 0) {
        ob_end_clean();
        echo json_encode(['ok' => false, 'error' => 'Service unavailable.']);
        exit;
    }

    // Generate (or refresh) passcode for a private shared folder — owner only
    if ($ajaxAction === 'refresh_passcode') {
        $shareId = (int) ($_POST['share_id'] ?? 0);
        $share   = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || (int) $share['owner_id'] !== $currentUserId || $share['share_type'] !== 'private') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $passcode = fmRefreshFolderPasscode($fileDb, $shareId);
        $_SESSION['fm_pending_pc_' . $shareId] = ['passcode' => $passcode, 'exp' => time() + 610];
        fmWriteAudit('Refresh passcode', 'Refreshed passcode for share_id=' . $shareId);
        ob_end_clean();
        echo json_encode(['ok' => true, 'passcode' => $passcode, 'expires_in' => 600]);
        exit;
    }

    // Send passcode email to all folder share recipients — owner only
    if ($ajaxAction === 'send_passcode_email') {
        $shareId = (int) ($_POST['share_id'] ?? 0);
        $share   = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || (int) $share['owner_id'] !== $currentUserId || $share['share_type'] !== 'private') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $sessionPcKey = 'fm_pending_pc_' . $shareId;
        $pending      = $_SESSION[$sessionPcKey] ?? null;
        if (!is_array($pending) || $pending['exp'] < time()) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Passcode expired. Please generate a new code first.']);
            exit;
        }
        $passcode = (string) $pending['passcode'];
        $members  = fmGetShareMemberInfo($fileDb, $shareId);
        $sender   = fmGetUserById($fileDb, $currentUserId);
        $senderName = (string) ($sender['username'] ?? 'A user');
        if ($members === []) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'No recipients found for this share.']);
            exit;
        }
        require_once __DIR__ . '/../php/includes/folder_share_mail.php';
        fmSendFolderPasscodeEmail($members, $senderName, (string) $share['folder_name'], $passcode);
        fmMarkShareEmailSent($fileDb, $shareId);
        unset($_SESSION[$sessionPcKey]);
        fmWriteAudit('Send passcode email', 'Sent passcode for share_id=' . $shareId . ' to ' . count($members) . ' recipient(s)');
        ob_end_clean();
        echo json_encode(['ok' => true, 'message' => 'Email sent to ' . count($members) . ' recipient(s).']);
        exit;
    }

    // Verify passcode and issue a one-time download token — receiver only
    if ($ajaxAction === 'verify_passcode') {
        $shareId  = (int) ($_POST['share_id'] ?? 0);
        $passcode = trim((string) ($_POST['passcode'] ?? ''));
        $fileName = basename(trim((string) ($_POST['file_name'] ?? '')));
        $inline   = (bool) ($_POST['inline'] ?? false);
        $share    = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || $share['share_type'] !== 'private') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Invalid share.']);
            exit;
        }
        if (!fmIsFolderShareMember($fileDb, $shareId, $currentUserId) && (int) $share['owner_id'] !== $currentUserId) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        if (!fmVerifyFolderPasscode($fileDb, $shareId, $passcode)) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Invalid or expired passcode. Check that the code is correct and has not expired.']);
            exit;
        }
        $token = bin2hex(random_bytes(16));
        $_SESSION['fm_dl_' . $token] = [
            'share_id'  => $shareId,
            'file_name' => $fileName,
            'inline'    => $inline,
            'expires'   => time() + 60,
        ];
        fmWriteAudit('Download (passcode)', 'Verified passcode for share_id=' . $shareId . ' file="' . $fileName . '"');
        ob_end_clean();
        echo json_encode(['ok' => true, 'token' => $token]);
        exit;
    }

    // Issue a one-time download token for PUBLIC shared folders (no passcode needed)
    if ($ajaxAction === 'get_public_token') {
        $shareId  = (int) ($_POST['share_id'] ?? 0);
        $fileName = basename(trim((string) ($_POST['file_name'] ?? '')));
        $inline   = (bool) ($_POST['inline'] ?? false);
        $share    = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || $share['share_type'] !== 'public') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Invalid share.']);
            exit;
        }
        if (!fmIsFolderShareMember($fileDb, $shareId, $currentUserId) && (int) $share['owner_id'] !== $currentUserId) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $token = bin2hex(random_bytes(16));
        $_SESSION['fm_dl_' . $token] = [
            'share_id'  => $shareId,
            'file_name' => $fileName,
            'inline'    => $inline,
            'expires'   => time() + 60,
        ];
        ob_end_clean();
        echo json_encode(['ok' => true, 'token' => $token]);
        exit;
    }

    // Return share info for a folder (owner only) — for the "Shared with" modal
    if ($ajaxAction === 'get_folder_share_info') {
        $ownerPath = trim((string) ($_POST['owner_path'] ?? ''));
        if ($ownerPath === '') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Missing path.']);
            exit;
        }
        $share = fmGetFolderShareByOwnerPath($fileDb, $ownerPath);
        if (!$share) {
            ob_end_clean();
            echo json_encode(['ok' => true, 'share' => null, 'members' => [], 'available_users' => fmGetShareUsersRaw($fileDb, $currentUserId)]);
            exit;
        }
        if ((int) $share['owner_id'] !== $currentUserId) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $members = fmGetShareMemberInfo($fileDb, (int) $share['share_id']);
        ob_end_clean();
        echo json_encode([
            'ok'              => true,
            'share'           => ['share_id' => $share['share_id'], 'share_type' => $share['share_type'], 'folder_name' => $share['folder_name']],
            'members'         => $members,
            'available_users' => fmGetShareUsersRaw($fileDb, $currentUserId),
        ]);
        exit;
    }

    // Add a user to an existing folder share — owner only
    if ($ajaxAction === 'add_folder_share_member') {
        $shareId  = (int) ($_POST['share_id'] ?? 0);
        $addUid   = (int) ($_POST['user_id'] ?? 0);
        $share    = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || (int) $share['owner_id'] !== $currentUserId) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        if ($addUid <= 0 || $addUid === $currentUserId) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Invalid user.']);
            exit;
        }
        $fileDb->prepare('INSERT IGNORE INTO folder_share_members (share_id, receiver_id) VALUES (:sid, :uid)')
               ->execute([':sid' => $shareId, ':uid' => $addUid]);
        fmWriteAudit('Add share member', 'Added user_id=' . $addUid . ' to folder share_id=' . $shareId);
        $members = fmGetShareMemberInfo($fileDb, $shareId);
        ob_end_clean();
        echo json_encode(['ok' => true, 'members' => $members]);
        exit;
    }

    // Remove a user from a folder share — owner only
    if ($ajaxAction === 'remove_folder_share_member') {
        $shareId  = (int) ($_POST['share_id'] ?? 0);
        $removeUid = (int) ($_POST['user_id'] ?? 0);
        $share    = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || (int) $share['owner_id'] !== $currentUserId) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $fileDb->prepare('DELETE FROM folder_share_members WHERE share_id = :sid AND receiver_id = :uid')
               ->execute([':sid' => $shareId, ':uid' => $removeUid]);
        fmWriteAudit('Remove share member', 'Removed user_id=' . $removeUid . ' from folder share_id=' . $shareId);
        $members = fmGetShareMemberInfo($fileDb, $shareId);
        ob_end_clean();
        echo json_encode(['ok' => true, 'members' => $members]);
        exit;
    }

    // Send passcode to all current members — owner only (from Shared with modal)
    if ($ajaxAction === 'send_code_to_members') {
        $shareId = (int) ($_POST['share_id'] ?? 0);
        $share   = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || (int) $share['owner_id'] !== $currentUserId || $share['share_type'] !== 'private') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $members = fmGetShareMemberInfo($fileDb, $shareId);
        if ($members === []) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'No members to send to.']);
            exit;
        }
        $me = fmGetUserById($fileDb, $currentUserId);
        $passcode = fmRefreshFolderPasscode($fileDb, $shareId);
        require_once __DIR__ . '/../php/includes/folder_share_mail.php';
        fmSendFolderPasscodeEmail($members, (string) ($me['username'] ?? 'Owner'), (string) $share['folder_name'], $passcode);
        fmMarkShareEmailSent($fileDb, $shareId);
        fmWriteAudit('Send code to members', 'Sent new passcode for share_id=' . $shareId . ' to ' . count($members) . ' member(s)');
        ob_end_clean();
        echo json_encode(['ok' => true, 'message' => 'Code sent to ' . count($members) . ' member(s).']);
        exit;
    }

    // Receiver requests a fresh passcode emailed to themselves
    if ($ajaxAction === 'request_new_code') {
        $shareId = (int) ($_POST['share_id'] ?? 0);
        $share   = $shareId > 0 ? fmGetFolderShareById($fileDb, $shareId) : null;
        if (!$share || $share['share_type'] !== 'private') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Invalid share.']);
            exit;
        }
        if (!fmIsFolderShareMember($fileDb, $shareId, $currentUserId)) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Access denied.']);
            exit;
        }
        $me = fmGetUserById($fileDb, $currentUserId);
        if (!$me || empty($me['email'])) {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Your account has no email address on file.']);
            exit;
        }
        $owner = fmGetUserById($fileDb, (int) $share['owner_id']);
        $senderName = (string) ($owner['username'] ?? 'The owner');
        $passcode = fmRefreshFolderPasscode($fileDb, $shareId);
        require_once __DIR__ . '/../php/includes/folder_share_mail.php';
        fmSendFolderPasscodeEmail(
            [['username' => $me['username'], 'email' => $me['email']]],
            $senderName,
            (string) $share['folder_name'],
            $passcode
        );
        fmWriteAudit('Request new code', 'User requested new passcode for share_id=' . $shareId);
        ob_end_clean();
        echo json_encode(['ok' => true]);
        exit;
    }

    ob_end_clean();
    echo json_encode(['ok' => false, 'error' => 'Unknown action.']);
    exit;
    } catch (Throwable $e) {
        ob_end_clean();
        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
        }
        echo json_encode(['ok' => false, 'error' => 'Server error: ' . $e->getMessage()]);
        exit;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = trim((string) ($_POST['action'] ?? ''));
    $postedPath = fmNormalizeRelativePath((string) ($_POST['path'] ?? ''));
    $currentAbsPath = fmAbsolutePath($storageRoot, $postedPath);
    $pathLabel = $postedPath !== '' ? $postedPath : 'root';
    $auditAction = '';
    $auditDescription = '';
    $newShareId = 0;

    if (!is_dir($currentAbsPath) || !fmIsInsideBase($storageRoot, $currentAbsPath)) {
        $flashType = 'error';
        $flashMessage = 'Invalid target directory.';
        $auditAction = 'Invalid action';
        $auditDescription = 'Rejected action "' . ($action !== '' ? $action : 'unknown') . '" on invalid path "' . $pathLabel . '"';
    } else {
        if ($action === 'create_folder') {
            $folderName = trim((string) ($_POST['folder_name'] ?? ''));
            $folderIcon = fmSanitizeFolderIcon((string) ($_POST['folder_icon'] ?? 'blue'));
            // Share parameters
            $shareEnabled     = isset($_POST['share_enabled']) && $_POST['share_enabled'] === '1';
            $shareType        = in_array(trim((string) ($_POST['share_type'] ?? '')), ['public', 'private'], true)
                                ? trim((string) ($_POST['share_type'] ?? ''))
                                : 'public';
            $shareReceiverIdsRaw = $_POST['share_receiver_ids'] ?? [];
            $shareReceiverIds = [];
            if (is_array($shareReceiverIdsRaw)) {
                foreach ($shareReceiverIdsRaw as $rawRid) {
                    $rid = (int) $rawRid;
                    if ($rid > 0) {
                        $shareReceiverIds[] = $rid;
                    }
                }
            }

            if ($folderName === '' || preg_match('/[\\\\\/:*?"<>|]/', $folderName)) {
                $flashType = 'error';
                $flashMessage = 'Invalid folder name.';
                $auditAction = 'Create folder';
                $auditDescription = 'Failed to create folder in "' . $pathLabel . '": invalid folder name';
            } else {
                $newDir = $currentAbsPath . DIRECTORY_SEPARATOR . $folderName;
                if (file_exists($newDir)) {
                    $flashType = 'error';
                    $flashMessage = 'Folder name already exists.';
                    $auditAction = 'Create folder';
                    $auditDescription = 'Failed to create folder "' . $folderName . '" in "' . $pathLabel . '": duplicate name';
                } elseif (@mkdir($newDir, 0755, true)) {
                    $newRelativePath = $postedPath !== '' ? ($postedPath . '/' . $folderName) : $folderName;
                    $folderIconMap[$newRelativePath] = $folderIcon;
                    fmSaveFolderIconMap($storageRoot, $folderIconMap);
                    $flashMessage = 'Folder created successfully.';
                    $auditAction = 'Create folder';
                    $auditDescription = 'Created folder "' . $folderName . '" in "' . $pathLabel . '" with icon "' . $folderIcon . '"';

                    // Handle folder sharing
                    if ($shareEnabled && $shareReceiverIds !== [] && $fileDb instanceof PDO) {
                        try {
                            $ownerPath = $userStorageSlug . '/' . $newRelativePath;
                            $newShareId = fmCreateFolderShare($fileDb, $currentUserId, $ownerPath, $folderName, $shareType, $shareReceiverIds);
                            if ($shareType === 'private') {
                                $flashMessage = 'Private folder created and shared. Generating passcode...';
                            } else {
                                $flashMessage = 'Public folder created and shared with ' . count($shareReceiverIds) . ' recipient(s).';
                            }
                            fmWriteAudit('Share folder', 'Created ' . $shareType . ' share for "' . $folderName . '" with ' . count($shareReceiverIds) . ' recipient(s)');
                        } catch (Throwable $e) {
                            $flashMessage = 'Folder created but sharing setup failed.';
                            $flashType = 'info';
                            $newShareId = 0;
                        }
                    }
                } else {
                    $flashType = 'error';
                    $flashMessage = 'Could not create folder (already exists or permission denied).';
                    $auditAction = 'Create folder';
                    $auditDescription = 'Failed to create folder "' . $folderName . '" in "' . $pathLabel . '"';
                }
            }
        } elseif ($action === 'upload_folder_icon') {
            if (!isCurrentUserAdmin()) {
                $flashType = 'error';
                $flashMessage = 'Only admin can upload folder icons.';
                $auditAction = 'Upload folder icon';
                $auditDescription = 'Denied folder icon upload in "' . $pathLabel . '" (non-admin)';
            } elseif (!isset($_FILES['folder_icon_file'])) {
                $flashType = 'error';
                $flashMessage = 'No icon file selected.';
                $auditAction = 'Upload folder icon';
                $auditDescription = 'Failed folder icon upload in "' . $pathLabel . '": no file selected';
            } else {
                $icon = $_FILES['folder_icon_file'];
                $tmp = (string) ($icon['tmp_name'] ?? '');
                $name = (string) ($icon['name'] ?? '');
                $err = (int) ($icon['error'] ?? UPLOAD_ERR_NO_FILE);
                $size = (int) ($icon['size'] ?? 0);
                $ext = strtolower((string) pathinfo($name, PATHINFO_EXTENSION));
                if ($err !== UPLOAD_ERR_OK || !is_uploaded_file($tmp) || $size <= 0) {
                    $flashType = 'error';
                    $flashMessage = 'Invalid icon upload.';
                    $auditAction = 'Upload folder icon';
                    $auditDescription = 'Failed folder icon upload in "' . $pathLabel . '": invalid upload payload';
                } elseif (!in_array($ext, ['png', 'svg', 'webp'], true)) {
                    $flashType = 'error';
                    $flashMessage = 'Only PNG, SVG or WEBP icons are allowed.';
                    $auditAction = 'Upload folder icon';
                    $auditDescription = 'Failed folder icon upload in "' . $pathLabel . '": invalid extension "' . $ext . '"';
                } elseif ($size > (5 * 1024 * 1024)) {
                    $flashType = 'error';
                    $flashMessage = 'Icon size must be 5MB or less.';
                    $auditAction = 'Upload folder icon';
                    $auditDescription = 'Failed folder icon upload in "' . $pathLabel . '": file too large';
                } else {
                    if (!is_dir($folderIconDir) && !@mkdir($folderIconDir, 0755, true) && !is_dir($folderIconDir)) {
                        $flashType = 'error';
                        $flashMessage = 'Could not prepare folder icon directory.';
                        $auditAction = 'Upload folder icon';
                        $auditDescription = 'Failed folder icon upload: cannot prepare icon directory';
                    } else {
                        $base = fmSanitizeFolderIcon((string) pathinfo($name, PATHINFO_FILENAME));
                        if ($base === '') {
                            $base = 'custom_icon';
                        }
                        $filename = $base . '.' . $ext;
                        $dest = rtrim($folderIconDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $filename;
                        if (is_file($dest)) {
                            $filename = $base . '_' . time() . '.' . $ext;
                            $dest = rtrim($folderIconDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $filename;
                        }
                        if (@move_uploaded_file($tmp, $dest)) {
                            $flashMessage = 'Folder icon uploaded successfully.';
                            $folderIconCatalog = fmBuildFolderIconCatalog($folderIconDir);
                            $auditAction = 'Upload folder icon';
                            $auditDescription = 'Uploaded folder icon "' . $filename . '" to assets/icons/folder/';
                        } else {
                            $flashType = 'error';
                            $flashMessage = 'Could not save uploaded icon.';
                            $auditAction = 'Upload folder icon';
                            $auditDescription = 'Failed folder icon upload in "' . $pathLabel . '": unable to save file';
                        }
                    }
                }
            }
        } elseif ($action === 'delete_folder_icon') {
            if (!isCurrentUserAdmin()) {
                $flashType = 'error';
                $flashMessage = 'Only admin can delete folder icons.';
                $auditAction = 'Delete folder icon';
                $auditDescription = 'Denied icon delete in "' . $pathLabel . '" (non-admin)';
            } else {
                $iconKey = fmSanitizeFolderIcon((string) ($_POST['icon_key'] ?? ''));
                if ($iconKey === '' || in_array($iconKey, $defaultFolderIconColors, true)) {
                    $flashType = 'error';
                    $flashMessage = 'Default folder icons cannot be deleted.';
                    $auditAction = 'Delete folder icon';
                    $auditDescription = 'Rejected icon delete for key "' . $iconKey . '" (default/protected)';
                } elseif (!isset($folderIconCatalog[$iconKey])) {
                    $flashType = 'error';
                    $flashMessage = 'Icon not found.';
                    $auditAction = 'Delete folder icon';
                    $auditDescription = 'Failed icon delete: key "' . $iconKey . '" not found';
                } else {
                    $target = rtrim($folderIconDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $folderIconCatalog[$iconKey];
                    if (is_file($target) && @unlink($target)) {
                        foreach ($folderIconMap as $relative => $mappedIcon) {
                            if (fmSanitizeFolderIcon((string) $mappedIcon) === $iconKey) {
                                unset($folderIconMap[$relative]);
                            }
                        }
                        fmSaveFolderIconMap($storageRoot, $folderIconMap);
                        $flashMessage = 'Folder icon deleted.';
                        $folderIconCatalog = fmBuildFolderIconCatalog($folderIconDir);
                        $auditAction = 'Delete folder icon';
                        $auditDescription = 'Deleted custom folder icon "' . $iconKey . '"';
                    } else {
                        $flashType = 'error';
                        $flashMessage = 'Could not delete folder icon.';
                        $auditAction = 'Delete folder icon';
                        $auditDescription = 'Failed to delete custom icon "' . $iconKey . '"';
                    }
                }
            }
        } elseif ($action === 'upload_files') {
            if ($postedPath === '') {
                $flashType = 'error';
                $flashMessage = 'Upload is allowed only inside a folder.';
                $auditAction = 'Upload file';
                $auditDescription = 'Rejected upload at root path';
            } elseif (!isset($_FILES['upload_files'])) {
                $flashType = 'error';
                $flashMessage = 'No files selected.';
                $auditAction = 'Upload file';
                $auditDescription = 'Failed file upload in "' . $pathLabel . '": no files selected';
            } else {
                $uploadedCount = 0;
                $errors = 0;
                $securityRejectedCount = 0;
                $names = $_FILES['upload_files']['name'] ?? [];
                $tmpNames = $_FILES['upload_files']['tmp_name'] ?? [];
                $fileErrors = $_FILES['upload_files']['error'] ?? [];
                $sizes = $_FILES['upload_files']['size'] ?? [];
                $total = is_array($names) ? count($names) : 0;
                $finfo = function_exists('finfo_open') ? @finfo_open(FILEINFO_MIME_TYPE) : null;

                for ($i = 0; $i < $total; $i++) {
                    $name = trim((string) ($names[$i] ?? ''));
                    $tmp = (string) ($tmpNames[$i] ?? '');
                    $err = (int) ($fileErrors[$i] ?? UPLOAD_ERR_NO_FILE);
                    $size = (int) ($sizes[$i] ?? 0);
                    if ($err !== UPLOAD_ERR_OK || $name === '' || $size <= 0 || !is_uploaded_file($tmp)) {
                        $errors++;
                        continue;
                    }

                    if ($size > 1024 * 1024 * 1024) {
                        $errors++;
                        continue;
                    }

                    if (!fmIsUploadExtensionAllowed($name)) {
                        $errors++;
                        continue;
                    }

                    $detectedMime = '';
                    if ($finfo) {
                        $detectedMime = (string) (@finfo_file($finfo, $tmp) ?: '');
                    }
                    if (!fmIsUploadMimeAllowed($name, $detectedMime)) {
                        $errors++;
                        continue;
                    }

                    $threatReason = '';
                    $clamResult = fmScanWithClamAv($tmp, $threatReason);
                    if ($clamResult === false) {
                        $securityRejectedCount++;
                        fmWriteAudit('Upload blocked', 'Blocked "' . $name . '" in "' . $pathLabel . '" - ' . ($threatReason !== '' ? $threatReason : 'Threat detected'));
                        continue;
                    }
                    if (!fmHeuristicThreatScan($tmp, $name, $detectedMime, $threatReason)) {
                        $securityRejectedCount++;
                        fmWriteAudit('Upload blocked', 'Blocked "' . $name . '" in "' . $pathLabel . '" - ' . ($threatReason !== '' ? $threatReason : 'Suspicious content'));
                        continue;
                    }

                    $safeName = basename($name);
                    $destination = $currentAbsPath . DIRECTORY_SEPARATOR . $safeName;
                    if (@move_uploaded_file($tmp, $destination)) {
                        $uploadedCount++;

                        // Encrypt file if it is being uploaded into a private shared folder
                        if ($fileDb instanceof PDO && $postedPath !== '') {
                            try {
                                $folderOwnerPath = $userStorageSlug . '/' . $postedPath;
                                $folderShare = fmGetFolderShareByOwnerPath($fileDb, $folderOwnerPath);
                                if ($folderShare && $folderShare['share_type'] === 'private' && !empty($folderShare['aes_key_hex'])) {
                                    $plain = @file_get_contents($destination);
                                    if ($plain !== false) {
                                        $encrypted = fmAesEncrypt($plain, (string) $folderShare['aes_key_hex']);
                                        @file_put_contents($destination, $encrypted);
                                    }
                                }
                            } catch (Throwable $encErr) {
                                // Non-fatal: log but keep upload recorded
                                error_log('fm_encrypt_on_upload: ' . $encErr->getMessage());
                            }
                        }

                        if ($fileDb instanceof PDO && $currentUserId > 0) {
                            try {
                                $relativeLocalPath = $postedPath !== '' ? ($postedPath . '/' . $safeName) : $safeName;
                                $dbRelativePath = $userStorageSlug . '/' . $relativeLocalPath;
                                $fileId = fmRegisterFileRecord(
                                    $fileDb,
                                    $safeName,
                                    $dbRelativePath,
                                    (int) (@filesize($destination) ?: $size),
                                    $currentUserId,
                                    'clean',
                                    ''
                                );
                                fmInsertFileAccessLog($fileDb, $fileId, $currentUserId, 'upload', 'success', 'Uploaded via file manager', null);
                            } catch (Throwable $e) {
                                // Keep upload flow resilient even if DB logging fails.
                            }
                        }
                    } else {
                        $errors++;
                    }
                }

                if ($finfo) {
                    @finfo_close($finfo);
                }

                if ($uploadedCount > 0) {
                    $extra = [];
                    if ($errors > 0) {
                        $extra[] = 'Failed: ' . $errors . '.';
                    }
                    if ($securityRejectedCount > 0) {
                        $extra[] = 'Blocked by security scan: ' . $securityRejectedCount . '.';
                    }
                    $flashMessage = 'Uploaded ' . $uploadedCount . ' file(s).' . ($extra !== [] ? ' ' . implode(' ', $extra) : '');
                    $flashType = ($errors > 0 || $securityRejectedCount > 0) ? 'info' : 'success';
                    $auditAction = 'Upload file';
                    $auditDescription = 'Uploaded ' . $uploadedCount . ' file(s) to "' . $pathLabel . '"' . (($errors > 0 || $securityRejectedCount > 0) ? ' (failed: ' . $errors . ', blocked: ' . $securityRejectedCount . ')' : '');
                } else {
                    $flashType = 'error';
                    if ($securityRejectedCount > 0) {
                        $flashMessage = 'Upload rejected by security scan.';
                    } else {
                        $flashMessage = 'No files were uploaded.';
                    }
                    $auditAction = 'Upload file';
                    $auditDescription = 'Failed file upload in "' . $pathLabel . '" (failed: ' . $errors . ', blocked: ' . $securityRejectedCount . ')';
                }
            }
        } elseif ($action === 'share_file') {
            $itemName = basename((string) ($_POST['item_name'] ?? ''));
            $receiverIdsRaw = $_POST['receiver_ids'] ?? [];
            if (!is_array($receiverIdsRaw)) {
                $receiverIdsRaw = [];
            }
            $singleReceiver = (int) ($_POST['receiver_id'] ?? 0);
            if ($singleReceiver > 0) {
                $receiverIdsRaw[] = $singleReceiver;
            }
            $receiverIds = [];
            foreach ($receiverIdsRaw as $ridRaw) {
                $rid = (int) $ridRaw;
                if ($rid > 0) {
                    $receiverIds[$rid] = true;
                }
            }
            $receiverIds = array_keys($receiverIds);
            $target = $currentAbsPath . DIRECTORY_SEPARATOR . $itemName;

            if (!$canShareToUsers) {
                $flashType = 'error';
                $flashMessage = 'You are not allowed to share files.';
                $auditAction = 'Share file';
                $auditDescription = 'Denied share attempt in "' . $pathLabel . '" (sender not allowed)';
            } elseif (!($fileDb instanceof PDO)) {
                $flashType = 'error';
                $flashMessage = 'Database is unavailable for share operation.';
                $auditAction = 'Share file';
                $auditDescription = 'Failed share "' . $itemName . '" in "' . $pathLabel . '": database unavailable';
            } elseif (
                $itemName === '' ||
                !is_file($target) ||
                !fmIsInsideBase($storageRoot, $target)
            ) {
                $flashType = 'error';
                $flashMessage = 'Only existing files can be shared.';
                $auditAction = 'Share file';
                $auditDescription = 'Failed share in "' . $pathLabel . '": invalid file target';
            } elseif ($receiverIds === []) {
                $flashType = 'error';
                $flashMessage = 'Please select at least one receiver.';
                $auditAction = 'Share file';
                $auditDescription = 'Failed share "' . $itemName . '" in "' . $pathLabel . '": no receiver selected';
            } else {
                try {
                    $sharedUsers = [];
                    $invalidUsers = [];

                    foreach ($receiverIds as $receiverId) {
                        if ($receiverId === $currentUserId || !fmReceiverIsAllowed($fileDb, $receiverId)) {
                            $invalidUsers[] = $receiverId;
                            continue;
                        }

                        $receiver = fmGetUserById($fileDb, $receiverId);
                        if (!is_array($receiver) || trim((string) ($receiver['username'] ?? '')) === '') {
                            $invalidUsers[] = $receiverId;
                            continue;
                        }

                        $receiverSlug = fmBuildUserStorageSlug((string) $receiver['username'], (int) ($receiver['user_id'] ?? $receiverId));
                        $receiverRoot = APP_ROOT . '/assets/uploads/storage/' . $receiverSlug;
                        $receiverShared = $receiverRoot . DIRECTORY_SEPARATOR . 'Shared';
                        if (!is_dir($receiverShared) && !@mkdir($receiverShared, 0755, true) && !is_dir($receiverShared)) {
                            $invalidUsers[] = $receiverId;
                            continue;
                        }

                        $receiverTarget = fmResolveUniqueFilePath($receiverShared, $itemName);
                        if (!@copy($target, $receiverTarget)) {
                            $invalidUsers[] = $receiverId;
                            continue;
                        }

                        $receiverFileName = basename($receiverTarget);
                        $dbRelativePath = $receiverSlug . '/Shared/' . $receiverFileName;
                        $fileId = fmRegisterFileRecord(
                            $fileDb,
                            $receiverFileName,
                            $dbRelativePath,
                            (int) (@filesize($receiverTarget) ?: 0),
                            $currentUserId,
                            'clean',
                            ''
                        );
                        $shareId = fmInsertFileShare($fileDb, $fileId, $currentUserId, $receiverId, 'available', 'clean', '');
                        fmInsertFileAccessLog($fileDb, $fileId, $currentUserId, 'share', 'success', 'Shared "' . $itemName . '" to user_id=' . $receiverId . ' (' . $receiverSlug . '/Shared)', $shareId);
                        $sharedUsers[] = (string) ($receiver['username'] ?? ('user_id=' . $receiverId));
                    }

                    if ($sharedUsers !== []) {
                        $flashType = $invalidUsers !== [] ? 'info' : 'success';
                        $flashMessage = 'File shared to ' . count($sharedUsers) . ' user(s): ' . implode(', ', $sharedUsers) . ($invalidUsers !== [] ? '. Skipped: ' . count($invalidUsers) . '.' : '');
                        $auditAction = 'Share file';
                        $auditDescription = 'Shared "' . $itemName . '" from "' . $pathLabel . '" to [' . implode(', ', $sharedUsers) . ']' . ($invalidUsers !== [] ? ' (skipped: ' . implode(',', $invalidUsers) . ')' : '');
                    } else {
                        $flashType = 'error';
                        $flashMessage = 'Could not share file to selected users.';
                        $auditAction = 'Share file';
                        $auditDescription = 'Failed share "' . $itemName . '" in "' . $pathLabel . '": all selected users invalid/failed';
                    }
                } catch (Throwable $e) {
                    $flashType = 'error';
                    $flashMessage = 'Could not share file.';
                    $auditAction = 'Share file';
                    $auditDescription = 'Failed share "' . $itemName . '" in "' . $pathLabel . '"' . (defined('DEBUG_MODE') && DEBUG_MODE ? (': ' . $e->getMessage()) : '');
                }
            }
        } elseif ($action === 'delete_item') {
            $itemName = basename((string) ($_POST['item_name'] ?? ''));
            $target = $currentAbsPath . DIRECTORY_SEPARATOR . $itemName;
            if ($itemName === '' || !file_exists($target) || !fmIsInsideBase($storageRoot, $target)) {
                $flashType = 'error';
                $flashMessage = 'Invalid item.';
                $auditAction = 'Delete item';
                $auditDescription = 'Failed to delete item in "' . $pathLabel . '": invalid item';
            } else {
                $targetIsDir = is_dir($target);
                $ok = fmDeleteRecursive($target);
                if ($ok) {
                    if ($targetIsDir) {
                        $targetRelative = $postedPath !== '' ? ($postedPath . '/' . $itemName) : $itemName;
                        fmDeleteFolderIconSubtree($folderIconMap, $targetRelative);
                        fmSaveFolderIconMap($storageRoot, $folderIconMap);
                    }
                    $flashMessage = 'Item deleted successfully.';
                    $auditAction = 'Delete item';
                    $auditDescription = 'Deleted "' . $itemName . '" from "' . $pathLabel . '"';
                } else {
                    $flashType = 'error';
                    $flashMessage = 'Could not delete item.';
                    $auditAction = 'Delete item';
                    $auditDescription = 'Failed to delete "' . $itemName . '" from "' . $pathLabel . '"';
                }
            }
        } elseif ($action === 'rename_item') {
            $oldName = basename((string) ($_POST['old_name'] ?? ''));
            $newName = trim((string) ($_POST['new_name'] ?? ''));
            if ($oldName === '' || $newName === '' || preg_match('/[\\\\\/:*?"<>|]/', $newName)) {
                $flashType = 'error';
                $flashMessage = 'Invalid rename request.';
                $auditAction = 'Rename item';
                $auditDescription = 'Failed rename in "' . $pathLabel . '": invalid request';
            } else {
                $oldAbs = $currentAbsPath . DIRECTORY_SEPARATOR . $oldName;
                $newAbs = $currentAbsPath . DIRECTORY_SEPARATOR . basename($newName);
                if (!file_exists($oldAbs) || file_exists($newAbs) || !fmIsInsideBase($storageRoot, $oldAbs) || !fmIsInsideBase($storageRoot, $newAbs)) {
                    $flashType = 'error';
                    $flashMessage = 'Rename failed (missing item or target already exists).';
                    $auditAction = 'Rename item';
                    $auditDescription = 'Failed rename "' . $oldName . '" to "' . $newName . '" in "' . $pathLabel . '"';
                } elseif (@rename($oldAbs, $newAbs)) {
                    if (is_dir($newAbs)) {
                        $oldRelative = $postedPath !== '' ? ($postedPath . '/' . $oldName) : $oldName;
                        $newRelative = $postedPath !== '' ? ($postedPath . '/' . basename($newName)) : basename($newName);
                        fmMoveFolderIconSubtree($folderIconMap, $oldRelative, $newRelative);
                        fmSaveFolderIconMap($storageRoot, $folderIconMap);
                    }
                    $flashMessage = 'Item renamed successfully.';
                    $auditAction = 'Rename item';
                    $auditDescription = 'Renamed "' . $oldName . '" to "' . $newName . '" in "' . $pathLabel . '"';
                } else {
                    $flashType = 'error';
                    $flashMessage = 'Could not rename item.';
                    $auditAction = 'Rename item';
                    $auditDescription = 'Failed rename "' . $oldName . '" to "' . $newName . '" in "' . $pathLabel . '"';
                }
            }
        }
    }

    if ($auditAction !== '') {
        fmWriteAudit($auditAction, $auditDescription !== '' ? $auditDescription : ('Performed action "' . $auditAction . '" in "' . $pathLabel . '"'));
    }

    $redirectQuery = '?page=file-manager';
    if ($postedPath !== '') {
        $redirectQuery .= '&path=' . rawurlencode($postedPath);
    }
    if ($flashMessage !== '') {
        $redirectQuery .= '&flash=' . rawurlencode($flashMessage);
        $redirectQuery .= '&flash_type=' . rawurlencode($flashType);
    }
    if ($newShareId > 0) {
        $redirectQuery .= '&new_share=' . $newShareId;
    }
    header('Location: ' . APP_INDEX . $redirectQuery);
    exit;
}

// ─────────────────────────────────────────────────────────────────────────────

$flashMessage = trim((string) ($_GET['flash'] ?? ''));
$flashType = trim((string) ($_GET['flash_type'] ?? 'success'));
$allowedFlashTypes = ['success', 'error', 'info'];
if (!in_array($flashType, $allowedFlashTypes, true)) {
    $flashType = 'info';
}

$currentAbsPath = fmAbsolutePath($storageRoot, $relativePath);
if (!is_dir($currentAbsPath) || !fmIsInsideBase($storageRoot, $currentAbsPath)) {
    $relativePath = '';
    $currentAbsPath = $storageRoot;
}

// ─── Shared folder view mode (receiver clicking a folder shared with them) ───
$viewShareId       = (int) ($_GET['view_share'] ?? 0);
$newShareIdParam   = (int) ($_GET['new_share'] ?? 0);
$currentShareRecord = null;
$isSharedView       = false;
$isPrivateShare     = false;
$isOwnerOfShare     = false;
$sharedViewStorageRoot = '';
$sharedViewAbsPath     = '';
$sharedViewEntries     = [];
$sharedFoldersForUser  = [];

if ($viewShareId > 0 && $fileDb instanceof PDO) {
    $shareRec = fmGetFolderShareById($fileDb, $viewShareId);
    if ($shareRec) {
        $isOwnerOfShare  = (int) $shareRec['owner_id'] === $currentUserId;
        $isMemberOfShare = fmIsFolderShareMember($fileDb, $viewShareId, $currentUserId);
        if ($isOwnerOfShare || $isMemberOfShare) {
            $currentShareRecord = $shareRec;
            $isSharedView       = true;
            $isPrivateShare     = $shareRec['share_type'] === 'private';
            // Resolve owner's folder
            $svOwnerPath = (string) $shareRec['owner_path'];
            $svSlashPos  = strpos($svOwnerPath, '/');
            $svOwnerSlug = $svSlashPos !== false ? substr($svOwnerPath, 0, $svSlashPos) : $svOwnerPath;
            $svFolderRel = $svSlashPos !== false ? substr($svOwnerPath, $svSlashPos + 1) : '';
            $svOwnerSlug = preg_replace('/[^a-zA-Z0-9_\-]/', '', $svOwnerSlug);
            $sharedViewStorageRoot = APP_ROOT . '/assets/uploads/storage/' . $svOwnerSlug;
            $sharedViewAbsPath     = rtrim($sharedViewStorageRoot, DIRECTORY_SEPARATOR)
                . ($svFolderRel !== '' ? DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $svFolderRel) : '');
            // Scan owner's folder
            $svScan = @scandir($sharedViewAbsPath);
            if (is_array($svScan)) {
                foreach ($svScan as $svEntry) {
                    if ($svEntry === '.' || $svEntry === '..' || str_starts_with($svEntry, '.')) continue;
                    $svAbs = $sharedViewAbsPath . DIRECTORY_SEPARATOR . $svEntry;
                    if (!is_file($svAbs)) continue;
                    $svExt = strtolower((string) pathinfo($svEntry, PATHINFO_EXTENSION));
                    $sharedViewEntries[] = [
                        'name'      => $svEntry,
                        'size'      => (int) (@filesize($svAbs) ?: 0),
                        'extension' => $svExt,
                    ];
                }
                usort($sharedViewEntries, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
            }
        }
    }
}

// Load folders shared with the current user (for the "Shared with Me" section)
if (!$isSharedView && $fileDb instanceof PDO && $currentUserId > 0) {
    try {
        $sharedFoldersForUser = fmGetSharedFoldersForUser($fileDb, $currentUserId);
    } catch (Throwable $e) {
        $sharedFoldersForUser = [];
    }
}

$sharedSenderByPath = [];
if ($fileDb instanceof PDO && $currentUserId > 0) {
    try {
        $prefix = strtolower($userStorageSlug . '/' . ($relativePath !== '' ? ($relativePath . '/') : ''));
        $stmt = $fileDb->prepare(
            "SELECT LOWER(COALESCE(f.file_path, '')) AS file_path_key, COALESCE(u.username, CONCAT('user_', s.sender_id)) AS sender_username
             FROM file_shares s
             INNER JOIN files f ON f.file_id = s.file_id
             LEFT JOIN users u ON u.user_id = s.sender_id
             WHERE s.receiver_id = :receiver_id
               AND LOWER(COALESCE(s.status, 'available')) IN ('available','received')
               AND LOWER(COALESCE(f.file_path, '')) LIKE :path_prefix"
        );
        $stmt->execute([
            ':receiver_id' => $currentUserId,
            ':path_prefix' => $prefix . '%',
        ]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $row) {
            $k = trim((string) ($row['file_path_key'] ?? ''));
            if ($k === '') {
                continue;
            }
            $sharedSenderByPath[$k] = (string) ($row['sender_username'] ?? '');
        }
    } catch (Throwable $e) {
        $sharedSenderByPath = [];
    }
}

$ownerFolderSharesByPath = [];
if (!$isSharedView && $fileDb instanceof PDO && $currentUserId > 0) {
    try {
        $ownerFolderSharesByPath = fmGetOwnerFolderSharesMap($fileDb, $currentUserId);
    } catch (Throwable $e) {
        $ownerFolderSharesByPath = [];
    }
}

$entries = [];
$scan = @scandir($currentAbsPath);
if (is_array($scan)) {
    foreach ($scan as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        if (str_starts_with($entry, '.')) {
            continue;
        }
        $abs = $currentAbsPath . DIRECTORY_SEPARATOR . $entry;
        if (!fmIsInsideBase($storageRoot, $abs)) {
            continue;
        }
        $isDir = is_dir($abs);
        $extension = strtolower((string) pathinfo($entry, PATHINFO_EXTENSION));
        $childPath = $relativePath !== '' ? ($relativePath . '/' . $entry) : $entry;
        $dbFilePathKey = strtolower($userStorageSlug . '/' . $childPath);
        $ownerPathKey = strtolower($userStorageSlug . '/' . $childPath);
        $folderShareMeta = $isDir ? ($ownerFolderSharesByPath[$ownerPathKey] ?? null) : null;
        $folderShareType = is_array($folderShareMeta) ? (string) ($folderShareMeta['share_type'] ?? '') : '';
        $iconFromMap = $isDir ? (($folderIconMap[$childPath] ?? '') ?: '') : '';
        $entries[] = [
            'name' => $entry,
            'is_dir' => $isDir,
            'size' => $isDir ? null : (int) (@filesize($abs) ?: 0),
            'modified_at' => (int) (@filemtime($abs) ?: 0),
            'extension' => $extension,
            'shared_by' => !$isDir ? (($sharedSenderByPath[$dbFilePathKey] ?? '') ?: '') : '',
            'folder_icon' => $isDir
                ? fmSanitizeFolderIcon($iconFromMap !== '' ? $iconFromMap : fmFolderIconName($entry))
                : '',
            'folder_share_type' => $folderShareType,
            'folder_share_id' => is_array($folderShareMeta) ? (int) ($folderShareMeta['share_id'] ?? 0) : 0,
        ];
    }
}

usort($entries, static function (array $a, array $b): int {
    if ($a['is_dir'] !== $b['is_dir']) {
        return $a['is_dir'] ? -1 : 1;
    }
    return strcasecmp((string) $a['name'], (string) $b['name']);
});

$pathSegments = $relativePath !== '' ? explode('/', $relativePath) : [];

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<script>
(function () {
    try {
        var savedView = localStorage.getItem('itsuite_file_manager_view');
        document.documentElement.setAttribute('data-fm-view', savedView === 'list' ? 'list' : 'grid');
    } catch (e) {
        document.documentElement.setAttribute('data-fm-view', 'grid');
    }
})();
</script>
<style>
/* Critical first-paint styles to prevent folder size flicker */
html[data-fm-view="list"] #fileGrid { display: none !important; }
html[data-fm-view="list"] #fileList { display: block !important; }
html[data-fm-view="grid"] #fileGrid { display: grid !important; }
html[data-fm-view="grid"] #fileList { display: none !important; }

#mainContent .storage-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: 1.5rem;
}
#mainContent .storage-item-content {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 1rem;
}
#mainContent .storage-item-icon {
    width: 96px;
    height: 96px;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 0.75rem;
}
#mainContent .storage-item-icon.folder-icon img {
    width: 100%;
    height: 100%;
    object-fit: contain;
}
#mainContent .storage-item-icon.folder-icon {
    position: relative;
}
.fm-folder-share-badge {
    position: absolute;
    bottom: -2px;
    right: -2px;
    border-radius: 9999px;
    padding: 2px;
    line-height: 0;
    box-shadow: 0 1px 4px rgba(0, 0, 0, 0.35);
    pointer-events: none;
}
.fm-folder-share-badge--private { background: #f59e0b; }
.fm-folder-share-badge--public { background: #10b981; }
.fm-folder-share-label {
    font-size: 10px;
    line-height: 1.2;
    margin-top: 2px;
}
.fm-folder-share-label--private { color: #fcd34d; }
.fm-folder-share-label--public { color: #6ee7b7; }
</style>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <div class="mb-6">
            <nav class="text-sm text-zinc-500 mb-2" aria-label="Breadcrumb">
                <ol class="flex flex-wrap items-center gap-1.5">
                    <li><a href="<?php echo htmlspecialchars(APP_INDEX . '?page=home', ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300 transition-colors">Home</a></li>
                    <li class="text-zinc-600" aria-hidden="true">/</li>
                    <li class="text-zinc-300 font-medium">File Manager</li>
                </ol>
            </nav>
            <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">File Manager</h1>
            <p class="text-gray-600 dark:text-gray-400">Manage files in <code>storage/<?php echo htmlspecialchars($userStorageSlug, ENT_QUOTES, 'UTF-8'); ?></code>.</p>
        </div>

        <?php if ($flashMessage !== ''): ?>
            <?php
                $flashClass = 'border-sky-500/35 bg-sky-500/[0.08] text-sky-100';
                if ($flashType === 'success') {
                    $flashClass = 'border-emerald-500/35 bg-emerald-500/[0.08] text-emerald-100';
                } elseif ($flashType === 'error') {
                    $flashClass = 'border-red-500/35 bg-red-500/[0.08] text-red-100';
                }
            ?>
            <div class="mb-4 rounded-lg border px-4 py-3 text-sm <?php echo $flashClass; ?>">
                <?php echo htmlspecialchars($flashMessage, ENT_QUOTES, 'UTF-8'); ?>
            </div>
        <?php endif; ?>

        <div class="dashboard-glass-panel rounded-xl p-6">
            <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3 mb-4">
                <div class="text-sm text-zinc-300 flex flex-wrap items-center gap-2">
                    <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=file-manager', ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300 transition-colors">Storage/<?php echo htmlspecialchars($userStorageSlug, ENT_QUOTES, 'UTF-8'); ?></a>
                    <?php
                    $acc = '';
                    foreach ($pathSegments as $seg):
                        $acc = $acc === '' ? $seg : ($acc . '/' . $seg);
                    ?>
                        <span class="text-zinc-500">/</span>
                        <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=file-manager&path=' . rawurlencode($acc), ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300 transition-colors">
                            <?php echo htmlspecialchars($seg, ENT_QUOTES, 'UTF-8'); ?>
                        </a>
                    <?php endforeach; ?>
                </div>

                <div class="flex flex-wrap gap-2">
                    <?php if ($relativePath !== ''): ?>
                        <?php
                            $parentPath = '';
                            if (str_contains($relativePath, '/')) {
                                $parentPath = (string) substr($relativePath, 0, (int) strrpos($relativePath, '/'));
                            }
                            $backUrl = APP_INDEX . '?page=file-manager' . ($parentPath !== '' ? '&path=' . rawurlencode($parentPath) : '');
                        ?>
                        <a href="<?php echo htmlspecialchars($backUrl, ENT_QUOTES, 'UTF-8'); ?>" class="px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 transition-colors">
                            Back
                        </a>
                    <?php endif; ?>
                    <button type="button" id="newFolderBtn" class="px-3 py-2 text-sm font-medium text-white rounded-xl border border-white/10" style="background: var(--gradient-button);">
                        New Folder
                    </button>
                    <?php if (isCurrentUserAdmin()): ?>
                    <button type="button" id="manageFolderIconsBtn" class="px-3 py-2 text-sm font-medium text-white bg-blue-900 rounded-xl hover:bg-blue-700 transition-colors">
                        Icons
                    </button>
                    <?php endif; ?>
                    <button type="button" id="toggleViewBtn" class="px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 transition-colors">
                        List view
                    </button>
                    <?php if ($relativePath !== ''): ?>
                    <button type="button" id="uploadBtn" class="px-3 py-2 text-sm font-medium text-white bg-[#000080] rounded-xl hover:bg-[#0000a0] transition-colors">
                        Upload
                    </button>
                    <form id="uploadForm" method="post" enctype="multipart/form-data" class="hidden">
                        <input type="hidden" name="action" value="upload_files">
                        <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
                        <input type="file" id="uploadFilesInput" name="upload_files[]" multiple accept=".txt,.csv,.xls,.xlsx,.doc,.docx,.pdf,.zip,.jpg,.jpeg,.png,.gif,.webp,.bmp,.svg,.tif,.tiff">
                    </form>
                    <?php else: ?>
                    <span class="px-3 py-2 text-sm font-medium text-zinc-400 bg-white/5 border border-white/10 rounded-xl">
                        Open folder to upload
                    </span>
                    <?php endif; ?>
                </div>
            </div>

            <div class="mb-4">
                <label for="fileSearch" class="sr-only">Search files</label>
                <input type="search" id="fileSearch" placeholder="Search files and folders..." class="dashboard-search-input block w-full max-w-md px-4 py-2.5 border border-white/10 rounded-xl bg-white/5 text-zinc-100 placeholder-zinc-500 focus:ring-2 focus:ring-purple-500/35 focus:border-purple-400/40">
            </div>

            <div id="fileManagerContent" class="dashboard-card-scroll rounded-xl border border-white/10 p-4">
                <div id="fileGrid" class="storage-grid">
                    <?php if ($entries === []): ?>
                        <div class="col-span-full text-center py-10 text-zinc-400">Folder is empty.</div>
                    <?php else: ?>
                        <?php foreach ($entries as $entry): ?>
                            <?php
                                $name = (string) $entry['name'];
                                $isDir = (bool) $entry['is_dir'];
                                $childPath = $relativePath !== '' ? ($relativePath . '/' . $name) : $name;
                                $isImage = in_array($entry['extension'], ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg'], true);
                                $fileUrl = $userStorageWebBase . '/' . str_replace('%2F', '/', rawurlencode($childPath));
                                $sizeText = $isDir ? '' : fmReadableSize((int) $entry['size']);
                                $sharedBy = trim((string) ($entry['shared_by'] ?? ''));
                                $folderShareType = $isDir ? trim((string) ($entry['folder_share_type'] ?? '')) : '';
                                $folderShareLabel = fmFolderShareLabel($folderShareType);
                                $folderIconName = fmSanitizeFolderIcon((string) ($entry['folder_icon'] ?? fmFolderIconName($name)));
                                $folderIconUrl = fmResolveFolderIconUrl($folderIconName, $name, $folderIconCatalog);
                            ?>
                            <div class="fm-item storage-item"
                                 data-search="<?php echo htmlspecialchars(strtolower($name), ENT_QUOTES, 'UTF-8'); ?>"
                                 data-item-name="<?php echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); ?>"
                                 data-item-type="<?php echo $isDir ? 'folder' : 'file'; ?>"
                                 data-item-extension="<?php echo htmlspecialchars((string) ($entry['extension'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>"
                                 data-item-path="<?php echo htmlspecialchars($childPath, ENT_QUOTES, 'UTF-8'); ?>"
                                 data-folder-share-type="<?php echo htmlspecialchars($folderShareType, ENT_QUOTES, 'UTF-8'); ?>"
                                 data-open-url="<?php echo htmlspecialchars($isDir ? (APP_INDEX . '?page=file-manager&path=' . rawurlencode($childPath)) : $fileUrl, ENT_QUOTES, 'UTF-8'); ?>">
                                <div class="storage-item-content">
                                        <div class="storage-item-icon <?php echo $isDir ? 'folder-icon' : ''; ?>">
                                            <?php if ($isDir): ?>
                                                <img src="<?php echo htmlspecialchars($folderIconUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="Folder" class="w-full h-full object-contain drop-shadow-sm">
                                                <?php echo fmFolderShareBadgeOverlay($folderShareType); ?>
                                            <?php else: ?>
                                                <div class="text-xl leading-none"><?php echo $isImage ? '🖼️' : '📄'; ?></div>
                                            <?php endif; ?>
                                        </div>
                                        <p class="storage-item-name" title="<?php echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); ?>"><?php echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); ?></p>
                                        <?php if ($folderShareLabel !== ''): ?>
                                            <p class="fm-folder-share-label storage-item-size <?php echo $folderShareType === 'private' ? 'fm-folder-share-label--private' : 'fm-folder-share-label--public'; ?>"><?php echo htmlspecialchars($folderShareLabel, ENT_QUOTES, 'UTF-8'); ?></p>
                                        <?php endif; ?>
                                        <?php if ($sharedBy !== ''): ?>
                                            <p class="storage-item-size text-[11px] text-purple-300 mt-1">Shared by: <?php echo htmlspecialchars($sharedBy, ENT_QUOTES, 'UTF-8'); ?></p>
                                        <?php endif; ?>
                                        <?php if ($sizeText !== ''): ?>
                                            <p class="storage-item-size"><?php echo htmlspecialchars($sizeText, ENT_QUOTES, 'UTF-8'); ?></p>
                                        <?php endif; ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </div>

                <div id="fileList" class="hidden overflow-x-auto dashboard-card-scroll">
                    <table class="dashboard-table min-w-full divide-y divide-white/10">
                        <thead>
                            <tr class="text-left">
                                <th class="px-3 py-2 text-xs uppercase tracking-wide text-zinc-400">Name</th>
                                <th class="px-6 py-2 text-xs uppercase tracking-wide text-zinc-400">Size</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-white/10">
                            <?php if ($entries === []): ?>
                                <tr><td colspan="2" class="px-3 py-8 text-center text-zinc-400">Folder is empty.</td></tr>
                            <?php else: ?>
                                <?php foreach ($entries as $entry): ?>
                                    <?php
                                        $name = (string) $entry['name'];
                                        $isDir = (bool) $entry['is_dir'];
                                        $childPath = $relativePath !== '' ? ($relativePath . '/' . $name) : $name;
                                        $isImage = in_array($entry['extension'], ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg'], true);
                                        $fileUrl = $userStorageWebBase . '/' . str_replace('%2F', '/', rawurlencode($childPath));
                                        $sizeText = $isDir ? '—' : fmReadableSize((int) $entry['size']);
                                        $sharedBy = trim((string) ($entry['shared_by'] ?? ''));
                                        $folderShareType = $isDir ? trim((string) ($entry['folder_share_type'] ?? '')) : '';
                                        $folderShareLabel = fmFolderShareLabel($folderShareType);
                                        $folderIconName = fmSanitizeFolderIcon((string) ($entry['folder_icon'] ?? fmFolderIconName($name)));
                                        $folderIconUrl = fmResolveFolderIconUrl($folderIconName, $name, $folderIconCatalog);
                                    ?>
                                    <tr class="fm-item-list storage-item-list hover:bg-white/5"
                                        data-search="<?php echo htmlspecialchars(strtolower($name), ENT_QUOTES, 'UTF-8'); ?>"
                                        data-item-name="<?php echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); ?>"
                                        data-item-type="<?php echo $isDir ? 'folder' : 'file'; ?>"
                                        data-item-extension="<?php echo htmlspecialchars((string) ($entry['extension'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>"
                                        data-item-path="<?php echo htmlspecialchars($childPath, ENT_QUOTES, 'UTF-8'); ?>"
                                        data-folder-share-type="<?php echo htmlspecialchars($folderShareType, ENT_QUOTES, 'UTF-8'); ?>"
                                        data-open-url="<?php echo htmlspecialchars($isDir ? (APP_INDEX . '?page=file-manager&path=' . rawurlencode($childPath)) : $fileUrl, ENT_QUOTES, 'UTF-8'); ?>">
                                        <td class="px-6 py-2 text-sm text-zinc-100">
                                            <div class="flex items-center gap-2">
                                                <?php if ($isDir): ?>
                                                    <span class="relative inline-flex shrink-0">
                                                        <img src="<?php echo htmlspecialchars($folderIconUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="Folder" class="w-14 h-14 object-contain">
                                                        <?php echo fmFolderShareBadgeOverlay($folderShareType); ?>
                                                    </span>
                                                <?php else: ?>
                                                    <span class="text-base"><?php echo $isImage ? '🖼️' : '📄'; ?></span>
                                                <?php endif; ?>
                                                <div class="min-w-0">
                                                    <span class="truncate block"><?php echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); ?></span>
                                                    <?php if ($folderShareLabel !== ''): ?>
                                                        <span class="fm-folder-share-label block <?php echo $folderShareType === 'private' ? 'fm-folder-share-label--private' : 'fm-folder-share-label--public'; ?>"><?php echo htmlspecialchars($folderShareLabel, ENT_QUOTES, 'UTF-8'); ?></span>
                                                    <?php endif; ?>
                                                </div>
                                                <?php if ($sharedBy !== ''): ?>
                                                    <span class="text-[11px] text-purple-300">Shared by: <?php echo htmlspecialchars($sharedBy, ENT_QUOTES, 'UTF-8'); ?></span>
                                                <?php endif; ?>
                                            </div>
                                        </td>
                                        <td class="px-6 py-2 text-sm text-zinc-400"><?php echo htmlspecialchars($sizeText, ENT_QUOTES, 'UTF-8'); ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <?php if ($isSharedView && $currentShareRecord): ?>
    <!-- ── Shared Folder View ── -->
    <div class="dashboard-glass-panel rounded-xl p-6 mt-6">
        <?php
            $svShareType  = (string) ($currentShareRecord['share_type'] ?? 'public');
            $svFolderName = htmlspecialchars((string) ($currentShareRecord['folder_name'] ?? 'Shared Folder'), ENT_QUOTES, 'UTF-8');
            $svOwnerName  = htmlspecialchars((string) ($currentShareRecord['owner_username'] ?? 'Unknown'), ENT_QUOTES, 'UTF-8');
        ?>
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
            <div>
                <div class="flex items-center gap-2 text-sm text-zinc-400 mb-1">
                    <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=file-manager', ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300">Shared with Me</a>
                    <span>/</span>
                    <span class="text-zinc-200"><?php echo $svFolderName; ?></span>
                    <?php if ($svShareType === 'private'): ?>
                        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-amber-500/15 border border-amber-500/30 text-amber-300">
                            <svg class="w-3 h-3" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>
                            AES-256 Encrypted
                        </span>
                    <?php else: ?>
                        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
                            <svg class="w-3 h-3" fill="currentColor" viewBox="0 0 20 20"><path d="M10 12a2 2 0 100-4 2 2 0 000 4z"/><path fill-rule="evenodd" d="M.458 10C1.732 5.943 5.522 3 10 3s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S1.732 14.057.458 10zM14 10a4 4 0 11-8 0 4 4 0 018 0z" clip-rule="evenodd"/></svg>
                            Public
                        </span>
                    <?php endif; ?>
                </div>
                <p class="text-xs text-zinc-500">Shared by <strong class="text-zinc-300"><?php echo $svOwnerName; ?></strong></p>
            </div>
            <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=file-manager', ENT_QUOTES, 'UTF-8'); ?>"
               class="self-start px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 transition-colors">
                ← Back
            </a>
        </div>

        <?php if ($svShareType === 'private'): ?>
        <div class="mb-4 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] p-3 text-sm text-amber-200 flex items-start gap-2">
            <svg class="w-4 h-4 mt-0.5 shrink-0" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>
            <span>Files in this folder are <strong>AES-256-GCM encrypted</strong>. Select a file and click <strong>Download</strong> or <strong>Open in Tab</strong> — you will be prompted for the passcode you received by email.</span>
        </div>
        <?php endif; ?>

        <?php if ($sharedViewEntries === []): ?>
            <div class="py-10 text-center text-zinc-400">This shared folder is empty.</div>
        <?php else: ?>
        <div class="overflow-x-auto dashboard-card-scroll rounded-xl border border-white/10">
            <table class="dashboard-table min-w-full divide-y divide-white/10">
                <thead>
                    <tr class="text-left">
                        <th class="px-4 py-2 text-xs uppercase tracking-wide text-zinc-400">File</th>
                        <th class="px-4 py-2 text-xs uppercase tracking-wide text-zinc-400">Size</th>
                        <th class="px-4 py-2 text-xs uppercase tracking-wide text-zinc-400 text-right">Actions</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-white/10">
                    <?php foreach ($sharedViewEntries as $svEntry): ?>
                        <?php
                            $svName = (string) $svEntry['name'];
                            $svExt  = (string) $svEntry['extension'];
                            $svSize = fmReadableSize((int) $svEntry['size']);
                            $svIsImg = in_array($svExt, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg'], true);
                        ?>
                        <tr class="hover:bg-white/5">
                            <td class="px-4 py-2.5 text-sm text-zinc-100">
                                <div class="flex items-center gap-2">
                                    <?php if ($svShareType === 'private'): ?>
                                        <svg class="w-5 h-5 text-amber-400 shrink-0" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>
                                    <?php else: ?>
                                        <span class="text-base"><?php echo $svIsImg ? '🖼️' : '📄'; ?></span>
                                    <?php endif; ?>
                                    <span class="truncate font-medium"><?php echo htmlspecialchars($svName, ENT_QUOTES, 'UTF-8'); ?></span>
                                </div>
                            </td>
                            <td class="px-4 py-2.5 text-sm text-zinc-400"><?php echo htmlspecialchars($svSize, ENT_QUOTES, 'UTF-8'); ?></td>
                            <td class="px-4 py-2.5 text-right">
                                <div class="flex items-center justify-end gap-2">
                                    <?php if ($svShareType === 'private'): ?>
                                        <button type="button"
                                            class="sv-download-btn px-3 py-1.5 text-xs font-medium text-white bg-amber-700/80 hover:bg-amber-600 rounded-lg transition-colors"
                                            data-share-id="<?php echo (int) $viewShareId; ?>"
                                            data-file-name="<?php echo htmlspecialchars($svName, ENT_QUOTES, 'UTF-8'); ?>"
                                            data-inline="0">
                                            Download
                                        </button>
                                        <?php if (in_array($svExt, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'pdf'], true)): ?>
                                        <button type="button"
                                            class="sv-download-btn px-3 py-1.5 text-xs font-medium text-white bg-zinc-700 hover:bg-zinc-600 rounded-lg transition-colors"
                                            data-share-id="<?php echo (int) $viewShareId; ?>"
                                            data-file-name="<?php echo htmlspecialchars($svName, ENT_QUOTES, 'UTF-8'); ?>"
                                            data-inline="1">
                                            Open in Tab
                                        </button>
                                        <?php endif; ?>
                                    <?php else: ?>
                                        <button type="button"
                                            class="sv-public-download-btn px-3 py-1.5 text-xs font-medium text-white bg-[#000080] hover:bg-[#0000a0] rounded-lg transition-colors"
                                            data-share-id="<?php echo (int) $viewShareId; ?>"
                                            data-file-name="<?php echo htmlspecialchars($svName, ENT_QUOTES, 'UTF-8'); ?>"
                                            data-inline="0">
                                            Download
                                        </button>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>
    <?php endif; ?>

    <?php if (!$isSharedView && $sharedFoldersForUser !== []): ?>
    <!-- ── Shared with Me section (root view) ── -->
    <div class="dashboard-glass-panel rounded-xl p-6 mt-6">
        <h2 class="text-base font-semibold text-zinc-100 mb-4 flex items-center gap-2">
            <svg class="w-5 h-5 text-violet-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
            Shared with Me
        </h2>
        <div class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 xl:grid-cols-6 gap-4">
            <?php foreach ($sharedFoldersForUser as $sf): ?>
                <?php
                    $sfId      = (int) $sf['share_id'];
                    $sfName    = (string) ($sf['folder_name'] ?? 'Shared Folder');
                    $sfType    = (string) ($sf['share_type'] ?? 'public');
                    $sfOwner   = (string) ($sf['owner_username'] ?? 'Unknown');
                    $sfUrl     = APP_INDEX . '?page=file-manager&view_share=' . $sfId;
                    $sfIconUrl = fmResolveFolderIconUrl(fmFolderIconName($sfName), $sfName, $folderIconCatalog);
                    $sfPrivate = $sfType === 'private';
                ?>
                <div class="group flex flex-col items-center p-3 rounded-xl border-2 border-transparent hover:border-violet-500/40 hover:bg-white/5 transition-all text-center">
                    <a href="<?php echo htmlspecialchars($sfUrl, ENT_QUOTES, 'UTF-8'); ?>" class="flex flex-col items-center w-full">
                        <div class="relative w-16 h-16 mb-2">
                            <img src="<?php echo htmlspecialchars($sfIconUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="Folder" class="w-full h-full object-contain drop-shadow-sm">
                            <?php if ($sfPrivate): ?>
                                <span class="absolute -bottom-1 -right-1 bg-amber-500 rounded-full p-0.5">
                                    <svg class="w-3 h-3 text-white" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>
                                </span>
                            <?php endif; ?>
                        </div>
                        <p class="text-sm font-medium text-zinc-100 truncate w-full" title="<?php echo htmlspecialchars($sfName, ENT_QUOTES, 'UTF-8'); ?>"><?php echo htmlspecialchars($sfName, ENT_QUOTES, 'UTF-8'); ?></p>
                        <p class="text-xs text-zinc-400 truncate w-full">by <?php echo htmlspecialchars($sfOwner, ENT_QUOTES, 'UTF-8'); ?></p>
                    </a>
                    <?php if ($sfPrivate): ?>
                    <button type="button"
                            class="fm-req-code-btn mt-2 w-full flex items-center justify-center gap-1.5 px-2 py-1.5 text-xs font-medium text-amber-300 border border-amber-500/40 rounded-lg hover:bg-amber-500/10 hover:border-amber-400 transition-colors"
                            data-share-id="<?php echo $sfId; ?>"
                            data-folder-name="<?php echo htmlspecialchars($sfName, ENT_QUOTES, 'UTF-8'); ?>"
                            title="Request a new access code emailed to you">
                        <svg class="w-3.5 h-3.5 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z"/></svg>
                        <span class="btn-label">Request New Code</span>
                    </button>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
    <?php endif; ?>

    <div id="createFolderModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="create-folder-title" style="z-index: 999;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="createFolderModalOverlay" class="modal-overlay fixed inset-0 bg-black/40 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="createFolderModalPanel" class="modal-panel relative w-full max-w-xl bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <form id="createFolderForm" method="post" class="p-6 space-y-4">
                    <input type="hidden" name="action" value="create_folder">
                    <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
                    <input type="hidden" name="share_enabled" id="shareEnabledInput" value="0">
                    <h3 id="create-folder-title" class="text-lg font-semibold text-zinc-100">Create Folder</h3>

                    <!-- Folder name -->
                    <div>
                        <label for="createFolderNameInput" class="block text-sm font-medium text-zinc-300 mb-2">Folder name</label>
                        <input type="text" id="createFolderNameInput" name="folder_name" required maxlength="120"
                               class="block w-full px-4 py-2.5 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 placeholder-zinc-500 focus:ring-2 focus:ring-purple-500 focus:border-purple-500"
                               placeholder="Enter folder name">
                        <p id="createFolderNameCheck" class="mt-1 text-xs text-zinc-500">Folder name must be unique in this location.</p>
                    </div>

                    <!-- Folder icon -->
                    <div>
                        <label class="block text-sm font-medium text-zinc-300 mb-2">Folder icon</label>
                        <div class="grid grid-cols-4 gap-2" id="folderIconGrid">
                            <?php foreach ($folderIconOptions as $idx => $iconOpt): ?>
                                <label class="cursor-pointer">
                                    <input type="radio" name="folder_icon" value="<?php echo htmlspecialchars((string) $iconOpt['key'], ENT_QUOTES, 'UTF-8'); ?>" class="hidden" <?php echo $idx === 0 ? 'checked' : ''; ?>>
                                    <div class="folder-icon-choice p-2 border-2 border-zinc-600 rounded-lg bg-zinc-900/60 transition-all">
                                        <img src="<?php echo htmlspecialchars((string) $iconOpt['url'], ENT_QUOTES, 'UTF-8'); ?>" alt="<?php echo htmlspecialchars(ucfirst((string) $iconOpt['key']), ENT_QUOTES, 'UTF-8'); ?>" class="w-full h-auto max-h-14 object-contain">
                                    </div>
                                </label>
                            <?php endforeach; ?>
                        </div>
                    </div>

                    <?php if ($canShareToUsers && $shareUsers !== []): ?>
                    <!-- Share toggle -->
                    <div class="rounded-xl border border-zinc-700 bg-zinc-900/40 overflow-hidden">
                        <button type="button" id="shareToggleBtn"
                            class="w-full flex items-center justify-between px-4 py-3 text-sm font-medium text-zinc-200 hover:bg-white/5 transition-colors">
                            <span class="flex items-center gap-2">
                                <svg class="w-4 h-4 text-violet-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8.684 13.342C9.122 12.511 10 12 11 12h6a2 2 0 012 2v5M7 11a3 3 0 110-6 3 3 0 010 6zM13 17a3 3 0 110-6 3 3 0 010 6z"/></svg>
                                Share this folder
                            </span>
                            <span id="shareToggleChevron" class="text-zinc-400 transition-transform">▼</span>
                        </button>

                        <div id="shareOptionsPanel" class="hidden px-4 pb-4 space-y-3 border-t border-zinc-700">
                            <!-- Staff search -->
                            <div class="pt-3">
                                <label class="block text-xs font-medium text-zinc-400 mb-1.5">Search staff</label>
                                <input type="search" id="folderShareUserSearch" placeholder="Search name or email..."
                                    class="block w-full px-3 py-2 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 placeholder-zinc-500 text-sm focus:ring-2 focus:ring-purple-500 focus:border-purple-500">
                            </div>
                            <!-- Staff list -->
                            <div>
                                <label class="block text-xs font-medium text-zinc-400 mb-1.5">Select recipients</label>
                                <div id="folderShareReceiverInputs"></div>
                                <p class="text-xs text-zinc-400 mb-1.5">Selected: <span id="folderShareSelectedCount" class="font-semibold text-violet-300">0</span></p>
                                <div id="folderShareUserList" class="max-h-48 overflow-y-auto dashboard-card-scroll rounded-lg border border-zinc-700 bg-zinc-900/60 divide-y divide-zinc-800">
                                    <?php foreach ($shareUsers as $staff): ?>
                                        <?php
                                            $uid   = (int) ($staff['user_id'] ?? 0);
                                            $uname = (string) ($staff['username'] ?? 'user');
                                            $uemail = (string) ($staff['email'] ?? '');
                                            $uPic  = (string) ($staff['profile_pic_url'] ?? '');
                                            $initial = strtoupper(substr($uname !== '' ? $uname : 'U', 0, 1));
                                            $srchKey = strtolower(trim($uname . ' ' . $uemail));
                                        ?>
                                        <button type="button"
                                            class="folder-share-user-option w-full text-left px-3 py-2 hover:bg-white/5 transition-colors flex items-center gap-2.5"
                                            data-user-id="<?php echo $uid; ?>"
                                            data-search="<?php echo htmlspecialchars($srchKey, ENT_QUOTES, 'UTF-8'); ?>">
                                            <div class="h-8 w-8 rounded-full bg-gradient-to-br from-purple-600 to-violet-700 flex items-center justify-center relative overflow-hidden shrink-0">
                                                <?php if ($uPic !== ''): ?>
                                                    <img src="<?php echo htmlspecialchars($uPic, ENT_QUOTES, 'UTF-8'); ?>" alt="" class="absolute inset-0 w-full h-full object-cover">
                                                <?php endif; ?>
                                                <span class="text-white text-xs font-semibold <?php echo $uPic !== '' ? 'hidden' : ''; ?>"><?php echo htmlspecialchars($initial, ENT_QUOTES, 'UTF-8'); ?></span>
                                            </div>
                                            <div class="min-w-0 flex-1">
                                                <div class="text-sm text-zinc-100 truncate"><?php echo htmlspecialchars($uname, ENT_QUOTES, 'UTF-8'); ?></div>
                                                <?php if ($uemail !== ''): ?><div class="text-xs text-zinc-400 truncate"><?php echo htmlspecialchars($uemail, ENT_QUOTES, 'UTF-8'); ?></div><?php endif; ?>
                                            </div>
                                            <span class="folder-share-user-check hidden text-emerald-300 shrink-0">
                                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>
                                            </span>
                                        </button>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                            <!-- Public / Private -->
                            <div>
                                <label class="block text-xs font-medium text-zinc-400 mb-2">Sharing type</label>
                                <div class="flex gap-3">
                                    <label class="flex items-center gap-2 cursor-pointer">
                                        <input type="radio" name="share_type" value="public" id="shareTypePublic" checked
                                            class="text-violet-500 focus:ring-violet-500 bg-zinc-800 border-zinc-600">
                                        <span class="text-sm text-zinc-200">
                                            <span class="font-medium">Public</span>
                                            <span class="text-zinc-400 text-xs ml-1">— view &amp; download freely</span>
                                        </span>
                                    </label>
                                    <label class="flex items-center gap-2 cursor-pointer">
                                        <input type="radio" name="share_type" value="private" id="shareTypePrivate"
                                            class="text-violet-500 focus:ring-violet-500 bg-zinc-800 border-zinc-600">
                                        <span class="text-sm text-zinc-200">
                                            <span class="font-medium">Private</span>
                                            <span class="text-zinc-400 text-xs ml-1">— AES-256 encrypted, passcode required</span>
                                        </span>
                                    </label>
                                </div>
                            </div>
                        </div>
                    </div>
                    <?php endif; ?>

                    <div class="flex justify-end gap-3 pt-1">
                        <button type="button" id="createFolderCancelBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg border border-zinc-700 transition-colors">Cancel</button>
                        <button type="submit" id="createFolderSubmitBtn" class="px-4 py-2.5 text-sm font-medium text-white bg-[#000080] hover:bg-[#0000a0] rounded-lg transition-colors">Create</button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <div id="manageFolderIconsModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="manage-folder-icons-title" style="z-index: 1000;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="manageFolderIconsOverlay" class="modal-overlay fixed inset-0 bg-black/45 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="manageFolderIconsPanel" class="modal-panel relative w-full max-w-4xl bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="px-6 py-4 border-b border-zinc-800 flex items-center justify-between">
                    <h3 id="manage-folder-icons-title" class="text-lg font-semibold text-zinc-100">Manage Folder Icons</h3>
                    <button type="button" id="manageFolderIconsCloseBtn" class="text-zinc-400 hover:text-zinc-200 transition-colors">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
                    </button>
                </div>
                <div class="p-6 space-y-6 max-h-[75vh] overflow-y-auto dashboard-card-scroll">
                    <?php if (isCurrentUserAdmin()): ?>
                    <form method="post" enctype="multipart/form-data" class="rounded-xl border border-zinc-700 bg-zinc-900/60 p-4">
                        <input type="hidden" name="action" value="upload_folder_icon">
                        <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
                        <h4 class="text-sm font-semibold text-zinc-100 mb-2">Upload custom icon</h4>
                        <p class="text-xs text-zinc-400 mb-3">Allowed: PNG, SVG, WEBP (max 5MB). Uploaded to <code>assets/icons/folder/</code>.</p>
                        <div class="flex flex-col sm:flex-row gap-2">
                            <input type="file" name="folder_icon_file" accept=".png,.svg,.webp,image/png,image/svg+xml,image/webp" required class="flex-1 text-sm text-zinc-300 file:mr-3 file:px-3 file:py-2 file:rounded-lg file:border-0 file:bg-zinc-700 file:text-zinc-100 hover:file:bg-zinc-600">
                            <button type="submit" class="px-4 py-2 text-sm font-medium text-white bg-[#000080] hover:bg-[#0000a0] rounded-lg transition-colors">Upload Icon</button>
                        </div>
                    </form>
                    <?php endif; ?>

                    <div>
                        <h4 class="text-sm font-semibold text-zinc-100 mb-3">Available icons</h4>
                        <div class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
                            <?php foreach ($folderIconOptions as $iconOpt): ?>
                                <div class="rounded-xl border border-zinc-700 bg-zinc-900/60 p-3 flex flex-col items-center gap-2">
                                    <img src="<?php echo htmlspecialchars((string) $iconOpt['url'], ENT_QUOTES, 'UTF-8'); ?>" alt="<?php echo htmlspecialchars((string) $iconOpt['key'], ENT_QUOTES, 'UTF-8'); ?>" class="w-full max-w-[74px] h-[74px] object-contain">
                                    <div class="text-xs text-zinc-300 truncate w-full text-center"><?php echo htmlspecialchars((string) $iconOpt['key'], ENT_QUOTES, 'UTF-8'); ?></div>
                                    <?php if (!empty($iconOpt['is_default'])): ?>
                                        <span class="text-[10px] px-2 py-0.5 rounded-full bg-zinc-700 text-zinc-300">Default</span>
                                    <?php elseif (isCurrentUserAdmin()): ?>
                                        <button type="button"
                                                class="delete-folder-icon-btn text-[11px] px-2 py-1 rounded-md bg-red-600/90 text-white hover:bg-red-500 transition-colors"
                                                data-icon-key="<?php echo htmlspecialchars((string) $iconOpt['key'], ENT_QUOTES, 'UTF-8'); ?>"
                                                data-icon-label="<?php echo htmlspecialchars((string) $iconOpt['key'], ENT_QUOTES, 'UTF-8'); ?>">
                                            Delete
                                        </button>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <div id="deleteFolderIconModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="delete-folder-icon-title" style="z-index: 1001;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="deleteFolderIconOverlay" class="modal-overlay fixed inset-0 bg-black/45 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="deleteFolderIconPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="px-6 py-4 border-b border-zinc-800 flex items-center justify-between">
                    <h3 id="delete-folder-icon-title" class="text-lg font-semibold text-zinc-100">Delete Folder Icon</h3>
                    <button type="button" id="deleteFolderIconCloseBtn" class="text-zinc-400 hover:text-zinc-200 transition-colors">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
                    </button>
                </div>
                <div class="p-6">
                    <p class="text-sm text-zinc-300 mb-2">You are about to delete icon: <span id="deleteFolderIconName" class="font-semibold text-zinc-100">—</span></p>
                    <div class="rounded-lg border border-red-500/40 bg-red-500/[0.08] p-3 text-xs text-red-200">
                        Default icons cannot be deleted. Existing folders using this custom icon may fallback to default icons.
                    </div>
                </div>
                <div class="px-6 py-4 border-t border-zinc-800 bg-zinc-950/70">
                    <div class="flex justify-end gap-3">
                        <button type="button" id="deleteFolderIconCancelBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg border border-zinc-700 transition-colors">Cancel</button>
                        <button type="button" id="deleteFolderIconConfirmBtn" class="px-4 py-2.5 text-sm font-medium text-white bg-red-600 hover:bg-red-500 rounded-lg transition-colors">Delete Icon</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <form id="deleteFolderIconForm" method="post" class="hidden">
        <input type="hidden" name="action" value="delete_folder_icon">
        <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
        <input type="hidden" name="icon_key" id="deleteFolderIconKeyInput" value="">
    </form>

    <form id="renameItemForm" method="post" class="hidden">
        <input type="hidden" name="action" value="rename_item">
        <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
        <input type="hidden" name="old_name" id="renameOldNameInput" value="">
        <input type="hidden" name="new_name" id="renameNewNameInput" value="">
    </form>

    <form id="deleteItemForm" method="post" class="hidden">
        <input type="hidden" name="action" value="delete_item">
        <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
        <input type="hidden" name="item_name" id="deleteItemNameInput" value="">
    </form>

    <div id="deleteItemModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="delete-item-title" style="z-index: 1002;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="deleteItemOverlay" class="modal-overlay fixed inset-0 bg-black/45 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="deleteItemPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="px-6 py-4 border-b border-zinc-800 flex items-center justify-between">
                    <h3 id="delete-item-title" class="text-lg font-semibold text-zinc-100">Delete Item</h3>
                    <button type="button" id="deleteItemCloseBtn" class="text-zinc-400 hover:text-zinc-200 transition-colors">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
                    </button>
                </div>
                <div class="p-6">
                    <p class="text-sm text-zinc-300 mb-2">You are about to delete: <span id="deleteItemNameLabel" class="font-semibold text-zinc-100">—</span></p>
                    <div class="rounded-lg border border-red-500/40 bg-red-500/[0.08] p-3 text-xs text-red-200">
                        This action cannot be undone.
                    </div>
                </div>
                <div class="px-6 py-4 border-t border-zinc-800 bg-zinc-950/70">
                    <div class="flex justify-end gap-3">
                        <button type="button" id="deleteItemCancelBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg border border-zinc-700 transition-colors">Cancel</button>
                        <button type="button" id="deleteItemConfirmBtn" class="px-4 py-2.5 text-sm font-medium text-white bg-red-600 hover:bg-red-500 rounded-lg transition-colors">Delete</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <div id="filePreviewModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="file-preview-title" style="z-index: 9999;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="filePreviewOverlay" class="modal-overlay fixed inset-0 bg-black/65 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="filePreviewPanel" class="modal-panel relative w-full max-w-4xl bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="px-6 py-4 border-b border-zinc-800 flex items-center justify-between">
                    <div class="min-w-0 pr-4">
                        <h3 id="file-preview-title" class="text-lg font-semibold text-zinc-100">File Preview</h3>
                        <p id="filePreviewName" class="text-xs text-zinc-400 mt-1 truncate">—</p>
                    </div>
                    <button type="button" id="filePreviewCloseBtn" class="text-zinc-400 hover:text-zinc-200 transition-colors">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
                    </button>
                </div>
                <div class="p-6">
                    <div id="filePreviewBody" class="w-full h-[60vh] rounded-xl border border-zinc-800 bg-zinc-900/60 overflow-hidden flex items-center justify-center text-zinc-400">
                        Select a file to preview.
                    </div>
                </div>
                <div class="px-6 py-4 border-t border-zinc-800 bg-zinc-950/70">
                    <div class="flex justify-end gap-3">
                        <button type="button" id="filePreviewDownloadBtn" class="px-4 py-2.5 text-sm font-medium text-white bg-zinc-700 hover:bg-zinc-600 rounded-lg border border-zinc-600 transition-colors">Download</button>
                        <button type="button" id="filePreviewOpenBtn" class="px-4 py-2.5 text-sm font-medium text-white bg-[#000080] hover:bg-[#0000a0] rounded-lg transition-colors">Open in New Tab</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- ── Passcode Entry Modal (for receivers downloading from private folders) ── -->
    <div id="passcodeModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="passcode-modal-title" style="z-index: 1010;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="passcodeModalOverlay" class="modal-overlay fixed inset-0 bg-black/60 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="passcodeModalPanel" class="modal-panel relative w-full max-w-sm bg-zinc-950 rounded-2xl shadow-2xl border border-amber-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="px-6 py-4 border-b border-zinc-800 flex items-center gap-3">
                    <svg class="w-5 h-5 text-amber-400 shrink-0" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>
                    <h3 id="passcode-modal-title" class="text-base font-semibold text-zinc-100">Enter Access Code</h3>
                </div>
                <div class="p-6 space-y-4">
                    <p class="text-sm text-zinc-400">This file is AES-256 encrypted. Enter the 6-digit access code from your email to decrypt and download.</p>
                    <div>
                        <label for="passcodeInput" class="block text-sm font-medium text-zinc-300 mb-2">Access Code</label>
                        <input type="text" id="passcodeInput" maxlength="6" inputmode="numeric" pattern="\d{6}"
                               class="block w-full px-4 py-3 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 text-center text-2xl font-mono tracking-[0.5em] placeholder-zinc-600 focus:ring-2 focus:ring-amber-500 focus:border-amber-500"
                               placeholder="000000" autocomplete="off">
                    </div>
                    <p id="passcodeError" class="hidden text-sm text-red-400"></p>
                </div>
                <div class="px-6 py-4 border-t border-zinc-800 bg-zinc-950/70 flex justify-end gap-3">
                    <button type="button" id="passcodeCancelBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg border border-zinc-700 transition-colors">Cancel</button>
                    <button type="button" id="passcodeSubmitBtn" class="px-4 py-2.5 text-sm font-medium text-white bg-amber-700 hover:bg-amber-600 rounded-lg transition-colors">
                        Verify &amp; Download
                    </button>
                </div>
            </div>
        </div>
    </div>

    <!-- ── New Share Passcode Display Modal (shown to sender after creating private folder) ── -->
    <div id="newShareModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="new-share-modal-title" style="z-index: 1011;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="newShareModalOverlay" class="modal-overlay fixed inset-0 bg-black/60 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="newShareModalPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-violet-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="px-6 py-4 border-b border-zinc-800 flex items-center gap-3">
                    <svg class="w-5 h-5 text-violet-400 shrink-0" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>
                    <h3 id="new-share-modal-title" class="text-base font-semibold text-zinc-100">Private Folder — Access Code</h3>
                </div>
                <div class="p-6 space-y-4">
                    <p class="text-sm text-zinc-400">Your folder was created with AES-256 encryption. Recipients will need this one-time code to decrypt and download files.</p>
                    <div class="rounded-xl border border-amber-500/30 bg-amber-500/[0.07] p-4 text-center">
                        <p class="text-xs text-amber-300/70 mb-1 uppercase tracking-widest">One-Time Access Code</p>
                        <p id="newSharePasscodeDisplay" class="text-4xl font-bold font-mono text-amber-300 tracking-[0.5em] my-2">——</p>
                        <p class="text-xs text-amber-400"><span id="newShareCountdown">Expires in 10:00</span></p>
                    </div>
                    <p id="newShareEmailStatus" class="text-xs text-zinc-500"></p>
                </div>
                <div class="px-6 py-4 border-t border-zinc-800 bg-zinc-950/70 flex flex-wrap justify-end gap-2">
                    <button type="button" id="newShareCopyBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-700 hover:bg-zinc-600 rounded-lg border border-zinc-600 transition-colors">Copy Code</button>
                    <button type="button" id="newShareRefreshBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg border border-zinc-700 transition-colors">Get New Code</button>
                    <button type="button" id="newShareSendEmailBtn" class="px-4 py-2.5 text-sm font-medium text-white rounded-lg transition-colors" style="background:var(--gradient-button,#000080);">Send Passcode Email</button>
                </div>
            </div>
        </div>
    </div>

    <?php if ($canShareToUsers): ?>
    <div id="shareFileModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="share-file-title" style="z-index: 1002;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="shareFileOverlay" class="modal-overlay fixed inset-0 bg-black/45 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="shareFilePanel" class="modal-panel relative w-full max-w-2xl bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <form id="shareFileForm" method="post" class="p-6 space-y-4">
                    <input type="hidden" name="action" value="share_file">
                    <input type="hidden" name="path" value="<?php echo htmlspecialchars($relativePath, ENT_QUOTES, 'UTF-8'); ?>">
                    <input type="hidden" name="item_name" id="shareFileItemNameInput" value="">
                    <h3 id="share-file-title" class="text-lg font-semibold text-zinc-100">Share File</h3>
                    <p class="text-sm text-zinc-400">Selected file: <span id="shareFileNameLabel" class="text-zinc-200 font-medium">—</span></p>
                    <div>
                        <label for="shareFileUserSearch" class="block text-sm font-medium text-zinc-300 mb-2">Search user</label>
                        <input type="search" id="shareFileUserSearch" placeholder="Search username or email..." class="block w-full px-4 py-2.5 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 placeholder-zinc-500 focus:ring-2 focus:ring-purple-500 focus:border-purple-500">
                    </div>
                    <div>
                        <label class="block text-sm font-medium text-zinc-300 mb-2">Send to user (non-admin)</label>
                        <div id="shareFileReceiverInputs"></div>
                        <p class="text-xs text-zinc-400 mb-2">Selected users: <span id="shareFileSelectedCount">0</span></p>
                        <div id="shareFileUserList" class="max-h-[420px] overflow-y-auto dashboard-card-scroll rounded-lg border border-zinc-700 bg-zinc-900/60 divide-y divide-zinc-800">
                            <?php if ($shareUsers === []): ?>
                                <div class="px-4 py-3 text-sm text-zinc-400">No eligible users available.</div>
                            <?php else: ?>
                                <?php foreach ($shareUsers as $staff): ?>
                                    <?php
                                        $uid = (int) ($staff['user_id'] ?? 0);
                                        $uname = (string) ($staff['username'] ?? 'user');
                                        $uemail = (string) ($staff['email'] ?? '');
                                        $uPic = (string) ($staff['profile_pic_url'] ?? '');
                                        $initial = strtoupper(substr($uname !== '' ? $uname : 'U', 0, 1));
                                        $searchKey = strtolower(trim($uname . ' ' . $uemail));
                                    ?>
                                    <button
                                        type="button"
                                        class="share-user-option w-full text-left px-3 py-2.5 hover:bg-white/5 transition-colors flex items-center gap-3"
                                        data-user-id="<?php echo $uid; ?>"
                                        data-search="<?php echo htmlspecialchars($searchKey, ENT_QUOTES, 'UTF-8'); ?>"
                                    >
                                        <div class="h-9 w-9 rounded-full bg-gradient-to-br from-purple-600 to-violet-700 flex items-center justify-center relative overflow-hidden shrink-0">
                                            <?php if ($uPic !== ''): ?>
                                                <img src="<?php echo htmlspecialchars($uPic, ENT_QUOTES, 'UTF-8'); ?>" alt="<?php echo htmlspecialchars($uname, ENT_QUOTES, 'UTF-8'); ?>" class="absolute inset-0 w-full h-full object-cover">
                                            <?php endif; ?>
                                            <span class="text-white text-xs font-semibold <?php echo $uPic !== '' ? 'hidden' : ''; ?>">
                                                <?php echo htmlspecialchars($initial, ENT_QUOTES, 'UTF-8'); ?>
                                            </span>
                                        </div>
                                        <div class="min-w-0 flex-1">
                                            <div class="text-sm text-zinc-100 truncate"><?php echo htmlspecialchars($uname, ENT_QUOTES, 'UTF-8'); ?></div>
                                            <?php if ($uemail !== ''): ?>
                                                <div class="text-xs text-zinc-400 truncate"><?php echo htmlspecialchars($uemail, ENT_QUOTES, 'UTF-8'); ?></div>
                                            <?php endif; ?>
                                        </div>
                                        <span class="share-user-selected-icon hidden text-emerald-300 shrink-0" aria-hidden="true">
                                            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
                                            </svg>
                                        </span>
                                    </button>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </div>
                    </div>
                    <div class="flex justify-end gap-3 pt-1">
                        <button type="button" id="shareFileCancelBtn" class="px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg border border-zinc-700 transition-colors">Cancel</button>
                        <button type="submit" class="px-4 py-2.5 text-sm font-medium text-white bg-[#000080] hover:bg-[#0000a0] rounded-lg transition-colors">Send</button>
                    </div>
                </form>
            </div>
        </div>
    </div>
    <?php endif; ?>
</main>

<!-- ── Folder Share Info / Manage Modal ── -->
<div id="folderShareModal" class="modal-hidden fixed inset-0 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="folder-share-modal-title" style="z-index: 1020;">
    <div class="flex min-h-full items-center justify-center p-4">
        <div id="folderShareModalOverlay" class="modal-overlay fixed inset-0 bg-black/50 backdrop-blur-sm" aria-hidden="true"></div>
        <div id="folderShareModalPanel" class="modal-panel relative w-full max-w-lg bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
            <div class="px-6 py-4 border-b border-zinc-800 flex items-center justify-between">
                <div class="min-w-0 pr-4">
                    <h3 id="folder-share-modal-title" class="text-base font-semibold text-zinc-100 flex items-center gap-2">
                        <svg class="w-4 h-4 text-violet-400 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
                        Shared with
                    </h3>
                    <p id="fsModalFolderName" class="text-xs text-zinc-400 mt-0.5 truncate">—</p>
                </div>
                <button type="button" id="folderShareModalCloseBtn" class="text-zinc-400 hover:text-zinc-200 transition-colors shrink-0">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
                </button>
            </div>
            <div id="fsModalBody" class="p-6 space-y-5">
                <div class="text-sm text-zinc-400 text-center py-6">Loading…</div>
            </div>
        </div>
    </div>
</div>

<div id="contextMenu" class="fixed hidden bg-white dark:bg-gray-800 rounded-lg shadow-xl border border-gray-200 dark:border-gray-700 py-1 min-w-[190px] z-[1000]"
     data-fm-slug="<?php echo htmlspecialchars($userStorageSlug, ENT_QUOTES, 'UTF-8'); ?>">
    <button id="contextMenuOpen" class="w-full text-left px-4 py-2.5 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 flex items-center gap-3 transition-colors">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 7l5 5m0 0l-5 5m5-5H6"/></svg>
        <span>Open</span>
    </button>
    <button id="contextMenuRename" class="w-full text-left px-4 py-2.5 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 flex items-center gap-3 transition-colors">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z"/></svg>
        <span>Rename</span>
    </button>
    <?php if ($canShareToUsers): ?>
    <button id="contextMenuShare" class="w-full text-left px-4 py-2.5 text-sm text-violet-700 dark:text-violet-300 hover:bg-violet-50 dark:hover:bg-violet-900/20 flex items-center gap-3 transition-colors hidden">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8.684 13.342C9.122 12.511 10 12 11 12h6a2 2 0 012 2v5m-9-7l5-5m0 0l5 5m-5-5v12M5 19h7"/></svg>
        <span>Share File</span>
    </button>
    <button id="contextMenuFolderShare" class="w-full text-left px-4 py-2.5 text-sm text-violet-700 dark:text-violet-300 hover:bg-violet-50 dark:hover:bg-violet-900/20 flex items-center gap-3 transition-colors hidden">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
        <span>Shared with</span>
    </button>
    <?php endif; ?>
    <div class="border-t border-gray-200 dark:border-gray-700 my-1"></div>
    <button id="contextMenuDelete" class="w-full text-left px-4 py-2.5 text-sm text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-900/20 flex items-center gap-3 transition-colors">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>
        <span>Delete</span>
    </button>
</div>

<script>
(function () {
    const searchInput = document.getElementById('fileSearch');
    const toggleViewBtn = document.getElementById('toggleViewBtn');
    const fileGrid = document.getElementById('fileGrid');
    const fileList = document.getElementById('fileList');
    const uploadInput = document.getElementById('uploadFilesInput');
    const uploadForm = document.getElementById('uploadForm');
    const uploadBtn = document.getElementById('uploadBtn');
    const newFolderBtn = document.getElementById('newFolderBtn');
    const manageFolderIconsBtn = document.getElementById('manageFolderIconsBtn');
    const createFolderModal = document.getElementById('createFolderModal');
    const createFolderModalOverlay = document.getElementById('createFolderModalOverlay');
    const createFolderModalPanel = document.getElementById('createFolderModalPanel');
    const createFolderCancelBtn = document.getElementById('createFolderCancelBtn');
    const createFolderForm = document.getElementById('createFolderForm');
    const createFolderNameInput = document.getElementById('createFolderNameInput');
    const createFolderNameCheck = document.getElementById('createFolderNameCheck');
    const createFolderSubmitBtn = document.getElementById('createFolderSubmitBtn');
    const manageFolderIconsModal = document.getElementById('manageFolderIconsModal');
    const manageFolderIconsOverlay = document.getElementById('manageFolderIconsOverlay');
    const manageFolderIconsPanel = document.getElementById('manageFolderIconsPanel');
    const manageFolderIconsCloseBtn = document.getElementById('manageFolderIconsCloseBtn');
    const deleteFolderIconModal = document.getElementById('deleteFolderIconModal');
    const deleteFolderIconOverlay = document.getElementById('deleteFolderIconOverlay');
    const deleteFolderIconPanel = document.getElementById('deleteFolderIconPanel');
    const deleteFolderIconCloseBtn = document.getElementById('deleteFolderIconCloseBtn');
    const deleteFolderIconCancelBtn = document.getElementById('deleteFolderIconCancelBtn');
    const deleteFolderIconConfirmBtn = document.getElementById('deleteFolderIconConfirmBtn');
    const deleteFolderIconName = document.getElementById('deleteFolderIconName');
    const deleteFolderIconForm = document.getElementById('deleteFolderIconForm');
    const deleteFolderIconKeyInput = document.getElementById('deleteFolderIconKeyInput');
    const renameItemForm = document.getElementById('renameItemForm');
    const renameOldNameInput = document.getElementById('renameOldNameInput');
    const renameNewNameInput = document.getElementById('renameNewNameInput');
    const deleteItemForm = document.getElementById('deleteItemForm');
    const deleteItemNameInput = document.getElementById('deleteItemNameInput');
    const deleteItemModal = document.getElementById('deleteItemModal');
    const deleteItemOverlay = document.getElementById('deleteItemOverlay');
    const deleteItemPanel = document.getElementById('deleteItemPanel');
    const deleteItemCloseBtn = document.getElementById('deleteItemCloseBtn');
    const deleteItemCancelBtn = document.getElementById('deleteItemCancelBtn');
    const deleteItemConfirmBtn = document.getElementById('deleteItemConfirmBtn');
    const deleteItemNameLabel = document.getElementById('deleteItemNameLabel');
    const filePreviewModal = document.getElementById('filePreviewModal');
    const filePreviewOverlay = document.getElementById('filePreviewOverlay');
    const filePreviewPanel = document.getElementById('filePreviewPanel');
    const filePreviewCloseBtn = document.getElementById('filePreviewCloseBtn');
    const filePreviewName = document.getElementById('filePreviewName');
    const filePreviewBody = document.getElementById('filePreviewBody');
    const filePreviewDownloadBtn = document.getElementById('filePreviewDownloadBtn');
    const filePreviewOpenBtn = document.getElementById('filePreviewOpenBtn');
    const contextMenu = document.getElementById('contextMenu');
    const contextMenuOpen = document.getElementById('contextMenuOpen');
    const contextMenuRename = document.getElementById('contextMenuRename');
    const contextMenuShare = document.getElementById('contextMenuShare');
    const contextMenuFolderShare = document.getElementById('contextMenuFolderShare');
    const contextMenuDelete = document.getElementById('contextMenuDelete');
    const fmSlug = contextMenu ? (contextMenu.getAttribute('data-fm-slug') || '') : '';
    const shareFileModal = document.getElementById('shareFileModal');
    const shareFileOverlay = document.getElementById('shareFileOverlay');
    const shareFilePanel = document.getElementById('shareFilePanel');
    const shareFileForm = document.getElementById('shareFileForm');
    const shareFileCancelBtn = document.getElementById('shareFileCancelBtn');
    const shareFileItemNameInput = document.getElementById('shareFileItemNameInput');
    const shareFileNameLabel = document.getElementById('shareFileNameLabel');
    const shareFileReceiverSelect = document.getElementById('shareFileReceiverSelect');
    const shareFileReceiverInputs = document.getElementById('shareFileReceiverInputs');
    const shareFileSelectedCount = document.getElementById('shareFileSelectedCount');
    const shareFileUserSearch = document.getElementById('shareFileUserSearch');
    const shareUserOptions = Array.from(document.querySelectorAll('.share-user-option'));
    const existingFolderNames = new Set(
        Array.from(document.querySelectorAll('.storage-item[data-item-type="folder"], .storage-item-list[data-item-type="folder"]'))
            .map((el) => (el.getAttribute('data-item-name') || '').trim().toLowerCase())
            .filter((name) => name !== '')
    );
    const shareRememberKey = 'itsuite_share_selected_users_<?php echo (int) $currentUserId; ?>';

    let contextTarget = null;
    const selectedShareUserIds = new Set();
    let currentPreviewUrl = '';
    let currentPreviewName = '';

    function syncShareReceiverInputs() {
        if (!shareFileReceiverInputs) return;
        shareFileReceiverInputs.innerHTML = '';
        selectedShareUserIds.forEach((uid) => {
            const input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'receiver_ids[]';
            input.value = uid;
            shareFileReceiverInputs.appendChild(input);
        });
        if (shareFileReceiverSelect) {
            const first = selectedShareUserIds.values().next();
            shareFileReceiverSelect.value = first.done ? '' : String(first.value);
        }
        if (shareFileSelectedCount) {
            shareFileSelectedCount.textContent = String(selectedShareUserIds.size);
        }
        try {
            localStorage.setItem(shareRememberKey, JSON.stringify(Array.from(selectedShareUserIds)));
        } catch (err) {
            // Ignore storage errors.
        }
    }

    function loadRememberedShareUsers() {
        selectedShareUserIds.clear();
        try {
            const raw = localStorage.getItem(shareRememberKey);
            if (!raw) return;
            const parsed = JSON.parse(raw);
            if (!Array.isArray(parsed)) return;
            const validUserIds = new Set(shareUserOptions.map((btn) => (btn.getAttribute('data-user-id') || '').trim()).filter((v) => v !== ''));
            parsed.forEach((uid) => {
                const v = String(uid || '').trim();
                if (v !== '' && validUserIds.has(v)) {
                    selectedShareUserIds.add(v);
                }
            });
        } catch (err) {
            // Ignore parse/storage errors.
        }
    }

    function refreshShareSelectedUI() {
        shareUserOptions.forEach((btn) => {
            const uid = (btn.getAttribute('data-user-id') || '').trim();
            const isSelected = uid !== '' && selectedShareUserIds.has(uid);
            btn.classList.toggle('bg-violet-500/15', isSelected);
            btn.classList.toggle('ring-1', isSelected);
            btn.classList.toggle('ring-violet-500/45', isSelected);
            btn.querySelector('.share-user-selected-icon')?.classList.toggle('hidden', !isSelected);
        });
    }

    function hideContextMenu() {
        if (!contextMenu) return;
        contextMenu.classList.add('hidden');
        contextTarget = null;
    }

    function showContextMenu(event, target) {
        if (!contextMenu || !target) return;
        contextTarget = target;
        const itemType = (target.getAttribute('data-item-type') || '').toLowerCase();
        if (contextMenuShare) {
            contextMenuShare.classList.toggle('hidden', itemType !== 'file');
        }
        if (contextMenuFolderShare) {
            contextMenuFolderShare.classList.toggle('hidden', itemType !== 'folder');
        }
        contextMenu.classList.remove('hidden');
        contextMenu.style.left = event.clientX + 'px';
        contextMenu.style.top = event.clientY + 'px';
        const menuRect = contextMenu.getBoundingClientRect();
        const maxX = window.innerWidth - menuRect.width - 10;
        const maxY = window.innerHeight - menuRect.height - 10;
        contextMenu.style.left = Math.max(8, Math.min(event.clientX, maxX)) + 'px';
        contextMenu.style.top = Math.max(8, Math.min(event.clientY, maxY)) + 'px';
    }

    function applySearch() {
        const term = (searchInput?.value || '').trim().toLowerCase();
        document.querySelectorAll('.fm-item, .fm-item-list').forEach((el) => {
            const haystack = (el.getAttribute('data-search') || '').toLowerCase();
            el.style.display = (term === '' || haystack.includes(term)) ? '' : 'none';
        });
    }

    function setViewMode(mode) {
        const useList = mode === 'list';
        if (useList) {
            fileGrid?.classList.add('hidden');
            fileList?.classList.remove('hidden');
            if (toggleViewBtn) toggleViewBtn.textContent = 'Grid view';
        } else {
            fileList?.classList.add('hidden');
            fileGrid?.classList.remove('hidden');
            if (toggleViewBtn) toggleViewBtn.textContent = 'List view';
        }
        document.documentElement.setAttribute('data-fm-view', useList ? 'list' : 'grid');
        localStorage.setItem('itsuite_file_manager_view', useList ? 'list' : 'grid');
    }

    searchInput?.addEventListener('input', applySearch);

    toggleViewBtn?.addEventListener('click', () => {
        const currentIsList = !fileList?.classList.contains('hidden');
        setViewMode(currentIsList ? 'grid' : 'list');
        applySearch();
    });

    uploadBtn?.addEventListener('click', () => {
        uploadInput?.click();
    });

    uploadInput?.addEventListener('change', () => {
        if (!uploadInput.files || uploadInput.files.length === 0) {
            return;
        }
        uploadForm?.submit();
    });

    function refreshFolderIconChoices() {
        document.querySelectorAll('#folderIconGrid label').forEach((label) => {
            const radio = label.querySelector('input[type="radio"]');
            const box = label.querySelector('.folder-icon-choice');
            if (!radio || !box) return;
            if (radio.checked) {
                box.classList.add('border-blue-500', 'bg-blue-900/20');
                box.classList.remove('border-zinc-600', 'bg-zinc-900/60');
            } else {
                box.classList.remove('border-blue-500', 'bg-blue-900/20');
                box.classList.add('border-zinc-600', 'bg-zinc-900/60');
            }
        });
    }

    document.querySelectorAll('#folderIconGrid input[type="radio"]').forEach((radio) => {
        radio.addEventListener('change', refreshFolderIconChoices);
    });

    function openCreateFolderModal() {
        if (!createFolderModal || !createFolderModalOverlay || !createFolderModalPanel || !createFolderNameInput) return;
        createFolderModal.classList.remove('modal-hidden');
        createFolderModalOverlay.classList.remove('closing');
        createFolderModalPanel.classList.remove('closing');
        createFolderModalOverlay.classList.add('modal-overlay');
        createFolderModalPanel.classList.add('modal-panel');
        createFolderNameInput.value = '';
        const defaultIcon = document.querySelector('#folderIconGrid input[value="blue"]');
        if (defaultIcon instanceof HTMLInputElement) defaultIcon.checked = true;
        if (createFolderNameCheck) {
            createFolderNameCheck.textContent = 'Folder name must be unique in this location.';
            createFolderNameCheck.className = 'mt-1 text-xs text-zinc-500';
        }
        if (createFolderSubmitBtn) {
            createFolderSubmitBtn.disabled = false;
            createFolderSubmitBtn.classList.remove('opacity-50', 'cursor-not-allowed');
        }
        refreshFolderIconChoices();
        setTimeout(() => createFolderNameInput.focus(), 20);
    }

    function closeCreateFolderModal() {
        if (!createFolderModal || !createFolderModalOverlay || !createFolderModalPanel) return;
        createFolderModalOverlay.classList.add('closing');
        createFolderModalPanel.classList.add('closing');
        setTimeout(() => {
            createFolderModal.classList.add('modal-hidden');
            createFolderModalOverlay.classList.remove('closing', 'modal-overlay');
            createFolderModalPanel.classList.remove('closing', 'modal-panel');
        }, 250);
    }

    function openManageFolderIconsModal() {
        if (!manageFolderIconsModal || !manageFolderIconsOverlay || !manageFolderIconsPanel) return;
        manageFolderIconsModal.classList.remove('modal-hidden');
        manageFolderIconsOverlay.classList.remove('closing');
        manageFolderIconsPanel.classList.remove('closing');
        manageFolderIconsOverlay.classList.add('modal-overlay');
        manageFolderIconsPanel.classList.add('modal-panel');
    }

    function closeManageFolderIconsModal() {
        if (!manageFolderIconsModal || !manageFolderIconsOverlay || !manageFolderIconsPanel) return;
        manageFolderIconsOverlay.classList.add('closing');
        manageFolderIconsPanel.classList.add('closing');
        setTimeout(() => {
            manageFolderIconsModal.classList.add('modal-hidden');
            manageFolderIconsOverlay.classList.remove('closing', 'modal-overlay');
            manageFolderIconsPanel.classList.remove('closing', 'modal-panel');
        }, 250);
    }

    function openDeleteFolderIconModal(iconKey, iconLabel) {
        if (!deleteFolderIconModal || !deleteFolderIconOverlay || !deleteFolderIconPanel || !deleteFolderIconKeyInput) return;
        deleteFolderIconKeyInput.value = (iconKey || '').trim();
        if (deleteFolderIconName) {
            deleteFolderIconName.textContent = iconLabel || iconKey || '—';
        }
        deleteFolderIconModal.classList.remove('modal-hidden');
        deleteFolderIconOverlay.classList.remove('closing');
        deleteFolderIconPanel.classList.remove('closing');
        deleteFolderIconOverlay.classList.add('modal-overlay');
        deleteFolderIconPanel.classList.add('modal-panel');
    }

    function closeDeleteFolderIconModal() {
        if (!deleteFolderIconModal || !deleteFolderIconOverlay || !deleteFolderIconPanel) return;
        deleteFolderIconOverlay.classList.add('closing');
        deleteFolderIconPanel.classList.add('closing');
        setTimeout(() => {
            deleteFolderIconModal.classList.add('modal-hidden');
            deleteFolderIconOverlay.classList.remove('closing', 'modal-overlay');
            deleteFolderIconPanel.classList.remove('closing', 'modal-panel');
        }, 250);
    }

    function openDeleteItemModal(itemName) {
        if (!deleteItemModal || !deleteItemOverlay || !deleteItemPanel || !deleteItemNameInput) return;
        deleteItemNameInput.value = itemName;
        if (deleteItemNameLabel) {
            deleteItemNameLabel.textContent = itemName || '—';
        }
        deleteItemModal.classList.remove('modal-hidden');
        deleteItemOverlay.classList.remove('closing');
        deleteItemPanel.classList.remove('closing');
        deleteItemOverlay.classList.add('modal-overlay');
        deleteItemPanel.classList.add('modal-panel');
    }

    function closeDeleteItemModal() {
        if (!deleteItemModal || !deleteItemOverlay || !deleteItemPanel) return;
        deleteItemOverlay.classList.add('closing');
        deleteItemPanel.classList.add('closing');
        setTimeout(() => {
            deleteItemModal.classList.add('modal-hidden');
            deleteItemOverlay.classList.remove('closing', 'modal-overlay');
            deleteItemPanel.classList.remove('closing', 'modal-panel');
        }, 250);
    }

    function getFileExtension(itemName, fallbackExtension) {
        const fallback = (fallbackExtension || '').trim().toLowerCase();
        if (fallback !== '') return fallback;
        const name = (itemName || '').trim();
        const idx = name.lastIndexOf('.');
        if (idx === -1 || idx === name.length - 1) return '';
        return name.slice(idx + 1).toLowerCase();
    }

    function openFilePreviewModal(itemName, fileUrl, itemExtension) {
        if (!filePreviewModal || !filePreviewOverlay || !filePreviewPanel || !filePreviewBody || !filePreviewName) {
            if (fileUrl) window.open(fileUrl, '_blank', 'noopener');
            return;
        }
        const extension = getFileExtension(itemName, itemExtension);
        const imageExts = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'tif', 'tiff']);
        const textExts = new Set(['txt', 'csv', 'json', 'xml', 'log', 'md']);
        const iframeExts = new Set(['pdf', 'html', 'htm']);
        currentPreviewUrl = fileUrl || '';
        currentPreviewName = itemName || 'file';
        filePreviewName.textContent = currentPreviewName;
        filePreviewBody.innerHTML = '';
        // reset layout classes to base state
        filePreviewBody.style.cssText = '';
        filePreviewBody.className = 'w-full rounded-xl border border-zinc-800 bg-zinc-900/60 overflow-hidden';

        if (currentPreviewUrl === '') {
            filePreviewBody.style.cssText = 'height:60vh;display:flex;align-items:center;justify-content:center';
            filePreviewBody.innerHTML = '<div class="text-sm text-red-300 px-4">Preview is unavailable for this file.</div>';
        } else if (imageExts.has(extension)) {
            filePreviewBody.style.cssText = 'min-height:20vh;max-height:60vh;display:flex;align-items:center;justify-content:center;padding:12px';
            const image = document.createElement('img');
            image.src = currentPreviewUrl;
            image.alt = currentPreviewName;
            image.style.cssText = 'max-width:100%;max-height:56vh;object-fit:contain;border-radius:8px';
            image.onerror = function () {
                filePreviewBody.innerHTML = '<div class="text-sm text-red-300 px-4">Image could not be loaded.</div>';
            };
            filePreviewBody.appendChild(image);
        } else if (textExts.has(extension)) {
            filePreviewBody.style.cssText = 'height:60vh;overflow:hidden';
            const textWrap = document.createElement('pre');
            textWrap.style.cssText = 'width:100%;height:100%;padding:1rem;font-size:0.8rem;color:#e4e4e7;overflow:auto;font-family:monospace;white-space:pre-wrap;word-break:break-all;margin:0;background:transparent;box-sizing:border-box';
            textWrap.textContent = 'Loading preview…';
            filePreviewBody.appendChild(textWrap);
            fetch(currentPreviewUrl, {credentials: 'same-origin'})
                .then(function (res) {
                    if (!res.ok) throw new Error('HTTP ' + res.status);
                    return res.text();
                })
                .then(function (text) { textWrap.textContent = text || '(empty file)'; })
                .catch(function (err) { textWrap.textContent = 'Preview unavailable: ' + (err?.message || 'error'); });
        } else if (iframeExts.has(extension)) {
            filePreviewBody.style.cssText = 'height:60vh;overflow:hidden;padding:0';
            const iframe = document.createElement('iframe');
            iframe.src = currentPreviewUrl;
            iframe.style.cssText = 'width:100%;height:100%;border:none;display:block;background:#fff';
            iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups');
            filePreviewBody.appendChild(iframe);
        } else {
            filePreviewBody.style.cssText = 'height:60vh;display:flex;align-items:center;justify-content:center';
            const wrap = document.createElement('div');
            wrap.style.cssText = 'text-align:center;padding:1.5rem';
            wrap.innerHTML = '<p style="font-size:0.875rem;color:#e4e4e7;margin:0 0 0.5rem">Preview not available for .' + (extension || 'this file type') + '</p><p style="font-size:0.75rem;color:#71717a;margin:0">Use "Open in New Tab" or "Download".</p>';
            filePreviewBody.appendChild(wrap);
        }

        filePreviewModal.classList.remove('modal-hidden');
        filePreviewOverlay.classList.remove('closing');
        filePreviewPanel.classList.remove('closing');
        filePreviewOverlay.classList.add('modal-overlay');
        filePreviewPanel.classList.add('modal-panel');
    }

    function closeFilePreviewModal() {
        if (!filePreviewModal || !filePreviewOverlay || !filePreviewPanel || !filePreviewBody) return;
        filePreviewOverlay.classList.add('closing');
        filePreviewPanel.classList.add('closing');
        setTimeout(function () {
            filePreviewModal.classList.add('modal-hidden');
            filePreviewOverlay.classList.remove('closing', 'modal-overlay');
            filePreviewPanel.classList.remove('closing', 'modal-panel');
            filePreviewBody.className = 'w-full h-[60vh] rounded-xl border border-zinc-800 bg-zinc-900/60 overflow-hidden flex items-center justify-center text-zinc-400';
            filePreviewBody.style.cssText = '';
            filePreviewBody.innerHTML = 'Select a file to preview.';
            currentPreviewUrl = '';
            currentPreviewName = '';
        }, 250);
    }

    function openShareFileModal(fileName) {
        if (!shareFileModal || !shareFileOverlay || !shareFilePanel || !shareFileItemNameInput || !shareFileNameLabel) return;
        shareFileItemNameInput.value = fileName;
        shareFileNameLabel.textContent = fileName || '—';
        if (shareFileUserSearch) {
            shareFileUserSearch.value = '';
        }
        shareUserOptions.forEach((btn) => {
            btn.classList.remove('hidden');
        });
        loadRememberedShareUsers();
        refreshShareSelectedUI();
        syncShareReceiverInputs();
        shareFileModal.classList.remove('modal-hidden');
        shareFileOverlay.classList.remove('closing');
        shareFilePanel.classList.remove('closing');
        shareFileOverlay.classList.add('modal-overlay');
        shareFilePanel.classList.add('modal-panel');
        document.documentElement.classList.add('share-modal-open');
        document.body.classList.add('share-modal-open');
    }

    function closeShareFileModal() {
        if (!shareFileModal || !shareFileOverlay || !shareFilePanel) return;
        shareFileOverlay.classList.add('closing');
        shareFilePanel.classList.add('closing');
        setTimeout(() => {
            shareFileModal.classList.add('modal-hidden');
            shareFileOverlay.classList.remove('closing', 'modal-overlay');
            shareFilePanel.classList.remove('closing', 'modal-panel');
            document.documentElement.classList.remove('share-modal-open');
            document.body.classList.remove('share-modal-open');
        }, 250);
    }

    newFolderBtn?.addEventListener('click', () => {
        openCreateFolderModal();
    });
    manageFolderIconsBtn?.addEventListener('click', openManageFolderIconsModal);
    manageFolderIconsCloseBtn?.addEventListener('click', closeManageFolderIconsModal);
    manageFolderIconsOverlay?.addEventListener('click', closeManageFolderIconsModal);
    document.querySelectorAll('.delete-folder-icon-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            const iconKey = btn.getAttribute('data-icon-key') || '';
            const iconLabel = btn.getAttribute('data-icon-label') || iconKey;
            if (!iconKey) return;
            openDeleteFolderIconModal(iconKey, iconLabel);
        });
    });
    deleteFolderIconCloseBtn?.addEventListener('click', closeDeleteFolderIconModal);
    deleteFolderIconCancelBtn?.addEventListener('click', closeDeleteFolderIconModal);
    deleteFolderIconOverlay?.addEventListener('click', closeDeleteFolderIconModal);
    deleteFolderIconConfirmBtn?.addEventListener('click', () => {
        if (!deleteFolderIconForm || !deleteFolderIconKeyInput || deleteFolderIconKeyInput.value.trim() === '') return;
        deleteFolderIconForm.submit();
    });
    createFolderCancelBtn?.addEventListener('click', closeCreateFolderModal);
    createFolderModalOverlay?.addEventListener('click', closeCreateFolderModal);
    deleteItemCloseBtn?.addEventListener('click', closeDeleteItemModal);
    deleteItemCancelBtn?.addEventListener('click', closeDeleteItemModal);
    deleteItemOverlay?.addEventListener('click', closeDeleteItemModal);
    deleteItemConfirmBtn?.addEventListener('click', () => {
        if (deleteItemNameInput && deleteItemForm && deleteItemNameInput.value.trim() !== '') {
            deleteItemForm.submit();
        }
    });
    filePreviewCloseBtn?.addEventListener('click', closeFilePreviewModal);
    filePreviewOverlay?.addEventListener('click', closeFilePreviewModal);
    filePreviewOpenBtn?.addEventListener('click', () => {
        if (currentPreviewUrl !== '') {
            window.open(currentPreviewUrl, '_blank', 'noopener');
        }
    });
    filePreviewDownloadBtn?.addEventListener('click', () => {
        if (currentPreviewUrl === '') return;
        const link = document.createElement('a');
        link.href = currentPreviewUrl;
        link.download = currentPreviewName || 'download';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    });
    shareFileCancelBtn?.addEventListener('click', closeShareFileModal);
    shareFileOverlay?.addEventListener('click', closeShareFileModal);
    shareFileUserSearch?.addEventListener('input', () => {
        if (!shareFileReceiverSelect) return;
        const term = (shareFileUserSearch.value || '').trim().toLowerCase();
        shareUserOptions.forEach((btn) => {
            const label = (btn.getAttribute('data-search') || '').toLowerCase();
            btn.classList.toggle('hidden', term !== '' && !label.includes(term));
        });
        refreshShareSelectedUI();
    });
    shareUserOptions.forEach((btn) => {
        btn.addEventListener('click', () => {
            const userId = (btn.getAttribute('data-user-id') || '').trim();
            if (userId === '') return;
            if (selectedShareUserIds.has(userId)) {
                selectedShareUserIds.delete(userId);
            } else {
                selectedShareUserIds.add(userId);
            }
            refreshShareSelectedUI();
            syncShareReceiverInputs();
        });
    });
    shareFileForm?.addEventListener('submit', (e) => {
        if (!shareFileReceiverSelect || !shareFileItemNameInput) return;
        if (shareFileItemNameInput.value.trim() === '' || selectedShareUserIds.size === 0) {
            e.preventDefault();
        }
    });
    function validateCreateFolderName() {
        if (!createFolderNameInput) return true;
        const value = createFolderNameInput.value.trim();
        const normalized = value.toLowerCase();
        let isValid = true;
        let message = 'Folder name must be unique in this location.';
        let messageClass = 'mt-1 text-xs text-zinc-500';

        if (value === '') {
            isValid = false;
            message = 'Folder name is required.';
            messageClass = 'mt-1 text-xs text-red-400';
        } else if (/[\\\/:*?"<>|]/.test(value)) {
            isValid = false;
            message = 'Invalid characters: \\ / : * ? " < > |';
            messageClass = 'mt-1 text-xs text-red-400';
        } else if (existingFolderNames.has(normalized)) {
            isValid = false;
            message = 'Folder name already exists.';
            messageClass = 'mt-1 text-xs text-red-400';
        } else {
            message = 'Folder name is available.';
            messageClass = 'mt-1 text-xs text-emerald-400';
        }

        if (createFolderNameCheck) {
            createFolderNameCheck.textContent = message;
            createFolderNameCheck.className = messageClass;
        }
        if (createFolderSubmitBtn) {
            createFolderSubmitBtn.disabled = !isValid;
            if (isValid) {
                createFolderSubmitBtn.classList.remove('opacity-50', 'cursor-not-allowed');
            } else {
                createFolderSubmitBtn.classList.add('opacity-50', 'cursor-not-allowed');
            }
        }
        return isValid;
    }

    createFolderNameInput?.addEventListener('input', validateCreateFolderName);

    createFolderForm?.addEventListener('submit', (e) => {
        if (!createFolderNameInput || createFolderNameInput.value.trim() === '') {
            e.preventDefault();
            return;
        }
        if (!validateCreateFolderName()) {
            e.preventDefault();
            return;
        }
        createFolderNameInput.value = createFolderNameInput.value.trim();
    });

    document.querySelectorAll('.storage-item, .storage-item-list').forEach((item) => {
        item.addEventListener('contextmenu', (event) => {
            event.preventDefault();
            showContextMenu(event, item);
        });
    });

    document.querySelectorAll('.storage-item, .storage-item-list').forEach((item) => {
        item.addEventListener('click', (event) => {
            if (event.defaultPrevented || event.button !== 0) return;
            if (!item) return;
            const itemType = (item.getAttribute('data-item-type') || '').toLowerCase();
            const openUrl = item.getAttribute('data-open-url') || '';
            if (openUrl === '') return;
            if (itemType === 'folder') {
                window.location.href = openUrl;
                return;
            }
            if (itemType === 'file') {
                const itemName = item.getAttribute('data-item-name') || '';
                const itemExtension = item.getAttribute('data-item-extension') || '';
                openFilePreviewModal(itemName, openUrl, itemExtension);
            }
        });
    });

    contextMenuOpen?.addEventListener('click', () => {
        if (!contextTarget) return;
        const itemType = (contextTarget.getAttribute('data-item-type') || '').toLowerCase();
        const openUrl = contextTarget.getAttribute('data-open-url') || '';
        if (openUrl !== '' && itemType === 'folder') {
            window.location.href = openUrl;
        } else if (openUrl !== '' && itemType === 'file') {
            const itemName = contextTarget.getAttribute('data-item-name') || '';
            const itemExtension = contextTarget.getAttribute('data-item-extension') || '';
            openFilePreviewModal(itemName, openUrl, itemExtension);
        }
        hideContextMenu();
    });

    contextMenuRename?.addEventListener('click', () => {
        if (!contextTarget) return;
        const oldName = contextTarget.getAttribute('data-item-name') || '';
        if (oldName === '') return;
        const newName = prompt('Rename item', oldName);
        if (!newName || newName.trim() === '' || newName.trim() === oldName) {
            hideContextMenu();
            return;
        }
        renameOldNameInput.value = oldName;
        renameNewNameInput.value = newName.trim();
        renameItemForm.submit();
    });

    contextMenuDelete?.addEventListener('click', () => {
        if (!contextTarget) return;
        const itemName = contextTarget.getAttribute('data-item-name') || '';
        if (itemName === '') return;
        openDeleteItemModal(itemName);
        hideContextMenu();
    });

    contextMenuShare?.addEventListener('click', () => {
        if (!contextTarget) return;
        const itemType = (contextTarget.getAttribute('data-item-type') || '').toLowerCase();
        const itemName = contextTarget.getAttribute('data-item-name') || '';
        if (itemType !== 'file' || itemName === '') {
            hideContextMenu();
            return;
        }
        openShareFileModal(itemName);
        hideContextMenu();
    });

    // ── Folder Share ("Shared with") modal ──────────────────────────────────
    const folderShareModal        = document.getElementById('folderShareModal');
    const folderShareModalOverlay = document.getElementById('folderShareModalOverlay');
    const folderShareModalPanel   = document.getElementById('folderShareModalPanel');
    const folderShareModalClose   = document.getElementById('folderShareModalCloseBtn');
    const fsModalFolderName       = document.getElementById('fsModalFolderName');
    const fsModalBody             = document.getElementById('fsModalBody');

    let fsCurrentShareId = 0;

    function openFolderShareModal() {
        if (!folderShareModal) return;
        folderShareModal.classList.remove('modal-hidden');
        folderShareModalOverlay?.classList.add('modal-overlay');
        folderShareModalPanel?.classList.add('modal-panel');
    }

    function closeFolderShareModal() {
        if (!folderShareModal) return;
        folderShareModalOverlay?.classList.add('closing');
        folderShareModalPanel?.classList.add('closing');
        setTimeout(function () {
            folderShareModal.classList.add('modal-hidden');
            folderShareModalOverlay?.classList.remove('closing', 'modal-overlay');
            folderShareModalPanel?.classList.remove('closing', 'modal-panel');
            if (fsModalBody) fsModalBody.innerHTML = '<div class="text-sm text-zinc-400 text-center py-6">Loading…</div>';
            fsCurrentShareId = 0;
        }, 250);
    }

    folderShareModalClose?.addEventListener('click', closeFolderShareModal);
    folderShareModalOverlay?.addEventListener('click', closeFolderShareModal);

    function renderFsModal(data) {
        if (!fsModalBody) return;
        const share    = data.share;
        const members  = data.members || [];
        const allUsers = data.available_users || [];
        const isPrivate = share ? share.share_type === 'private' : false;
        fsCurrentShareId = share ? parseInt(share.share_id, 10) : 0;

        let html = '';

        // Share type badge
        if (share) {
            html += '<div class="flex items-center gap-2 mb-1">';
            if (isPrivate) {
                html += '<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-amber-500/15 border border-amber-500/30 text-amber-300">'
                      + '<svg class="w-3 h-3" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/></svg>'
                      + 'Private (AES-256 Encrypted)</span>';
            } else {
                html += '<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">'
                      + '<svg class="w-3 h-3" fill="currentColor" viewBox="0 0 20 20"><path d="M10 12a2 2 0 100-4 2 2 0 000 4z"/><path fill-rule="evenodd" d="M.458 10C1.732 5.943 5.522 3 10 3s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S1.732 14.057.458 10zM14 10a4 4 0 11-8 0 4 4 0 018 0z" clip-rule="evenodd"/></svg>'
                      + 'Public</span>';
            }
            html += '</div>';
        } else {
            html += '<p class="text-sm text-zinc-400 mb-3">This folder is not shared yet. To share it, right-click and use "Create Folder" with sharing enabled, or add members below to create a public share.</p>';
        }

        // Members list
        html += '<div><p class="text-xs font-semibold text-zinc-400 uppercase tracking-wide mb-2">Members (' + members.length + ')</p>';
        if (members.length === 0) {
            html += '<p class="text-sm text-zinc-500 italic">No members yet.</p>';
        } else {
            html += '<ul class="space-y-1.5" id="fsMemberList">';
            members.forEach(function (m) {
                html += '<li class="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-white/5">'
                      + '<div class="min-w-0"><p class="text-sm text-zinc-100 truncate">' + escHtml(m.username) + '</p>'
                      + '<p class="text-xs text-zinc-400 truncate">' + escHtml(m.email || '') + '</p></div>'
                      + '<button type="button" class="fs-remove-member shrink-0 text-xs text-red-400 hover:text-red-300 border border-red-500/30 hover:border-red-400 rounded px-2 py-0.5 transition-colors" data-uid="' + parseInt(m.user_id, 10) + '">Remove</button>'
                      + '</li>';
            });
            html += '</ul>';
        }
        html += '</div>';

        // Send code button (private only)
        if (share && isPrivate && members.length > 0) {
            html += '<div class="pt-1">'
                  + '<button type="button" id="fsSendCodeBtn" class="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-amber-300 border border-amber-500/40 rounded-xl hover:bg-amber-500/10 hover:border-amber-400 transition-colors">'
                  + '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z"/></svg>'
                  + '<span id="fsSendCodeLabel">Generate &amp; Send New Code to All Members</span>'
                  + '</button>'
                  + '</div>';
        }

        // Add member section
        if (allUsers.length > 0) {
            const memberIds = new Set(members.map(function (m) { return String(m.user_id); }));
            const nonMembers = allUsers.filter(function (u) { return !memberIds.has(String(u.user_id)); });
            if (nonMembers.length > 0) {
                html += '<div class="border-t border-zinc-800 pt-4">'
                      + '<p class="text-xs font-semibold text-zinc-400 uppercase tracking-wide mb-2">Add Member</p>'
                      + '<input type="text" id="fsUserSearch" placeholder="Search users…" class="block w-full px-3 py-2 mb-2 text-sm border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 placeholder-zinc-500 focus:ring-2 focus:ring-violet-500 focus:border-violet-500">'
                      + '<div id="fsUserList" class="space-y-1 max-h-40 overflow-y-auto">';
                nonMembers.forEach(function (u) {
                    html += '<button type="button" class="fs-add-user w-full text-left flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-white/5 transition-colors" data-uid="' + parseInt(u.user_id, 10) + '" data-search="' + escHtml((u.username || '').toLowerCase()) + '">'
                          + '<div class="min-w-0 flex-1"><p class="text-sm text-zinc-100 truncate">' + escHtml(u.username) + '</p><p class="text-xs text-zinc-400 truncate">' + escHtml(u.email || '') + '</p></div>'
                          + '<span class="text-xs text-violet-400 shrink-0">+ Add</span>'
                          + '</button>';
                });
                html += '</div></div>';
            }
        }

        fsModalBody.innerHTML = html;

        // Wire up events
        document.querySelectorAll('.fs-remove-member').forEach(function (btn) {
            btn.addEventListener('click', function () {
                const uid = parseInt(btn.getAttribute('data-uid'), 10);
                if (!fsCurrentShareId || !uid) return;
                btn.disabled = true;
                btn.textContent = '…';
                const fd = new FormData();
                fd.append('share_id', fsCurrentShareId);
                fd.append('user_id', uid);
                fetch('<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=file-manager&fm_ajax=remove_folder_share_member', {method:'POST',body:fd,credentials:'same-origin'})
                    .then(function(r){return r.json();})
                    .then(function(d){ if (d.ok) { renderFsModal(Object.assign(data, {members: d.members})); } else { alert(d.error || 'Error'); btn.disabled = false; btn.textContent = 'Remove'; } })
                    .catch(function(){ btn.disabled = false; btn.textContent = 'Remove'; });
            });
        });

        const fsSendCodeBtn = document.getElementById('fsSendCodeBtn');
        if (fsSendCodeBtn) {
            fsSendCodeBtn.addEventListener('click', function () {
                const lbl = document.getElementById('fsSendCodeLabel');
                fsSendCodeBtn.disabled = true;
                if (lbl) lbl.textContent = 'Sending…';
                const fd = new FormData();
                fd.append('share_id', fsCurrentShareId);
                fetch('<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=file-manager&fm_ajax=send_code_to_members', {method:'POST',body:fd,credentials:'same-origin'})
                    .then(function(r){return r.json();})
                    .then(function(d){
                        if (d.ok) {
                            if (lbl) lbl.textContent = '✓ Code Sent!';
                            setTimeout(function () { fsSendCodeBtn.disabled = false; if (lbl) lbl.textContent = 'Generate & Send New Code to All Members'; }, 4000);
                        } else {
                            alert(d.error || 'Failed to send code.');
                            fsSendCodeBtn.disabled = false;
                            if (lbl) lbl.textContent = 'Generate & Send New Code to All Members';
                        }
                    })
                    .catch(function () { fsSendCodeBtn.disabled = false; if (lbl) lbl.textContent = 'Generate & Send New Code to All Members'; });
            });
        }

        const fsUserSearch = document.getElementById('fsUserSearch');
        if (fsUserSearch) {
            fsUserSearch.addEventListener('input', function () {
                const term = fsUserSearch.value.trim().toLowerCase();
                document.querySelectorAll('.fs-add-user').forEach(function (btn) {
                    btn.style.display = (term === '' || (btn.getAttribute('data-search') || '').includes(term)) ? '' : 'none';
                });
            });
        }

        document.querySelectorAll('.fs-add-user').forEach(function (btn) {
            btn.addEventListener('click', function () {
                if (!fsCurrentShareId) { alert('This folder has no share record yet. Please share it first via Create Folder.'); return; }
                const uid = parseInt(btn.getAttribute('data-uid'), 10);
                btn.disabled = true;
                const fd = new FormData();
                fd.append('share_id', fsCurrentShareId);
                fd.append('user_id', uid);
                fetch('<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=file-manager&fm_ajax=add_folder_share_member', {method:'POST',body:fd,credentials:'same-origin'})
                    .then(function(r){return r.json();})
                    .then(function(d){ if (d.ok) { renderFsModal(Object.assign(data, {members: d.members})); } else { alert(d.error || 'Error'); btn.disabled = false; } })
                    .catch(function(){ btn.disabled = false; });
            });
        });
    }

    function escHtml(str) {
        return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    contextMenuFolderShare?.addEventListener('click', function () {
        if (!contextTarget) return;
        const itemType  = (contextTarget.getAttribute('data-item-type') || '').toLowerCase();
        const itemName  = contextTarget.getAttribute('data-item-name') || '';
        const itemPath  = contextTarget.getAttribute('data-item-path') || '';
        if (itemType !== 'folder' || itemName === '') { hideContextMenu(); return; }
        hideContextMenu();
        if (fsModalFolderName) fsModalFolderName.textContent = itemName;
        if (fsModalBody) fsModalBody.innerHTML = '<div class="text-sm text-zinc-400 text-center py-6">Loading…</div>';
        openFolderShareModal();
        const ownerPath = fmSlug + (itemPath ? '/' + itemPath : '/' + itemName);
        const fd = new FormData();
        fd.append('owner_path', ownerPath);
        fetch('<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=file-manager&fm_ajax=get_folder_share_info', {method:'POST',body:fd,credentials:'same-origin'})
            .then(function(r){return r.json();})
            .then(function(d){
                if (d.ok) { renderFsModal(d); }
                else { if (fsModalBody) fsModalBody.innerHTML = '<p class="text-sm text-red-400 text-center py-6">' + escHtml(d.error || 'Error loading share info.') + '</p>'; }
            })
            .catch(function(){ if (fsModalBody) fsModalBody.innerHTML = '<p class="text-sm text-red-400 text-center py-6">Network error.</p>'; });
    });
    // ────────────────────────────────────────────────────────────────────────

    document.addEventListener('click', (event) => {
        if (!contextMenu || contextMenu.classList.contains('hidden')) return;
        if (event.target instanceof Node && contextMenu.contains(event.target)) return;
        hideContextMenu();
    });

    window.addEventListener('resize', hideContextMenu);
    window.addEventListener('scroll', hideContextMenu);
    document.addEventListener('keydown', (event) => {
        if (event.key !== 'Escape') return;
        if (filePreviewModal && !filePreviewModal.classList.contains('modal-hidden')) {
            closeFilePreviewModal();
        }
        if (folderShareModal && !folderShareModal.classList.contains('modal-hidden')) {
            closeFolderShareModal();
        }
    });

    // ─── Folder Share: New Folder Creation Modal (sharing options) ────────────

    const shareToggleBtn          = document.getElementById('shareToggleBtn');
    const shareOptionsPanel       = document.getElementById('shareOptionsPanel');
    const shareEnabledInput       = document.getElementById('shareEnabledInput');
    const shareToggleChevron      = document.getElementById('shareToggleChevron');
    const folderShareUserSearch   = document.getElementById('folderShareUserSearch');
    const folderShareUserList     = document.getElementById('folderShareUserList');
    const folderShareReceiverInputs = document.getElementById('folderShareReceiverInputs');
    const folderShareSelectedCount  = document.getElementById('folderShareSelectedCount');
    const folderShareUserOptions  = Array.from(document.querySelectorAll('.folder-share-user-option'));
    const selectedFolderShareIds  = new Set();

    function syncFolderShareInputs() {
        if (!folderShareReceiverInputs) return;
        folderShareReceiverInputs.innerHTML = '';
        selectedFolderShareIds.forEach((uid) => {
            const inp = document.createElement('input');
            inp.type = 'hidden';
            inp.name = 'share_receiver_ids[]';
            inp.value = uid;
            folderShareReceiverInputs.appendChild(inp);
        });
        if (folderShareSelectedCount) {
            folderShareSelectedCount.textContent = String(selectedFolderShareIds.size);
        }
    }

    function refreshFolderShareUI() {
        folderShareUserOptions.forEach((btn) => {
            const uid = (btn.getAttribute('data-user-id') || '').trim();
            const sel = uid !== '' && selectedFolderShareIds.has(uid);
            btn.classList.toggle('bg-violet-500/15', sel);
            btn.querySelector('.folder-share-user-check')?.classList.toggle('hidden', !sel);
        });
    }

    shareToggleBtn?.addEventListener('click', () => {
        if (!shareOptionsPanel) return;
        const isOpen = !shareOptionsPanel.classList.contains('hidden');
        shareOptionsPanel.classList.toggle('hidden', isOpen);
        if (shareToggleChevron) shareToggleChevron.style.transform = isOpen ? '' : 'rotate(180deg)';
        if (shareEnabledInput) shareEnabledInput.value = isOpen ? '0' : '1';
    });

    folderShareUserSearch?.addEventListener('input', () => {
        const term = folderShareUserSearch.value.trim().toLowerCase();
        folderShareUserOptions.forEach((btn) => {
            const label = (btn.getAttribute('data-search') || '').toLowerCase();
            btn.classList.toggle('hidden', term !== '' && !label.includes(term));
        });
    });

    folderShareUserOptions.forEach((btn) => {
        btn.addEventListener('click', () => {
            const uid = (btn.getAttribute('data-user-id') || '').trim();
            if (!uid) return;
            if (selectedFolderShareIds.has(uid)) selectedFolderShareIds.delete(uid);
            else selectedFolderShareIds.add(uid);
            refreshFolderShareUI();
            syncFolderShareInputs();
        });
    });

    // ─── New Share Passcode Modal ─────────────────────────────────────────────

    const newShareModal          = document.getElementById('newShareModal');
    const newShareModalOverlay   = document.getElementById('newShareModalOverlay');
    const newShareModalPanel     = document.getElementById('newShareModalPanel');
    const newSharePasscodeDisplay = document.getElementById('newSharePasscodeDisplay');
    const newShareCountdown      = document.getElementById('newShareCountdown');
    const newShareEmailStatus    = document.getElementById('newShareEmailStatus');
    const newShareCopyBtn        = document.getElementById('newShareCopyBtn');
    const newShareRefreshBtn     = document.getElementById('newShareRefreshBtn');
    const newShareSendEmailBtn   = document.getElementById('newShareSendEmailBtn');

    let _nsShareId = 0;
    let _nsPasscode = '';
    let _nsCountdownTimer = null;
    let _nsExpiresAt = 0;

    function openNewShareModal(shareId) {
        if (!newShareModal) return;
        _nsShareId = shareId;
        _nsPasscode = '';
        if (newSharePasscodeDisplay) newSharePasscodeDisplay.textContent = '——';
        if (newShareEmailStatus) newShareEmailStatus.textContent = '';
        newShareModal.classList.remove('modal-hidden');
        newShareModalOverlay?.classList.add('modal-overlay');
        newShareModalPanel?.classList.add('modal-panel');
        // Auto-generate first passcode
        refreshNsPasscode();
    }

    function closeNewShareModal() {
        if (!newShareModal) return;
        clearInterval(_nsCountdownTimer);
        newShareModal.classList.add('modal-hidden');
        newShareModalOverlay?.classList.remove('modal-overlay');
        newShareModalPanel?.classList.remove('modal-panel');
        // Remove new_share param from URL without reload
        const url = new URL(window.location.href);
        url.searchParams.delete('new_share');
        history.replaceState(null, '', url.toString());
    }

    function updateNsCountdown() {
        if (!newShareCountdown) return;
        const remaining = Math.max(0, Math.floor((_nsExpiresAt - Date.now()) / 1000));
        const m = String(Math.floor(remaining / 60)).padStart(2, '0');
        const s = String(remaining % 60).padStart(2, '0');
        newShareCountdown.textContent = remaining > 0 ? `Expires in ${m}:${s}` : 'Code expired — generate a new one';
        if (remaining === 0) {
            clearInterval(_nsCountdownTimer);
            if (newSharePasscodeDisplay) newSharePasscodeDisplay.textContent = 'EXPIRED';
        }
    }

    function refreshNsPasscode() {
        if (!_nsShareId) return;
        fetch(`${window.location.pathname}?page=file-manager&fm_ajax=refresh_passcode`, {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: `share_id=${_nsShareId}`,
        })
        .then(r => r.json())
        .then(data => {
            if (data.ok) {
                _nsPasscode = data.passcode;
                if (newSharePasscodeDisplay) newSharePasscodeDisplay.textContent = data.passcode;
                _nsExpiresAt = Date.now() + (data.expires_in * 1000);
                clearInterval(_nsCountdownTimer);
                _nsCountdownTimer = setInterval(updateNsCountdown, 1000);
                updateNsCountdown();
                if (newShareEmailStatus) newShareEmailStatus.textContent = '';
            } else {
                if (newSharePasscodeDisplay) newSharePasscodeDisplay.textContent = 'Error';
                alert('Failed to generate passcode: ' + (data.error || 'Unknown error'));
            }
        })
        .catch(() => alert('Network error generating passcode.'));
    }

    newShareCopyBtn?.addEventListener('click', () => {
        if (!_nsPasscode) return;
        navigator.clipboard?.writeText(_nsPasscode).then(() => {
            if (newShareCopyBtn) newShareCopyBtn.textContent = 'Copied!';
            setTimeout(() => { if (newShareCopyBtn) newShareCopyBtn.textContent = 'Copy Code'; }, 2000);
        }).catch(() => {
            prompt('Copy this code:', _nsPasscode);
        });
    });

    newShareRefreshBtn?.addEventListener('click', refreshNsPasscode);

    newShareSendEmailBtn?.addEventListener('click', () => {
        if (!_nsShareId || !_nsPasscode) return;
        newShareSendEmailBtn.disabled = true;
        newShareSendEmailBtn.textContent = 'Sending...';
        fetch(`${window.location.pathname}?page=file-manager&fm_ajax=send_passcode_email`, {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: `share_id=${_nsShareId}`,
        })
        .then(r => r.json())
        .then(data => {
            if (data.ok) {
                if (newShareEmailStatus) {
                    newShareEmailStatus.textContent = '✓ ' + (data.message || 'Email sent successfully.');
                    newShareEmailStatus.className = 'text-xs text-emerald-400';
                }
                newShareSendEmailBtn.textContent = 'Email Sent';
            } else {
                if (newShareEmailStatus) {
                    newShareEmailStatus.textContent = '✗ ' + (data.error || 'Failed to send.');
                    newShareEmailStatus.className = 'text-xs text-red-400';
                }
                newShareSendEmailBtn.disabled = false;
                newShareSendEmailBtn.textContent = 'Send Passcode Email';
            }
        })
        .catch(() => {
            if (newShareEmailStatus) newShareEmailStatus.textContent = 'Network error.';
            newShareSendEmailBtn.disabled = false;
            newShareSendEmailBtn.textContent = 'Send Passcode Email';
        });
    });

    newShareModalOverlay?.addEventListener('click', closeNewShareModal);

    // Auto-open if new_share param is present in URL
    const urlParams = new URLSearchParams(window.location.search);
    const autoShareId = parseInt(urlParams.get('new_share') || '0', 10);
    if (autoShareId > 0) {
        openNewShareModal(autoShareId);
    }

    // ─── Passcode Verification Modal (receivers) ──────────────────────────────

    const passcodeModal         = document.getElementById('passcodeModal');
    const passcodeModalOverlay  = document.getElementById('passcodeModalOverlay');
    const passcodeModalPanel    = document.getElementById('passcodeModalPanel');
    const passcodeInput         = document.getElementById('passcodeInput');
    const passcodeError         = document.getElementById('passcodeError');
    const passcodeCancelBtn     = document.getElementById('passcodeCancelBtn');
    const passcodeSubmitBtn     = document.getElementById('passcodeSubmitBtn');

    let _pcShareId = 0;
    let _pcFileName = '';
    let _pcInline = false;

    function openPasscodeModal(shareId, fileName, inline) {
        if (!passcodeModal) return;
        _pcShareId  = shareId;
        _pcFileName = fileName;
        _pcInline   = inline;
        if (passcodeInput) passcodeInput.value = '';
        if (passcodeError) { passcodeError.textContent = ''; passcodeError.classList.add('hidden'); }
        if (passcodeSubmitBtn) { passcodeSubmitBtn.disabled = false; passcodeSubmitBtn.textContent = _pcInline ? 'Verify & Open' : 'Verify & Download'; }
        passcodeModal.classList.remove('modal-hidden');
        passcodeModalOverlay?.classList.add('modal-overlay');
        passcodeModalPanel?.classList.add('modal-panel');
        setTimeout(() => passcodeInput?.focus(), 20);
    }

    function closePasscodeModal() {
        if (!passcodeModal) return;
        passcodeModal.classList.add('modal-hidden');
        passcodeModalOverlay?.classList.remove('modal-overlay');
        passcodeModalPanel?.classList.remove('modal-panel');
    }

    passcodeCancelBtn?.addEventListener('click', closePasscodeModal);
    passcodeModalOverlay?.addEventListener('click', closePasscodeModal);

    passcodeInput?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') passcodeSubmitBtn?.click();
    });

    passcodeSubmitBtn?.addEventListener('click', () => {
        const code = (passcodeInput?.value || '').trim();
        if (!/^\d{6}$/.test(code)) {
            if (passcodeError) { passcodeError.textContent = 'Please enter a 6-digit code.'; passcodeError.classList.remove('hidden'); }
            return;
        }
        if (passcodeSubmitBtn) { passcodeSubmitBtn.disabled = true; passcodeSubmitBtn.textContent = 'Verifying...'; }
        if (passcodeError) passcodeError.classList.add('hidden');

        fetch(`${window.location.pathname}?page=file-manager&fm_ajax=verify_passcode`, {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: `share_id=${_pcShareId}&passcode=${encodeURIComponent(code)}&file_name=${encodeURIComponent(_pcFileName)}&inline=${_pcInline ? 1 : 0}`,
        })
        .then(r => r.json())
        .then(data => {
            if (data.ok && data.token) {
                closePasscodeModal();
                const dlUrl = `<?php echo rtrim(APP_URL, '/'); ?>/php/api/fm_download.php?token=${encodeURIComponent(data.token)}`;
                if (_pcInline) {
                    window.open(dlUrl, '_blank', 'noopener');
                } else {
                    const a = document.createElement('a');
                    a.href = dlUrl;
                    a.download = _pcFileName;
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                }
            } else {
                if (passcodeError) { passcodeError.textContent = data.error || 'Verification failed.'; passcodeError.classList.remove('hidden'); }
                if (passcodeSubmitBtn) { passcodeSubmitBtn.disabled = false; passcodeSubmitBtn.textContent = _pcInline ? 'Verify & Open' : 'Verify & Download'; }
            }
        })
        .catch(() => {
            if (passcodeError) { passcodeError.textContent = 'Network error. Please try again.'; passcodeError.classList.remove('hidden'); }
            if (passcodeSubmitBtn) { passcodeSubmitBtn.disabled = false; passcodeSubmitBtn.textContent = _pcInline ? 'Verify & Open' : 'Verify & Download'; }
        });
    });

    // Hook download buttons inside shared folder view (private)
    document.querySelectorAll('.sv-download-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            const shareId  = parseInt(btn.getAttribute('data-share-id') || '0', 10);
            const fileName = btn.getAttribute('data-file-name') || '';
            const inline   = btn.getAttribute('data-inline') === '1';
            openPasscodeModal(shareId, fileName, inline);
        });
    });

    // Hook download buttons inside shared folder view (public)
    document.querySelectorAll('.sv-public-download-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            const shareId  = parseInt(btn.getAttribute('data-share-id') || '0', 10);
            const fileName = btn.getAttribute('data-file-name') || '';
            const inline   = btn.getAttribute('data-inline') === '1';
            // Public: no passcode — get token directly
            fetch(`${window.location.pathname}?page=file-manager&fm_ajax=get_public_token`, {
                method: 'POST',
                headers: {'Content-Type': 'application/x-www-form-urlencoded'},
                body: `share_id=${shareId}&file_name=${encodeURIComponent(fileName)}&inline=${inline ? 1 : 0}`,
            })
            .then(r => r.json())
            .then(data => {
                if (data.ok && data.token) {
                    const dlUrl = `<?php echo rtrim(APP_URL, '/'); ?>/php/api/fm_download.php?token=${encodeURIComponent(data.token)}`;
                    if (inline) {
                        window.open(dlUrl, '_blank', 'noopener');
                    } else {
                        const a = document.createElement('a'); a.href = dlUrl; a.download = fileName;
                        document.body.appendChild(a); a.click(); document.body.removeChild(a);
                    }
                } else {
                    alert(data.error || 'Failed to download file.');
                }
            })
            .catch(() => alert('Network error.'));
        });
    });

    setViewMode(localStorage.getItem('itsuite_file_manager_view') === 'list' ? 'list' : 'grid');

    // ── Request New Code buttons (Shared with Me — private folders) ──
    document.querySelectorAll('.fm-req-code-btn').forEach(function (btn) {
        btn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            const shareId    = btn.dataset.shareId;
            const folderName = btn.dataset.folderName;
            const label      = btn.querySelector('.btn-label');

            if (btn.disabled) return;
            btn.disabled = true;
            label.textContent = 'Sending…';

            const fd = new FormData();
            fd.append('share_id', shareId);

            fetch('<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=file-manager&fm_ajax=request_new_code', {
                method: 'POST',
                body: fd,
                credentials: 'same-origin'
            })
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (data.ok) {
                    label.textContent = 'Code Sent!';
                    btn.classList.remove('text-amber-300', 'border-amber-500/40', 'hover:bg-amber-500/10', 'hover:border-amber-400');
                    btn.classList.add('text-green-400', 'border-green-500/40');
                    setTimeout(function () {
                        label.textContent = 'Request New Code';
                        btn.classList.remove('text-green-400', 'border-green-500/40');
                        btn.classList.add('text-amber-300', 'border-amber-500/40', 'hover:bg-amber-500/10', 'hover:border-amber-400');
                        btn.disabled = false;
                    }, 4000);
                } else {
                    alert(data.error || 'Failed to send code. Please try again.');
                    label.textContent = 'Request New Code';
                    btn.disabled = false;
                }
            })
            .catch(function () {
                alert('Network error. Please try again.');
                label.textContent = 'Request New Code';
                btn.disabled = false;
            });
        });
    });

})();
</script>

<style>
    html[data-fm-view="list"] #fileGrid {
        display: none !important;
    }
    html[data-fm-view="list"] #fileList {
        display: block !important;
    }
    html[data-fm-view="grid"] #fileGrid {
        display: grid !important;
    }
    html[data-fm-view="grid"] #fileList {
        display: none !important;
    }

    html, body, #mainContent {
        scrollbar-width: thin;
        scrollbar-color: rgba(161, 161, 170, 0.72) rgba(255, 255, 255, 0.08);
    }
    html::-webkit-scrollbar,
    body::-webkit-scrollbar,
    #mainContent::-webkit-scrollbar {
        width: 10px;
        height: 10px;
    }
    html::-webkit-scrollbar-track,
    body::-webkit-scrollbar-track,
    #mainContent::-webkit-scrollbar-track {
        background: rgba(255, 255, 255, 0.06);
        border-radius: 999px;
    }
    html::-webkit-scrollbar-thumb,
    body::-webkit-scrollbar-thumb,
    #mainContent::-webkit-scrollbar-thumb {
        background: linear-gradient(180deg, rgba(113, 113, 122, 0.9), rgba(82, 82, 91, 0.9));
        border-radius: 999px;
        border: 2px solid rgba(15, 23, 42, 0.35);
    }
    html::-webkit-scrollbar-thumb:hover,
    body::-webkit-scrollbar-thumb:hover,
    #mainContent::-webkit-scrollbar-thumb:hover {
        background: linear-gradient(180deg, rgba(161, 161, 170, 0.96), rgba(113, 113, 122, 0.96));
    }

    #mainContent .dashboard-glass-panel {
        background: linear-gradient(165deg, rgba(255, 255, 255, 0.03) 0%, rgba(12, 10, 24, 0.18) 55%, rgba(6, 4, 14, 0.28) 100%);
        backdrop-filter: blur(16px) saturate(1.15);
        -webkit-backdrop-filter: blur(16px) saturate(1.15);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow: 0 16px 48px rgba(0, 0, 0, 0.25), inset 0 1px 0 rgba(255, 255, 255, 0.03);
    }
    #mainContent .dashboard-search-input {
        background: rgba(255, 255, 255, 0.05);
        color: #f4f4f5;
    }
    #mainContent .dashboard-card-scroll {
        overflow: auto;
        scrollbar-width: thin;
        scrollbar-color: rgba(161, 161, 170, 0.72) rgba(255, 255, 255, 0.08);
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar {
        width: 9px;
        height: 9px;
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar-track {
        background: rgba(255, 255, 255, 0.07);
        border-radius: 999px;
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar-thumb {
        background: linear-gradient(180deg, rgba(113, 113, 122, 0.9), rgba(82, 82, 91, 0.9));
        border-radius: 999px;
        border: 2px solid rgba(17, 24, 39, 0.25);
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar-thumb:hover {
        background: linear-gradient(180deg, rgba(161, 161, 170, 0.96), rgba(113, 113, 122, 0.96));
    }
    #mainContent .dashboard-table thead tr:first-child th {
        background-color: rgba(63, 63, 70, 0.5) !important;
        color: rgba(244, 244, 245, 0.98) !important;
        border-color: rgba(255, 255, 255, 0.1) !important;
    }
    #mainContent .dashboard-table tbody tr {
        background-color: rgba(255, 255, 255, 0.02);
    }
    #mainContent .dashboard-table tbody tr:hover {
        background-color: rgba(255, 255, 255, 0.06) !important;
    }
    #mainContent .storage-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
        gap: 1.5rem;
    }
    #mainContent .storage-item {
        transition: all 0.2s;
    }
    #mainContent .storage-item-content {
        display: flex;
        flex-direction: column;
        align-items: center;
        padding: 1rem;
        border: 2px solid transparent;
        border-radius: 0.5rem;
        transition: all 0.2s;
    }
    #mainContent .storage-item:hover .storage-item-content {
        border-color: rgba(96, 165, 250, 0.7);
        background-color: rgba(255, 255, 255, 0.06);
    }
    #mainContent .storage-item[data-item-type="folder"],
    #mainContent .storage-item-list[data-item-type="folder"] {
        cursor: pointer;
    }

    html.share-modal-open #mainHeader,
    html.share-modal-open #sidebar,
    html.share-modal-open #mainFooter,
    body.share-modal-open #mainHeader,
    body.share-modal-open #sidebar,
    body.share-modal-open #mainFooter {
        filter: blur(5px);
        pointer-events: none;
        user-select: none;
        transition: filter 180ms ease;
    }

    html.share-modal-open #mainContent > .px-6,
    body.share-modal-open #mainContent > .px-6 {
        filter: blur(5px);
        pointer-events: none;
        user-select: none;
        transition: filter 180ms ease;
    }

    html.share-modal-open #shareFileModal,
    body.share-modal-open #shareFileModal {
        filter: none !important;
        pointer-events: auto !important;
    }
    #mainContent .storage-item-icon {
        width: 96px;
        height: 96px;
        display: flex;
        align-items: center;
        justify-content: center;
        margin-bottom: 0.75rem;
    }
    #mainContent .storage-item-icon.folder-icon img {
        width: 100%;
        height: 100%;
        object-fit: contain;
        filter: drop-shadow(0 8px 12px rgba(0, 0, 0, 0.22));
    }
    #mainContent .storage-item-name {
        font-size: 0.875rem;
        font-weight: 500;
        color: #f4f4f5;
        text-align: center;
        word-break: break-word;
        max-width: 100%;
    }
    #mainContent .storage-item-size {
        font-size: 0.75rem;
        color: #a1a1aa;
        margin-top: 0.25rem;
    }
    #mainContent .storage-item-list td:first-child .w-14.h-14 {
        filter: drop-shadow(0 4px 8px rgba(0, 0, 0, 0.2));
    }
    #mainContent .folder-icon-choice:hover {
        border-color: rgba(96, 165, 250, 0.8);
        background: rgba(37, 99, 235, 0.12);
    }
</style>

<?php include __DIR__ . '/../footer/footer.php'; ?>
