<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';
require_once __DIR__ . '/../php/includes/vault_mail.php';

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

if (!isCurrentUserAdmin()) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

$currentUserId = (int) $_SESSION['user_id'];

// ─── Vault DB helpers ─────────────────────────────────────────────────────────

function vaultGetDb(): PDO
{
    return Database::getInstance()->getConnection();
}

function vaultBootstrapTables(PDO $db): void
{
    $db->exec("CREATE TABLE IF NOT EXISTS vault_keys (
        key_id      INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        aes_key_hex CHAR(64) NOT NULL,
        created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $db->exec("CREATE TABLE IF NOT EXISTS vault_folders (
        folder_id   INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        parent_id   INT UNSIGNED NULL DEFAULT NULL,
        name        VARCHAR(200) NOT NULL,
        created_by  INT UNSIGNED NOT NULL,
        created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_parent (parent_id),
        INDEX idx_created_by (created_by)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $db->exec("CREATE TABLE IF NOT EXISTS vault_entries (
        entry_id     INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        folder_id    INT UNSIGNED NOT NULL,
        title_enc    TEXT NOT NULL,
        username_enc TEXT NOT NULL,
        password_enc TEXT NOT NULL,
        notes_enc    TEXT NOT NULL,
        created_by   INT UNSIGNED NOT NULL,
        created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_folder (folder_id),
        INDEX idx_created_by (created_by)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $db->exec("CREATE TABLE IF NOT EXISTS vault_otps (
        otp_id      INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        entry_id    INT UNSIGNED NOT NULL,
        user_id     INT UNSIGNED NOT NULL,
        otp_hash    VARCHAR(255) NOT NULL,
        used        TINYINT(1) NOT NULL DEFAULT 0,
        expires_at  DATETIME NOT NULL,
        created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_entry_user (entry_id, user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
}

function vaultGetOrCreateKey(PDO $db): string
{
    $row = $db->query("SELECT aes_key_hex FROM vault_keys ORDER BY key_id ASC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
    if ($row && !empty($row['aes_key_hex'])) {
        return (string) $row['aes_key_hex'];
    }
    $key = bin2hex(random_bytes(32));
    $db->prepare("INSERT INTO vault_keys (aes_key_hex) VALUES (?)")->execute([$key]);
    return $key;
}

function vaultEncrypt(string $plaintext, string $aesKeyHex): string
{
    $key        = hex2bin($aesKeyHex);
    $iv         = random_bytes(12);
    $tag        = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) {
        throw new RuntimeException('Vault AES-256-GCM encryption failed.');
    }
    return base64_encode($iv . $tag . $ciphertext);
}

function vaultDecrypt(string $encoded, string $aesKeyHex): string|false
{
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) < 28) {
        return false;
    }
    $iv         = substr($raw, 0, 12);
    $tag        = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    $key        = hex2bin($aesKeyHex);
    return openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function vaultGenerateOtp(): string
{
    return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

function vaultGetFolderTree(PDO $db, int $parentId = 0): array
{
    $stmt = $db->prepare("SELECT folder_id, parent_id, name FROM vault_folders WHERE parent_id " . ($parentId === 0 ? "IS NULL" : "= :pid") . " ORDER BY name ASC");
    if ($parentId === 0) {
        $stmt->execute();
    } else {
        $stmt->execute([':pid' => $parentId]);
    }
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $tree = [];
    foreach ($rows as $row) {
        $row['children'] = vaultGetFolderTree($db, (int) $row['folder_id']);
        $tree[] = $row;
    }
    return $tree;
}

function vaultGetFolderById(PDO $db, int $folderId): array|false
{
    $stmt = $db->prepare("SELECT folder_id, parent_id, name FROM vault_folders WHERE folder_id = ? LIMIT 1");
    $stmt->execute([$folderId]);
    return $stmt->fetch(PDO::FETCH_ASSOC);
}

function vaultGetFolderPath(PDO $db, int $folderId): array
{
    $path = [];
    $current = $folderId;
    $visited = [];
    while ($current > 0 && !in_array($current, $visited, true)) {
        $visited[] = $current;
        $folder = vaultGetFolderById($db, $current);
        if (!$folder) break;
        array_unshift($path, $folder);
        $current = (int) ($folder['parent_id'] ?? 0);
    }
    return $path;
}

function vaultGetSubfolders(PDO $db, int $parentId = 0): array
{
    $stmt = $db->prepare("SELECT folder_id, name FROM vault_folders WHERE parent_id " . ($parentId === 0 ? "IS NULL" : "= :pid") . " ORDER BY name ASC");
    if ($parentId === 0) {
        $stmt->execute();
    } else {
        $stmt->execute([':pid' => $parentId]);
    }
    return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
}

function vaultGetEntries(PDO $db, int $folderId): array
{
    $stmt = $db->prepare("SELECT entry_id, folder_id, title_enc, created_at, updated_at FROM vault_entries WHERE folder_id = ? ORDER BY created_at DESC");
    $stmt->execute([$folderId]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
}

function vaultGetEntryById(PDO $db, int $entryId): array|false
{
    $stmt = $db->prepare("SELECT * FROM vault_entries WHERE entry_id = ? LIMIT 1");
    $stmt->execute([$entryId]);
    return $stmt->fetch(PDO::FETCH_ASSOC);
}

function vaultGetUserInfo(PDO $db, int $userId): array|false
{
    $stmt = $db->prepare("SELECT user_id, username, email FROM users WHERE user_id = ? LIMIT 1");
    $stmt->execute([$userId]);
    return $stmt->fetch(PDO::FETCH_ASSOC);
}

// ─── Bootstrap DB tables ──────────────────────────────────────────────────────
try {
    $vaultDb = vaultGetDb();
    vaultBootstrapTables($vaultDb);
    $vaultKey = vaultGetOrCreateKey($vaultDb);
    $vaultDbError = '';
} catch (Throwable $e) {
    $vaultDb = null;
    $vaultKey = '';
    $vaultDbError = $e->getMessage();
}

// ─── AJAX handler — must be before any output ─────────────────────────────────
if (isset($_GET['vault_ajax'])) {
    ob_start();
    ini_set('display_errors', '0');
    try {
        header('Content-Type: application/json; charset=utf-8');
        $ajaxAction = trim((string) ($_GET['vault_ajax'] ?? ''));

        if (!($vaultDb instanceof PDO) || $vaultKey === '') {
            ob_end_clean();
            echo json_encode(['ok' => false, 'error' => 'Vault service unavailable.']);
            exit;
        }

        // ── Create folder ──────────────────────────────────────────────────────
        if ($ajaxAction === 'create_folder') {
            $name     = trim((string) ($_POST['name'] ?? ''));
            $parentId = (int) ($_POST['parent_id'] ?? 0);
            if ($name === '' || strlen($name) > 200) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid folder name.']); exit;
            }
            if ($parentId > 0 && !vaultGetFolderById($vaultDb, $parentId)) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Parent folder not found.']); exit;
            }
            $stmt = $vaultDb->prepare("INSERT INTO vault_folders (parent_id, name, created_by) VALUES (?, ?, ?)");
            $stmt->execute([$parentId > 0 ? $parentId : null, $name, $currentUserId]);
            $newId = (int) $vaultDb->lastInsertId();
            insertAuditLog($currentUserId, 'vault', 'Create Folder', "Created vault folder \"{$name}\" (ID {$newId})");
            ob_end_clean();
            echo json_encode(['ok' => true, 'folder_id' => $newId, 'name' => $name]);
            exit;
        }

        // ── Rename folder ──────────────────────────────────────────────────────
        if ($ajaxAction === 'rename_folder') {
            $folderId = (int) ($_POST['folder_id'] ?? 0);
            $name     = trim((string) ($_POST['name'] ?? ''));
            if ($folderId <= 0 || $name === '' || strlen($name) > 200) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid request.']); exit;
            }
            $folder = vaultGetFolderById($vaultDb, $folderId);
            if (!$folder) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Folder not found.']); exit;
            }
            $vaultDb->prepare("UPDATE vault_folders SET name = ? WHERE folder_id = ?")->execute([$name, $folderId]);
            insertAuditLog($currentUserId, 'vault', 'Rename Folder', "Renamed vault folder ID {$folderId} to \"{$name}\"");
            ob_end_clean();
            echo json_encode(['ok' => true]);
            exit;
        }

        // ── Delete folder ──────────────────────────────────────────────────────
        if ($ajaxAction === 'delete_folder') {
            $folderId = (int) ($_POST['folder_id'] ?? 0);
            if ($folderId <= 0) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid folder.']); exit;
            }
            $folder = vaultGetFolderById($vaultDb, $folderId);
            if (!$folder) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Folder not found.']); exit;
            }
            // Recursively delete all child folders and their entries
            $toDelete = [$folderId];
            $queue    = [$folderId];
            while ($queue) {
                $cid  = array_shift($queue);
                $kids = $vaultDb->prepare("SELECT folder_id FROM vault_folders WHERE parent_id = ?");
                $kids->execute([$cid]);
                foreach ($kids->fetchAll(PDO::FETCH_COLUMN) as $kid) {
                    $toDelete[] = (int) $kid;
                    $queue[]    = (int) $kid;
                }
            }
            $placeholders = implode(',', array_fill(0, count($toDelete), '?'));
            $vaultDb->prepare("DELETE FROM vault_otps   WHERE entry_id IN (SELECT entry_id FROM vault_entries WHERE folder_id IN ({$placeholders}))")->execute($toDelete);
            $vaultDb->prepare("DELETE FROM vault_entries WHERE folder_id IN ({$placeholders})")->execute($toDelete);
            $vaultDb->prepare("DELETE FROM vault_folders WHERE folder_id IN ({$placeholders})")->execute($toDelete);
            insertAuditLog($currentUserId, 'vault', 'Delete Folder', "Deleted vault folder \"{$folder['name']}\" (ID {$folderId}) and all contents");
            ob_end_clean();
            echo json_encode(['ok' => true]);
            exit;
        }

        // ── Create entry ───────────────────────────────────────────────────────
        if ($ajaxAction === 'create_entry') {
            $folderId = (int) ($_POST['folder_id'] ?? 0);
            $title    = trim((string) ($_POST['title']    ?? ''));
            $username = trim((string) ($_POST['username'] ?? ''));
            $password = (string) ($_POST['password'] ?? '');
            $notes    = trim((string) ($_POST['notes']   ?? ''));
            if ($folderId <= 0 || $title === '') {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Title and folder are required.']); exit;
            }
            if (!vaultGetFolderById($vaultDb, $folderId)) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Folder not found.']); exit;
            }
            $stmt = $vaultDb->prepare(
                "INSERT INTO vault_entries (folder_id, title_enc, username_enc, password_enc, notes_enc, created_by)
                 VALUES (?, ?, ?, ?, ?, ?)"
            );
            $stmt->execute([
                $folderId,
                vaultEncrypt($title,    $vaultKey),
                vaultEncrypt($username, $vaultKey),
                vaultEncrypt($password, $vaultKey),
                vaultEncrypt($notes,    $vaultKey),
                $currentUserId,
            ]);
            $newId = (int) $vaultDb->lastInsertId();
            insertAuditLog($currentUserId, 'vault', 'Create Entry', "Created vault entry \"{$title}\" (ID {$newId}) in folder ID {$folderId}");
            ob_end_clean();
            echo json_encode(['ok' => true, 'entry_id' => $newId, 'title' => $title]);
            exit;
        }

        // ── Update entry ───────────────────────────────────────────────────────
        if ($ajaxAction === 'update_entry') {
            $entryId  = (int) ($_POST['entry_id'] ?? 0);
            $title    = trim((string) ($_POST['title']    ?? ''));
            $username = trim((string) ($_POST['username'] ?? ''));
            $password = (string) ($_POST['password'] ?? '');
            $notes    = trim((string) ($_POST['notes']   ?? ''));
            if ($entryId <= 0 || $title === '') {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid entry or missing title.']); exit;
            }
            if (!vaultGetEntryById($vaultDb, $entryId)) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Entry not found.']); exit;
            }
            $vaultDb->prepare(
                "UPDATE vault_entries SET title_enc = ?, username_enc = ?, password_enc = ?, notes_enc = ? WHERE entry_id = ?"
            )->execute([
                vaultEncrypt($title,    $vaultKey),
                vaultEncrypt($username, $vaultKey),
                vaultEncrypt($password, $vaultKey),
                vaultEncrypt($notes,    $vaultKey),
                $entryId,
            ]);
            insertAuditLog($currentUserId, 'vault', 'Update Entry', "Updated vault entry ID {$entryId}");
            ob_end_clean();
            echo json_encode(['ok' => true, 'title' => $title]);
            exit;
        }

        // ── Delete entry ───────────────────────────────────────────────────────
        if ($ajaxAction === 'delete_entry') {
            $entryId = (int) ($_POST['entry_id'] ?? 0);
            if ($entryId <= 0) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid entry.']); exit;
            }
            $entry = vaultGetEntryById($vaultDb, $entryId);
            if (!$entry) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Entry not found.']); exit;
            }
            $vaultDb->prepare("DELETE FROM vault_otps    WHERE entry_id = ?")->execute([$entryId]);
            $vaultDb->prepare("DELETE FROM vault_entries WHERE entry_id = ?")->execute([$entryId]);
            insertAuditLog($currentUserId, 'vault', 'Delete Entry', "Deleted vault entry ID {$entryId}");
            ob_end_clean();
            echo json_encode(['ok' => true]);
            exit;
        }

        // ── Request OTP ────────────────────────────────────────────────────────
        if ($ajaxAction === 'request_otp') {
            $entryId = (int) ($_POST['entry_id'] ?? 0);
            if ($entryId <= 0) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid entry.']); exit;
            }
            $entry = vaultGetEntryById($vaultDb, $entryId);
            if (!$entry) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Entry not found.']); exit;
            }
            $titlePlain = vaultDecrypt((string) $entry['title_enc'], $vaultKey);
            if ($titlePlain === false) $titlePlain = '(unknown)';

            $user = vaultGetUserInfo($vaultDb, $currentUserId);
            if (!$user || trim((string) ($user['email'] ?? '')) === '') {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'No email address on your account. Contact admin.']); exit;
            }

            // Invalidate existing unused OTPs for this entry+user
            $vaultDb->prepare("UPDATE vault_otps SET used = 1 WHERE entry_id = ? AND user_id = ? AND used = 0")->execute([$entryId, $currentUserId]);

            $otp     = vaultGenerateOtp();
            $hash    = password_hash($otp, PASSWORD_BCRYPT);
            $expires = date('Y-m-d H:i:s', time() + 300); // 5 minutes
            $vaultDb->prepare(
                "INSERT INTO vault_otps (entry_id, user_id, otp_hash, used, expires_at) VALUES (?, ?, ?, 0, ?)"
            )->execute([$entryId, $currentUserId, $hash, $expires]);

            try {
                vaultSendOtpEmail($user, (string) $titlePlain, $otp);
                insertAuditLog($currentUserId, 'vault', 'Request OTP', "OTP requested for vault entry ID {$entryId} (\"{$titlePlain}\")");
                ob_end_clean();
                echo json_encode(['ok' => true, 'message' => 'OTP sent to ' . htmlspecialchars((string) $user['email'], ENT_QUOTES, 'UTF-8')]);
            } catch (Throwable $e) {
                error_log('vaultSendOtpEmail: ' . $e->getMessage());
                ob_end_clean();
                echo json_encode(['ok' => false, 'error' => 'Could not send OTP email. Check SMTP settings.']);
            }
            exit;
        }

        // ── Verify OTP ─────────────────────────────────────────────────────────
        if ($ajaxAction === 'verify_otp') {
            $entryId = (int) ($_POST['entry_id'] ?? 0);
            $otpCode = trim((string) ($_POST['otp'] ?? ''));
            if ($entryId <= 0 || $otpCode === '') {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Missing entry or OTP.']); exit;
            }
            $entry = vaultGetEntryById($vaultDb, $entryId);
            if (!$entry) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Entry not found.']); exit;
            }
            // Find the latest unused OTP for this entry+user
            $stmt = $vaultDb->prepare(
                "SELECT otp_id, otp_hash, expires_at FROM vault_otps
                 WHERE entry_id = ? AND user_id = ? AND used = 0
                 ORDER BY otp_id DESC LIMIT 1"
            );
            $stmt->execute([$entryId, $currentUserId]);
            $otpRow = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$otpRow) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'No active OTP found. Please request a new one.']); exit;
            }
            if (strtotime((string) $otpRow['expires_at']) < time()) {
                $vaultDb->prepare("UPDATE vault_otps SET used = 1 WHERE otp_id = ?")->execute([(int) $otpRow['otp_id']]);
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'OTP has expired. Please request a new one.']); exit;
            }
            if (!password_verify($otpCode, (string) $otpRow['otp_hash'])) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Incorrect OTP. Please try again.']); exit;
            }
            // Mark OTP as used immediately
            $vaultDb->prepare("UPDATE vault_otps SET used = 1 WHERE otp_id = ?")->execute([(int) $otpRow['otp_id']]);

            // Decrypt and return credentials — only sent once
            $titlePlain    = vaultDecrypt((string) $entry['title_enc'],    $vaultKey) ?: '';
            $usernamePlain = vaultDecrypt((string) $entry['username_enc'], $vaultKey) ?: '';
            $passwordPlain = vaultDecrypt((string) $entry['password_enc'], $vaultKey) ?: '';
            $notesPlain    = vaultDecrypt((string) $entry['notes_enc'],    $vaultKey) ?: '';

            insertAuditLog($currentUserId, 'vault', 'View Entry', "Viewed vault entry ID {$entryId} (\"{$titlePlain}\") via OTP");
            ob_end_clean();
            echo json_encode([
                'ok'       => true,
                'title'    => $titlePlain,
                'username' => $usernamePlain,
                'password' => $passwordPlain,
                'notes'    => $notesPlain,
            ]);
            exit;
        }

        // ── Get entry for editing (returns encrypted-then-decrypted fields for form population — no OTP needed for edit by admin) ──
        if ($ajaxAction === 'get_entry_edit') {
            $entryId = (int) ($_POST['entry_id'] ?? 0);
            if ($entryId <= 0) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Invalid entry.']); exit;
            }
            $entry = vaultGetEntryById($vaultDb, $entryId);
            if (!$entry) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Entry not found.']); exit;
            }
            ob_end_clean();
            echo json_encode([
                'ok'       => true,
                'entry_id' => $entryId,
                'title'    => vaultDecrypt((string) $entry['title_enc'],    $vaultKey) ?: '',
                'username' => vaultDecrypt((string) $entry['username_enc'], $vaultKey) ?: '',
                'password' => vaultDecrypt((string) $entry['password_enc'], $vaultKey) ?: '',
                'notes'    => vaultDecrypt((string) $entry['notes_enc'],    $vaultKey) ?: '',
                'folder_id'=> (int) $entry['folder_id'],
            ]);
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

// ─── Page data ─────────────────────────────────────────────────────────────────
$currentFolderId = (int) ($_GET['vault_folder'] ?? 0);
$folderTree      = [];
$subfolders      = [];
$entries         = [];
$breadcrumb      = [];
$currentFolder   = null;

if ($vaultDb instanceof PDO) {
    try {
        $folderTree    = vaultGetFolderTree($vaultDb);
        if ($currentFolderId > 0) {
            $currentFolder = vaultGetFolderById($vaultDb, $currentFolderId);
            if (!$currentFolder) {
                $currentFolderId = 0;
            } else {
                $breadcrumb = vaultGetFolderPath($vaultDb, $currentFolderId);
                $subfolders = vaultGetSubfolders($vaultDb, $currentFolderId);
                $rawEntries = vaultGetEntries($vaultDb, $currentFolderId);
                foreach ($rawEntries as $re) {
                    $titlePlain = vaultDecrypt((string) $re['title_enc'], $vaultKey);
                    $entries[]  = [
                        'entry_id'   => (int) $re['entry_id'],
                        'title'      => $titlePlain !== false ? $titlePlain : '(encrypted)',
                        'created_at' => (string) $re['created_at'],
                        'updated_at' => (string) $re['updated_at'],
                    ];
                }
            }
        } else {
            $subfolders = vaultGetSubfolders($vaultDb, 0);
        }
    } catch (Throwable $e) {
        $vaultDbError = $e->getMessage();
    }
}

// ─── Page HTML ─────────────────────────────────────────────────────────────────
include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
$h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
?>

<style>
.vault-sidebar {
    width: 240px;
    min-width: 200px;
    flex-shrink: 0;
}
.vault-folder-tree-item {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    border-radius: 8px;
    cursor: pointer;
    font-size: 13px;
    color: #d1d5db;
    transition: background 0.15s;
    text-decoration: none;
}
.vault-folder-tree-item:hover,
.vault-folder-tree-item.active {
    background: rgba(139,92,246,0.18);
    color: #c4b5fd;
}
.vault-folder-tree-item.active {
    font-weight: 600;
}
.vault-tree-children {
    padding-left: 16px;
    border-left: 1px solid rgba(139,92,246,0.2);
    margin-left: 10px;
}
.vault-entry-card {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 12px;
    padding: 16px;
    transition: border-color 0.2s, background 0.2s;
    cursor: pointer;
}
.vault-entry-card:hover {
    border-color: rgba(139,92,246,0.5);
    background: rgba(139,92,246,0.06);
}
.vault-folder-card {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 20px 12px 14px;
    background: rgba(255,255,255,0.03);
    border: 1px solid rgba(255,255,255,0.07);
    border-radius: 14px;
    transition: border-color 0.2s, background 0.2s;
    cursor: pointer;
    text-decoration: none;
    color: inherit;
    gap: 8px;
}
.vault-folder-card:hover {
    border-color: rgba(139,92,246,0.45);
    background: rgba(139,92,246,0.06);
}
.vault-otp-digit {
    font-family: 'Courier New', monospace;
    font-size: 2.4rem;
    font-weight: 800;
    letter-spacing: 0.5em;
    color: #c4b5fd;
    text-align: center;
    background: rgba(139,92,246,0.1);
    border-radius: 10px;
    padding: 12px 20px;
}
.vault-credential-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 14px;
    background: rgba(0,0,0,0.25);
    border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.07);
    margin-bottom: 8px;
}
.vault-credential-value {
    font-family: 'Courier New', monospace;
    font-size: 13px;
    color: #a5b4fc;
    flex: 1;
    word-break: break-all;
}
</style>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">

        <!-- Breadcrumb -->
        <div class="mb-6">
            <nav class="text-sm text-zinc-500 mb-2" aria-label="Breadcrumb">
                <ol class="flex flex-wrap items-center gap-1.5">
                    <li><a href="<?php echo $h(APP_INDEX . '?page=home'); ?>" class="hover:text-purple-300 transition-colors">Home</a></li>
                    <li class="text-zinc-600">/</li>
                    <li class="text-zinc-300 font-medium">Vault</li>
                </ol>
            </nav>
            <div class="flex items-center gap-3">
                <div class="w-10 h-10 rounded-xl flex items-center justify-center" style="background:linear-gradient(135deg,#1e1b4b,#4c1d95);">
                    <svg class="w-5 h-5 text-violet-300" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                    </svg>
                </div>
                <div>
                    <h1 class="text-2xl font-bold text-gray-100">Password Vault</h1>
                    <p class="text-xs text-zinc-500">AES-256-GCM encrypted · Admin only · OTP-protected access</p>
                </div>
            </div>
        </div>

        <?php if ($vaultDbError !== ''): ?>
            <div class="mb-4 rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-3 text-sm text-red-300">
                Vault database error: <?php echo $h($vaultDbError); ?>
            </div>
        <?php endif; ?>

        <div class="dashboard-glass-panel rounded-xl p-0 overflow-hidden">
            <div class="flex" style="min-height:600px;">

                <!-- ── Folder sidebar ──────────────────────────────────────── -->
                <div class="vault-sidebar border-r border-white/[0.06] p-4 flex flex-col gap-2">
                    <div class="flex items-center justify-between mb-1">
                        <span class="text-xs font-semibold text-zinc-500 uppercase tracking-wider">Folders</span>
                        <button type="button" id="btnCreateRootFolder"
                            class="w-6 h-6 flex items-center justify-center rounded-lg text-zinc-400 hover:text-violet-300 hover:bg-white/10 transition-colors"
                            title="New root folder">
                            <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M12 4v16m8-8H4"/>
                            </svg>
                        </button>
                    </div>

                    <!-- Root "All Vault" link -->
                    <a href="<?php echo $h(APP_INDEX . '?page=vault-password'); ?>"
                       class="vault-folder-tree-item <?php echo $currentFolderId === 0 ? 'active' : ''; ?>">
                        <svg class="w-4 h-4 flex-shrink-0 text-violet-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                        </svg>
                        All Vault
                    </a>

                    <!-- Recursive folder tree -->
                    <div id="vaultFolderTree">
                        <?php
                        function renderVaultFolderTree(array $tree, int $activeFolderId): void {
                            $h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
                            foreach ($tree as $node):
                                $fid = (int) $node['folder_id'];
                                $isActive = $fid === $activeFolderId;
                                $hasChildren = !empty($node['children']);
                        ?>
                        <div class="vault-tree-node" data-folder-id="<?php echo $fid; ?>">
                            <div class="flex items-center group">
                                <a href="<?php echo $h(APP_INDEX . '?page=vault-password&vault_folder=' . $fid); ?>"
                                   class="vault-folder-tree-item flex-1 <?php echo $isActive ? 'active' : ''; ?>">
                                    <svg class="w-3.5 h-3.5 flex-shrink-0 text-violet-400" fill="currentColor" viewBox="0 0 20 20">
                                        <path d="M2 6a2 2 0 012-2h5l2 2h5a2 2 0 012 2v6a2 2 0 01-2 2H4a2 2 0 01-2-2V6z"/>
                                    </svg>
                                    <span class="truncate"><?php echo $h((string) $node['name']); ?></span>
                                </a>
                                <button type="button"
                                    class="vault-folder-ctx hidden group-hover:flex w-5 h-5 items-center justify-center rounded text-zinc-500 hover:text-red-400 transition-colors flex-shrink-0 mr-1"
                                    data-folder-delete="<?php echo $fid; ?>"
                                    data-folder-name="<?php echo $h((string) $node['name']); ?>"
                                    title="Delete folder">
                                    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                                        <path stroke-linecap="round" stroke-linejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
                                    </svg>
                                </button>
                            </div>
                            <?php if ($hasChildren): ?>
                            <div class="vault-tree-children">
                                <?php renderVaultFolderTree($node['children'], $activeFolderId); ?>
                            </div>
                            <?php endif; ?>
                        </div>
                        <?php
                            endforeach;
                        }
                        renderVaultFolderTree($folderTree, $currentFolderId);
                        ?>
                    </div>
                </div>

                <!-- ── Main content area ──────────────────────────────────── -->
                <div class="flex-1 p-5 flex flex-col gap-4">

                    <!-- Toolbar breadcrumb -->
                    <div class="flex flex-wrap items-center justify-between gap-3">
                        <div class="flex flex-wrap items-center gap-1.5 text-sm text-zinc-400">
                            <a href="<?php echo $h(APP_INDEX . '?page=vault-password'); ?>" class="hover:text-violet-300 transition-colors">Vault</a>
                            <?php foreach ($breadcrumb as $bc): ?>
                                <span class="text-zinc-600">/</span>
                                <a href="<?php echo $h(APP_INDEX . '?page=vault-password&vault_folder=' . (int) $bc['folder_id']); ?>"
                                   class="hover:text-violet-300 transition-colors">
                                    <?php echo $h((string) $bc['name']); ?>
                                </a>
                            <?php endforeach; ?>
                        </div>

                        <?php if ($currentFolderId > 0): ?>
                        <div class="flex items-center gap-2">
                            <button type="button" id="btnCreateSubfolder"
                                data-parent-id="<?php echo $currentFolderId; ?>"
                                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                                <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M12 4v16m8-8H4"/></svg>
                                New Folder
                            </button>
                            <button type="button" id="btnCreateEntry"
                                data-folder-id="<?php echo $currentFolderId; ?>"
                                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-violet-200 bg-violet-600/30 border border-violet-500/30 rounded-lg hover:bg-violet-600/50 transition-colors">
                                <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M12 4v16m8-8H4"/></svg>
                                New Entry
                            </button>
                        </div>
                        <?php endif; ?>
                    </div>

                    <?php if ($currentFolderId === 0): ?>
                        <!-- ── Root: show top-level folders only ─────────── -->
                        <?php if (empty($subfolders)): ?>
                            <div class="flex flex-col items-center justify-center py-20 text-zinc-600">
                                <svg class="w-16 h-16 mb-4 opacity-30" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1">
                                    <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                                </svg>
                                <p class="text-sm font-medium">Vault is empty</p>
                                <p class="text-xs mt-1">Create a folder to get started.</p>
                            </div>
                        <?php else: ?>
                            <div class="grid gap-3" style="grid-template-columns:repeat(auto-fill,minmax(130px,1fr));">
                                <?php foreach ($subfolders as $sf): ?>
                                    <a href="<?php echo $h(APP_INDEX . '?page=vault-password&vault_folder=' . (int) $sf['folder_id']); ?>"
                                       class="vault-folder-card group">
                                        <svg class="w-12 h-12 text-violet-400 group-hover:text-violet-300 transition-colors" fill="currentColor" viewBox="0 0 20 20">
                                            <path d="M2 6a2 2 0 012-2h5l2 2h5a2 2 0 012 2v6a2 2 0 01-2 2H4a2 2 0 01-2-2V6z"/>
                                        </svg>
                                        <span class="text-xs font-medium text-zinc-300 text-center truncate w-full"><?php echo $h((string) $sf['name']); ?></span>
                                    </a>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>

                    <?php else: ?>
                        <!-- ── Folder view: subfolders + entries ──────────── -->
                        <?php if (!empty($subfolders)): ?>
                        <div>
                            <p class="text-xs font-semibold text-zinc-500 uppercase tracking-wider mb-2">Sub-folders</p>
                            <div class="grid gap-2" style="grid-template-columns:repeat(auto-fill,minmax(120px,1fr));">
                                <?php foreach ($subfolders as $sf): ?>
                                    <a href="<?php echo $h(APP_INDEX . '?page=vault-password&vault_folder=' . (int) $sf['folder_id']); ?>"
                                       class="vault-folder-card group">
                                        <svg class="w-10 h-10 text-violet-400 group-hover:text-violet-300 transition-colors" fill="currentColor" viewBox="0 0 20 20">
                                            <path d="M2 6a2 2 0 012-2h5l2 2h5a2 2 0 012 2v6a2 2 0 01-2 2H4a2 2 0 01-2-2V6z"/>
                                        </svg>
                                        <span class="text-xs font-medium text-zinc-300 text-center truncate w-full"><?php echo $h((string) $sf['name']); ?></span>
                                    </a>
                                <?php endforeach; ?>
                            </div>
                        </div>
                        <?php endif; ?>

                        <?php if (!empty($entries)): ?>
                        <div>
                            <p class="text-xs font-semibold text-zinc-500 uppercase tracking-wider mb-2">Entries</p>
                            <div class="flex flex-col gap-2">
                                <?php foreach ($entries as $entry): ?>
                                    <div class="vault-entry-card flex items-center gap-4"
                                         data-entry-id="<?php echo (int) $entry['entry_id']; ?>"
                                         data-entry-title="<?php echo $h((string) $entry['title']); ?>">
                                        <div class="w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0"
                                             style="background:rgba(139,92,246,0.15);">
                                            <svg class="w-4.5 h-4.5 text-violet-400" style="width:18px;height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                                                <path stroke-linecap="round" stroke-linejoin="round" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"/>
                                            </svg>
                                        </div>
                                        <div class="flex-1 min-w-0">
                                            <p class="text-sm font-semibold text-zinc-200 truncate"><?php echo $h((string) $entry['title']); ?></p>
                                            <p class="text-xs text-zinc-500">Updated <?php echo date('M d, Y', strtotime((string) $entry['updated_at'])); ?></p>
                                        </div>
                                        <div class="flex items-center gap-2 flex-shrink-0">
                                            <button type="button"
                                                class="vault-btn-view px-3 py-1.5 text-xs font-medium text-violet-200 bg-violet-600/25 border border-violet-500/25 rounded-lg hover:bg-violet-600/45 transition-colors"
                                                data-entry-id="<?php echo (int) $entry['entry_id']; ?>"
                                                data-entry-title="<?php echo $h((string) $entry['title']); ?>">
                                                View
                                            </button>
                                            <button type="button"
                                                class="vault-btn-edit px-3 py-1.5 text-xs font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors"
                                                data-entry-id="<?php echo (int) $entry['entry_id']; ?>">
                                                Edit
                                            </button>
                                            <button type="button"
                                                class="vault-btn-delete px-3 py-1.5 text-xs font-medium text-red-400 bg-red-500/10 border border-red-500/15 rounded-lg hover:bg-red-500/20 transition-colors"
                                                data-entry-id="<?php echo (int) $entry['entry_id']; ?>"
                                                data-entry-title="<?php echo $h((string) $entry['title']); ?>">
                                                Delete
                                            </button>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        </div>
                        <?php elseif ($currentFolderId > 0): ?>
                            <div class="flex flex-col items-center justify-center py-12 text-zinc-600">
                                <svg class="w-12 h-12 mb-3 opacity-30" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1">
                                    <path stroke-linecap="round" stroke-linejoin="round" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"/>
                                </svg>
                                <p class="text-sm">No entries in this folder yet.</p>
                                <button type="button" id="btnCreateEntryEmpty"
                                    data-folder-id="<?php echo $currentFolderId; ?>"
                                    class="mt-3 px-4 py-2 text-xs font-medium text-violet-300 bg-violet-600/20 border border-violet-500/25 rounded-lg hover:bg-violet-600/35 transition-colors">
                                    + Add First Entry
                                </button>
                            </div>
                        <?php endif; ?>
                    <?php endif; ?>

                </div><!-- /main content -->
            </div><!-- /flex -->
        </div><!-- /glass-panel -->
    </div>
</main>

<!-- ══════════════════════════════════════════════════════════════════════════ -->
<!--  MODALS                                                                   -->
<!-- ══════════════════════════════════════════════════════════════════════════ -->

<!-- Create Folder Modal -->
<div id="modalCreateFolder" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,0.65);">
    <div class="w-full max-w-sm rounded-2xl border border-white/10 p-6" style="background:#1a1a2e;">
        <h3 class="text-base font-bold text-zinc-100 mb-4">New Folder</h3>
        <input type="hidden" id="cfParentId" value="0">
        <div class="mb-4">
            <label class="block text-xs font-medium text-zinc-400 mb-1">Folder Name</label>
            <input type="text" id="cfName" maxlength="200"
                class="w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-sm text-zinc-100 focus:outline-none focus:border-violet-500 transition-colors"
                placeholder="e.g. WiFi Passwords">
        </div>
        <div id="cfError" class="hidden mb-3 text-xs text-red-400"></div>
        <div class="flex justify-end gap-2">
            <button type="button" id="cfCancel"
                class="px-4 py-2 text-sm text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                Cancel
            </button>
            <button type="button" id="cfSubmit"
                class="px-4 py-2 text-sm font-semibold text-white bg-violet-600 rounded-lg hover:bg-violet-700 transition-colors">
                Create
            </button>
        </div>
    </div>
</div>

<!-- Create / Edit Entry Modal -->
<div id="modalEntry" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,0.65);">
    <div class="w-full max-w-md rounded-2xl border border-white/10 p-6" style="background:#1a1a2e;">
        <h3 id="modalEntryTitle" class="text-base font-bold text-zinc-100 mb-4">New Entry</h3>
        <input type="hidden" id="entryId" value="0">
        <input type="hidden" id="entryFolderId" value="<?php echo $currentFolderId; ?>">
        <div class="flex flex-col gap-3">
            <div>
                <label class="block text-xs font-medium text-zinc-400 mb-1">Title <span class="text-red-400">*</span></label>
                <input type="text" id="entryTitle" maxlength="255"
                    class="w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-sm text-zinc-100 focus:outline-none focus:border-violet-500 transition-colors"
                    placeholder="e.g. HQ WiFi">
            </div>
            <div>
                <label class="block text-xs font-medium text-zinc-400 mb-1">Username / Email</label>
                <input type="text" id="entryUsername" maxlength="500"
                    class="w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-sm text-zinc-100 focus:outline-none focus:border-violet-500 transition-colors"
                    placeholder="admin@example.com">
            </div>
            <div>
                <label class="block text-xs font-medium text-zinc-400 mb-1">Password</label>
                <div class="relative">
                    <input type="password" id="entryPassword" maxlength="2000"
                        class="w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 pr-10 text-sm text-zinc-100 focus:outline-none focus:border-violet-500 transition-colors"
                        placeholder="••••••••">
                    <button type="button" id="toggleEntryPassword"
                        class="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 transition-colors">
                        <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>
                            <path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/>
                        </svg>
                    </button>
                </div>
            </div>
            <div>
                <label class="block text-xs font-medium text-zinc-400 mb-1">Notes</label>
                <textarea id="entryNotes" rows="3" maxlength="5000"
                    class="w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-sm text-zinc-100 focus:outline-none focus:border-violet-500 transition-colors resize-none"
                    placeholder="Optional notes..."></textarea>
            </div>
        </div>
        <div id="entryError" class="hidden mt-3 text-xs text-red-400"></div>
        <div class="flex justify-end gap-2 mt-4">
            <button type="button" id="entryCancel"
                class="px-4 py-2 text-sm text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                Cancel
            </button>
            <button type="button" id="entrySubmit"
                class="px-4 py-2 text-sm font-semibold text-white bg-violet-600 rounded-lg hover:bg-violet-700 transition-colors">
                Save Entry
            </button>
        </div>
    </div>
</div>

<!-- OTP Request Modal -->
<div id="modalOtpRequest" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,0.72);">
    <div class="w-full max-w-sm rounded-2xl border border-violet-500/30 p-6" style="background:#1a1a2e;">
        <div class="flex items-center gap-3 mb-4">
            <div class="w-9 h-9 rounded-xl flex items-center justify-center flex-shrink-0" style="background:linear-gradient(135deg,#1e1b4b,#4c1d95);">
                <svg class="w-5 h-5 text-violet-300" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                </svg>
            </div>
            <div>
                <h3 class="text-base font-bold text-zinc-100">Vault Access</h3>
                <p id="otpEntryTitle" class="text-xs text-zinc-400 truncate"></p>
            </div>
        </div>

        <!-- Step 1: Request OTP -->
        <div id="otpStep1">
            <p class="text-sm text-zinc-300 mb-4">To view this vault entry, a one-time code will be sent to your registered email address.</p>
            <div id="otpReqError" class="hidden mb-3 text-xs text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg p-3"></div>
            <div class="flex justify-end gap-2">
                <button type="button" id="otpReqCancel"
                    class="px-4 py-2 text-sm text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                    Cancel
                </button>
                <button type="button" id="otpReqSend"
                    class="px-4 py-2 text-sm font-semibold text-white bg-violet-600 rounded-lg hover:bg-violet-700 transition-colors">
                    Send OTP
                </button>
            </div>
        </div>

        <!-- Step 2: Enter OTP -->
        <div id="otpStep2" class="hidden">
            <p class="text-sm text-zinc-300 mb-1">Enter the 6-digit code sent to your email.</p>
            <p class="text-xs text-zinc-500 mb-4">Code expires in 5 minutes. Entry will be visible for 30 seconds only.</p>
            <div class="mb-4">
                <input type="text" id="otpInput" maxlength="6" inputmode="numeric" pattern="[0-9]{6}"
                    class="vault-otp-digit w-full border border-violet-500/30 focus:outline-none focus:border-violet-400 rounded-xl"
                    style="background:rgba(139,92,246,0.08);"
                    placeholder="000000">
            </div>
            <div id="otpVerifyError" class="hidden mb-3 text-xs text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg p-3"></div>
            <div class="flex justify-between gap-2">
                <button type="button" id="otpResend"
                    class="px-3 py-2 text-xs text-zinc-500 hover:text-violet-300 transition-colors">
                    Resend code
                </button>
                <div class="flex gap-2">
                    <button type="button" id="otpVerifyCancel"
                        class="px-4 py-2 text-sm text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                        Cancel
                    </button>
                    <button type="button" id="otpVerifySubmit"
                        class="px-4 py-2 text-sm font-semibold text-white bg-violet-600 rounded-lg hover:bg-violet-700 transition-colors">
                        Verify
                    </button>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Credentials View Modal (30-second window) -->
<div id="modalCredentials" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,0.80);">
    <div class="w-full max-w-md rounded-2xl border border-emerald-500/25 p-6" style="background:#0f1a0f;">
        <div class="flex items-center justify-between mb-4">
            <div class="flex items-center gap-3">
                <div class="w-9 h-9 rounded-xl flex items-center justify-center flex-shrink-0" style="background:rgba(52,211,153,0.15);">
                    <svg class="w-5 h-5 text-emerald-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/>
                    </svg>
                </div>
                <div>
                    <p class="text-sm font-bold text-emerald-300">Vault Entry</p>
                    <p id="credTitle" class="text-xs text-zinc-400 truncate max-w-48"></p>
                </div>
            </div>
            <div class="text-right">
                <div id="credCountdown" class="text-2xl font-bold font-mono text-emerald-400">30</div>
                <p class="text-xs text-zinc-500">seconds left</p>
            </div>
        </div>

        <div class="w-full bg-zinc-800/50 rounded-full h-1 mb-4">
            <div id="credProgressBar" class="bg-emerald-500 h-1 rounded-full transition-all duration-1000" style="width:100%"></div>
        </div>

        <!-- Username -->
        <div class="vault-credential-row">
            <svg class="w-4 h-4 text-zinc-500 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"/>
            </svg>
            <span class="text-xs text-zinc-500 w-16 flex-shrink-0">Username</span>
            <span id="credUsername" class="vault-credential-value"></span>
            <button type="button" class="cred-copy-btn flex-shrink-0 text-zinc-500 hover:text-emerald-400 transition-colors" data-target="credUsername" title="Copy">
                <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                </svg>
            </button>
        </div>

        <!-- Password -->
        <div class="vault-credential-row">
            <svg class="w-4 h-4 text-zinc-500 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"/>
            </svg>
            <span class="text-xs text-zinc-500 w-16 flex-shrink-0">Password</span>
            <span id="credPassword" class="vault-credential-value"></span>
            <button type="button" class="cred-copy-btn flex-shrink-0 text-zinc-500 hover:text-emerald-400 transition-colors" data-target="credPassword" title="Copy">
                <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                </svg>
            </button>
        </div>

        <!-- Notes -->
        <div id="credNotesWrap" class="vault-credential-row hidden" style="align-items:flex-start;">
            <svg class="w-4 h-4 text-zinc-500 flex-shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>
            </svg>
            <span class="text-xs text-zinc-500 w-16 flex-shrink-0 mt-0.5">Notes</span>
            <span id="credNotes" class="vault-credential-value text-zinc-300" style="font-family:inherit;white-space:pre-wrap;"></span>
        </div>

        <div class="flex justify-center mt-4">
            <button type="button" id="credClose"
                class="px-5 py-2 text-sm font-medium text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                Close
            </button>
        </div>
        <p class="text-center text-xs text-zinc-600 mt-3">This window will auto-close when the timer expires.</p>
    </div>
</div>

<!-- ══════════════════════════════════════════════════════════════════════════ -->
<!--  JAVASCRIPT                                                               -->
<!-- ══════════════════════════════════════════════════════════════════════════ -->
<script>
(function () {
    'use strict';

    var VAULT_AJAX = <?php echo json_encode(APP_INDEX . '?page=vault-password', JSON_UNESCAPED_SLASHES); ?>;
    var CURRENT_FOLDER_ID = <?php echo $currentFolderId; ?>;

    // ── Utility ────────────────────────────────────────────────────────────────
    function qs(sel, ctx) { return (ctx || document).querySelector(sel); }
    function show(el) { if (el) { el.classList.remove('hidden'); el.classList.add('flex'); } }
    function hide(el) { if (el) { el.classList.add('hidden'); el.classList.remove('flex'); } }
    function showErr(el, msg) { if (el) { el.textContent = msg; el.classList.remove('hidden'); } }
    function hideErr(el) { if (el) { el.textContent = ''; el.classList.add('hidden'); } }

    function vaultPost(action, data, onSuccess, onError) {
        var fd = new FormData();
        for (var k in data) { fd.append(k, data[k]); }
        fetch(VAULT_AJAX + '&vault_ajax=' + action, { method: 'POST', body: fd })
            .then(function (r) { return r.json(); })
            .then(function (j) {
                if (j.ok) { onSuccess(j); }
                else { onError(j.error || 'Unknown error'); }
            })
            .catch(function (e) { onError('Network error: ' + e.message); });
    }

    // ── Create Folder Modal ────────────────────────────────────────────────────
    var modalCF   = qs('#modalCreateFolder');
    var cfName    = qs('#cfName');
    var cfParent  = qs('#cfParentId');
    var cfError   = qs('#cfError');

    function openCreateFolder(parentId) {
        cfParent.value = parentId || 0;
        cfName.value = '';
        hideErr(cfError);
        show(modalCF);
        setTimeout(function () { cfName.focus(); }, 80);
    }

    qs('#btnCreateRootFolder').addEventListener('click', function () { openCreateFolder(0); });
    var btnSubfolder = qs('#btnCreateSubfolder');
    if (btnSubfolder) {
        btnSubfolder.addEventListener('click', function () {
            openCreateFolder(parseInt(this.dataset.parentId, 10) || 0);
        });
    }
    qs('#cfCancel').addEventListener('click', function () { hide(modalCF); });
    qs('#cfSubmit').addEventListener('click', function () {
        var name = cfName.value.trim();
        if (!name) { showErr(cfError, 'Please enter a folder name.'); return; }
        qs('#cfSubmit').disabled = true;
        vaultPost('create_folder', { name: name, parent_id: cfParent.value },
            function () { location.reload(); },
            function (err) { showErr(cfError, err); qs('#cfSubmit').disabled = false; }
        );
    });
    cfName.addEventListener('keydown', function (e) { if (e.key === 'Enter') qs('#cfSubmit').click(); });

    // ── Delete folder (sidebar) ────────────────────────────────────────────────
    document.querySelectorAll('[data-folder-delete]').forEach(function (btn) {
        btn.addEventListener('click', function (e) {
            e.preventDefault(); e.stopPropagation();
            var fid  = parseInt(this.dataset.folderDelete, 10);
            var name = this.dataset.folderName || 'this folder';
            if (!confirm('Delete folder "' + name + '" and ALL its sub-folders and entries? This cannot be undone.')) return;
            vaultPost('delete_folder', { folder_id: fid },
                function () {
                    // If we're currently inside the deleted folder, go to root
                    if (CURRENT_FOLDER_ID === fid) {
                        location.href = VAULT_AJAX;
                    } else {
                        location.reload();
                    }
                },
                function (err) { alert('Error: ' + err); }
            );
        });
    });

    // ── Entry Modal ────────────────────────────────────────────────────────────
    var modalEntry      = qs('#modalEntry');
    var entryId         = qs('#entryId');
    var entryFolderId   = qs('#entryFolderId');
    var entryTitle      = qs('#entryTitle');
    var entryUsername   = qs('#entryUsername');
    var entryPassword   = qs('#entryPassword');
    var entryNotes      = qs('#entryNotes');
    var entryError      = qs('#entryError');
    var modalEntryTitle = qs('#modalEntryTitle');

    qs('#toggleEntryPassword').addEventListener('click', function () {
        var type = entryPassword.type === 'password' ? 'text' : 'password';
        entryPassword.type = type;
    });

    function openEntryModal(mode, folderId, eId) {
        hideErr(entryError);
        if (mode === 'create') {
            modalEntryTitle.textContent = 'New Entry';
            entryId.value = 0;
            entryFolderId.value = folderId;
            entryTitle.value = '';
            entryUsername.value = '';
            entryPassword.value = '';
            entryNotes.value = '';
            show(modalEntry);
            setTimeout(function () { entryTitle.focus(); }, 80);
        } else {
            // Edit — fetch current values
            vaultPost('get_entry_edit', { entry_id: eId },
                function (j) {
                    modalEntryTitle.textContent = 'Edit Entry';
                    entryId.value = j.entry_id;
                    entryFolderId.value = j.folder_id;
                    entryTitle.value = j.title;
                    entryUsername.value = j.username;
                    entryPassword.value = j.password;
                    entryNotes.value = j.notes;
                    show(modalEntry);
                    setTimeout(function () { entryTitle.focus(); }, 80);
                },
                function (err) { alert('Could not load entry: ' + err); }
            );
        }
    }

    var btnCreateEntry = qs('#btnCreateEntry');
    if (btnCreateEntry) {
        btnCreateEntry.addEventListener('click', function () {
            openEntryModal('create', parseInt(this.dataset.folderId, 10), 0);
        });
    }
    var btnCreateEntryEmpty = qs('#btnCreateEntryEmpty');
    if (btnCreateEntryEmpty) {
        btnCreateEntryEmpty.addEventListener('click', function () {
            openEntryModal('create', parseInt(this.dataset.folderId, 10), 0);
        });
    }

    document.querySelectorAll('.vault-btn-edit').forEach(function (btn) {
        btn.addEventListener('click', function () {
            openEntryModal('edit', 0, parseInt(this.dataset.entryId, 10));
        });
    });

    qs('#entryCancel').addEventListener('click', function () { hide(modalEntry); });
    qs('#entrySubmit').addEventListener('click', function () {
        var title = entryTitle.value.trim();
        if (!title) { showErr(entryError, 'Title is required.'); return; }
        qs('#entrySubmit').disabled = true;
        var eid = parseInt(entryId.value, 10);
        var action = eid > 0 ? 'update_entry' : 'create_entry';
        var data = {
            folder_id: entryFolderId.value,
            entry_id:  eid,
            title:     title,
            username:  entryUsername.value,
            password:  entryPassword.value,
            notes:     entryNotes.value,
        };
        vaultPost(action, data,
            function () { location.reload(); },
            function (err) { showErr(entryError, err); qs('#entrySubmit').disabled = false; }
        );
    });

    // ── Delete Entry ───────────────────────────────────────────────────────────
    document.querySelectorAll('.vault-btn-delete').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var eid   = parseInt(this.dataset.entryId, 10);
            var name  = this.dataset.entryTitle || 'this entry';
            if (!confirm('Delete entry "' + name + '"? This cannot be undone.')) return;
            vaultPost('delete_entry', { entry_id: eid },
                function () { location.reload(); },
                function (err) { alert('Error: ' + err); }
            );
        });
    });

    // ── OTP Flow ───────────────────────────────────────────────────────────────
    var modalOtp      = qs('#modalOtpRequest');
    var otpEntryTitle = qs('#otpEntryTitle');
    var otpStep1      = qs('#otpStep1');
    var otpStep2      = qs('#otpStep2');
    var otpReqError   = qs('#otpReqError');
    var otpVerifyErr  = qs('#otpVerifyError');
    var otpInput      = qs('#otpInput');
    var currentOtpEntryId = 0;

    function openOtpModal(entryId, title) {
        currentOtpEntryId = entryId;
        otpEntryTitle.textContent = title;
        otpStep1.classList.remove('hidden');
        otpStep2.classList.add('hidden');
        hideErr(otpReqError);
        hideErr(otpVerifyErr);
        otpInput.value = '';
        show(modalOtp);
    }

    document.querySelectorAll('.vault-btn-view').forEach(function (btn) {
        btn.addEventListener('click', function () {
            openOtpModal(
                parseInt(this.dataset.entryId, 10),
                this.dataset.entryTitle || ''
            );
        });
    });

    function closeOtpModal() { hide(modalOtp); }

    qs('#otpReqCancel').addEventListener('click', closeOtpModal);
    qs('#otpVerifyCancel').addEventListener('click', closeOtpModal);

    function sendOtp() {
        qs('#otpReqSend').disabled = true;
        hideErr(otpReqError);
        vaultPost('request_otp', { entry_id: currentOtpEntryId },
            function (j) {
                qs('#otpReqSend').disabled = false;
                otpStep1.classList.add('hidden');
                otpStep2.classList.remove('hidden');
                otpInput.value = '';
                otpInput.focus();
            },
            function (err) {
                showErr(otpReqError, err);
                qs('#otpReqSend').disabled = false;
            }
        );
    }

    qs('#otpReqSend').addEventListener('click', sendOtp);
    qs('#otpResend').addEventListener('click', function () {
        otpStep2.classList.add('hidden');
        otpStep1.classList.remove('hidden');
        hideErr(otpReqError);
    });

    qs('#otpVerifySubmit').addEventListener('click', function () {
        var code = otpInput.value.trim();
        if (code.length !== 6 || !/^\d{6}$/.test(code)) {
            showErr(otpVerifyErr, 'Please enter the 6-digit code from your email.');
            return;
        }
        qs('#otpVerifySubmit').disabled = true;
        hideErr(otpVerifyErr);
        vaultPost('verify_otp', { entry_id: currentOtpEntryId, otp: code },
            function (j) {
                qs('#otpVerifySubmit').disabled = false;
                hide(modalOtp);
                openCredentialsModal(j.title, j.username, j.password, j.notes);
            },
            function (err) {
                showErr(otpVerifyErr, err);
                qs('#otpVerifySubmit').disabled = false;
            }
        );
    });

    otpInput.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') qs('#otpVerifySubmit').click();
    });

    // ── Credentials 30-second view ─────────────────────────────────────────────
    var modalCreds   = qs('#modalCredentials');
    var credTitle    = qs('#credTitle');
    var credUsername = qs('#credUsername');
    var credPassword = qs('#credPassword');
    var credNotes    = qs('#credNotes');
    var credNotesWrap= qs('#credNotesWrap');
    var credCountdown= qs('#credCountdown');
    var credProgress = qs('#credProgressBar');
    var credTimer    = null;
    var CRED_SECONDS = 30;

    function clearCredentials() {
        credTitle.textContent    = '';
        credUsername.textContent = '';
        credPassword.textContent = '';
        credNotes.textContent    = '';
        hide(modalCreds);
        if (credTimer) { clearInterval(credTimer); credTimer = null; }
    }

    function openCredentialsModal(title, username, password, notes) {
        credTitle.textContent    = title;
        credUsername.textContent = username || '(none)';
        credPassword.textContent = password || '(none)';
        if (notes && notes.trim()) {
            credNotes.textContent = notes;
            credNotesWrap.classList.remove('hidden');
        } else {
            credNotesWrap.classList.add('hidden');
        }
        credCountdown.textContent = CRED_SECONDS;
        credProgress.style.width  = '100%';
        show(modalCreds);

        var remaining = CRED_SECONDS;
        credTimer = setInterval(function () {
            remaining -= 1;
            credCountdown.textContent = remaining;
            credProgress.style.width  = ((remaining / CRED_SECONDS) * 100) + '%';
            if (remaining <= 5) {
                credProgress.style.background = '#ef4444';
                credCountdown.style.color = '#f87171';
            }
            if (remaining <= 0) {
                clearCredentials();
            }
        }, 1000);
    }

    qs('#credClose').addEventListener('click', clearCredentials);

    // ── Copy buttons ───────────────────────────────────────────────────────────
    document.querySelectorAll('.cred-copy-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetId = this.dataset.target;
            var el = qs('#' + targetId);
            if (!el) return;
            var text = el.textContent;
            if (text === '(none)') return;
            navigator.clipboard.writeText(text).then(function () {
                var orig = btn.innerHTML;
                btn.innerHTML = '<svg class="w-4 h-4 text-emerald-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>';
                setTimeout(function () { btn.innerHTML = orig; }, 1500);
            }).catch(function () {});
        });
    });

    // ── Click backdrop to close modals ─────────────────────────────────────────
    [modalCF, modalEntry, modalOtp].forEach(function (modal) {
        if (!modal) return;
        modal.addEventListener('click', function (e) {
            if (e.target === modal) hide(modal);
        });
    });

})();
</script>

<?php
include __DIR__ . '/../footer/footer.php';
?>
