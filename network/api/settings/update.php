<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    jsonResponse(['status' => 'error', 'message' => 'Method not allowed'], 405);
}

if (!isset($_SESSION['user_id'])) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

$companyName = isset($_POST['company_name']) ? trim((string) $_POST['company_name']) : '';
$systemName = isset($_POST['system_name']) ? trim((string) $_POST['system_name']) : '';
$companyEmail = isset($_POST['company_email']) ? trim((string) $_POST['company_email']) : '';
$companyAppPass = isset($_POST['company_app_pass']) ? trim((string) $_POST['company_app_pass']) : '';

if ($companyName === '') {
    jsonResponse(['status' => 'error', 'message' => 'Company name is required'], 400);
}

if ($companyEmail !== '' && !filter_var($companyEmail, FILTER_VALIDATE_EMAIL)) {
    jsonResponse(['status' => 'error', 'message' => 'Invalid company email'], 400);
}

try {
    $db = Database::getInstance()->getConnection();

    $columnsStmt = $db->prepare(
        'SELECT COLUMN_NAME FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table_name'
    );
    $columnsStmt->execute([':table_name' => 'company']);
    $availableColumns = array_map('strtolower', array_column($columnsStmt->fetchAll(PDO::FETCH_ASSOC), 'COLUMN_NAME'));
    $hasSystemNameColumn = in_array('system_name', $availableColumns, true);
    $hasCompanyEmailColumn = in_array('company_email', $availableColumns, true);
    $hasCompanyAppPassColumn = in_array('company_app_pass', $availableColumns, true);
    $hasCompanyFaviconColumn = in_array('company_favicon', $availableColumns, true);

    $existsStmt = $db->query('SELECT id, company_favicon FROM company WHERE id = 1 LIMIT 1');
    $exists = $existsStmt->fetch(PDO::FETCH_ASSOC);
    $oldFaviconValue = (string) ($exists['company_favicon'] ?? '');

    $newFaviconValue = $oldFaviconValue;
    $newFaviconUrl = '';
    if (isset($_FILES['company_favicon']) && (int) ($_FILES['company_favicon']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
        $file = $_FILES['company_favicon'];
        $tmpName = (string) ($file['tmp_name'] ?? '');
        $fileSize = (int) ($file['size'] ?? 0);
        $originalName = (string) ($file['name'] ?? '');
        if ($fileSize <= 0 || $fileSize > (2 * 1024 * 1024)) {
            jsonResponse(['status' => 'error', 'message' => 'Favicon size must be between 1 byte and 2MB'], 400);
        }
        if (!is_uploaded_file($tmpName)) {
            jsonResponse(['status' => 'error', 'message' => 'Invalid favicon upload'], 400);
        }
        $ext = strtolower((string) pathinfo($originalName, PATHINFO_EXTENSION));
        if (!in_array($ext, ['ico', 'png', 'svg', 'jpg', 'jpeg', 'webp'], true)) {
            jsonResponse(['status' => 'error', 'message' => 'Invalid favicon format'], 400);
        }
        $uploadDir = APP_ROOT . '/assets/uploads/storage/favicon';
        if (!is_dir($uploadDir) && !mkdir($uploadDir, 0777, true) && !is_dir($uploadDir)) {
            jsonResponse(['status' => 'error', 'message' => 'Could not prepare favicon directory'], 500);
        }
        $newFilename = 'favicon_' . date('YmdHis') . '_' . bin2hex(random_bytes(4)) . '.' . $ext;
        $destination = $uploadDir . '/' . $newFilename;
        if (!move_uploaded_file($tmpName, $destination)) {
            jsonResponse(['status' => 'error', 'message' => 'Could not save favicon'], 500);
        }
        $newFaviconValue = $newFilename;
        $newFaviconUrl = rtrim(APP_URL, '/') . '/assets/uploads/storage/favicon/' . rawurlencode($newFilename);
    }

    if ($exists) {
        $setParts = ['company_name = :company_name'];
        $params = [':company_name' => $companyName];
        if ($hasSystemNameColumn) {
            $setParts[] = 'system_name = :system_name';
            $params[':system_name'] = $systemName !== '' ? $systemName : null;
        }
        if ($hasCompanyEmailColumn) {
            $setParts[] = 'company_email = :company_email';
            $params[':company_email'] = $companyEmail !== '' ? $companyEmail : null;
        }
        if ($hasCompanyAppPassColumn) {
            $setParts[] = 'company_app_pass = :company_app_pass';
            $params[':company_app_pass'] = $companyAppPass !== '' ? $companyAppPass : null;
        }
        if ($hasCompanyFaviconColumn) {
            $setParts[] = 'company_favicon = :company_favicon';
            $params[':company_favicon'] = $newFaviconValue !== '' ? $newFaviconValue : null;
        }
        $params[':id'] = 1;
        $stmt = $db->prepare('UPDATE company SET ' . implode(', ', $setParts) . ' WHERE id = :id');
        $stmt->execute($params);
    } else {
        $columns = ['id', 'company_name'];
        $values = ['1', ':company_name'];
        $params = [':company_name' => $companyName];
        if ($hasSystemNameColumn) {
            $columns[] = 'system_name';
            $values[] = ':system_name';
            $params[':system_name'] = $systemName !== '' ? $systemName : null;
        }
        if ($hasCompanyEmailColumn) {
            $columns[] = 'company_email';
            $values[] = ':company_email';
            $params[':company_email'] = $companyEmail !== '' ? $companyEmail : null;
        }
        if ($hasCompanyAppPassColumn) {
            $columns[] = 'company_app_pass';
            $values[] = ':company_app_pass';
            $params[':company_app_pass'] = $companyAppPass !== '' ? $companyAppPass : null;
        }
        if ($hasCompanyFaviconColumn) {
            $columns[] = 'company_favicon';
            $values[] = ':company_favicon';
            $params[':company_favicon'] = $newFaviconValue !== '' ? $newFaviconValue : null;
        }
        $stmt = $db->prepare(
            'INSERT INTO company (' . implode(', ', $columns) . ')
             VALUES (' . implode(', ', $values) . ')'
        );
        $stmt->execute($params);
    }

    if (
        isset($newFilename) &&
        $oldFaviconValue !== '' &&
        $oldFaviconValue !== $newFaviconValue &&
        !preg_match('/^https?:\/\//i', $oldFaviconValue) &&
        strpos($oldFaviconValue, 'assets/') !== 0
    ) {
        $oldPath = APP_ROOT . '/assets/uploads/storage/favicon/' . basename($oldFaviconValue);
        if (is_file($oldPath)) {
            @unlink($oldPath);
        }
    }

    insertAuditLog((int) $_SESSION['user_id'], 'company', 'Update Settings', 'Company settings updated');

    jsonResponse([
        'status' => 'success',
        'message' => 'Settings updated successfully',
        'company_favicon' => $newFaviconValue !== '' ? $newFaviconValue : null,
        'company_favicon_url' => $newFaviconUrl !== '' ? $newFaviconUrl : null,
    ], 200);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => 'Failed to update settings'], 500);
}

