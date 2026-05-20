<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../php/includes/functions.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    jsonResponse(['status' => 'error', 'message' => 'Method not allowed'], 405);
}

if (!isset($_SESSION['user_id'])) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

function formatBytesSimple(int $bytes): string
{
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    if ($bytes <= 0) {
        return '0 B';
    }
    $pow = (int) floor(log($bytes, 1024));
    $pow = max(0, min($pow, count($units) - 1));
    $value = $bytes / (1024 ** $pow);
    return round($value, 2) . ' ' . $units[$pow];
}

function isImageExt(string $ext): bool
{
    return in_array($ext, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'ico', 'tiff', 'tif'], true);
}

function isDocumentExt(string $ext): bool
{
    return in_array($ext, ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'odt', 'ods', 'odp', 'csv'], true);
}

try {
    $basePath = APP_ROOT . '/assets/uploads/storage';
    if (!is_dir($basePath)) {
        jsonResponse([
            'status' => 'success',
            'success' => true,
            'size_bytes' => 0,
            'size' => '0 B',
            'total_files' => 0,
            'images' => ['count' => 0, 'size' => '0 B', 'size_bytes' => 0],
            'documents' => ['count' => 0, 'size' => '0 B', 'size_bytes' => 0],
        ], 200);
    }

    $totalSize = 0;
    $totalFiles = 0;
    $imageSize = 0;
    $imageCount = 0;
    $documentSize = 0;
    $documentCount = 0;

    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($basePath, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::LEAVES_ONLY
    );

    foreach ($iterator as $file) {
        if (!$file->isFile()) {
            continue;
        }
        $filename = (string) $file->getFilename();
        if ($filename === '' || $filename[0] === '.') {
            continue;
        }
        if ($filename === '.folder_order' || $filename === '.folder_icon') {
            continue;
        }

        $size = (int) $file->getSize();
        $ext = strtolower((string) pathinfo($filename, PATHINFO_EXTENSION));

        $totalSize += $size;
        $totalFiles++;

        if (isImageExt($ext)) {
            $imageSize += $size;
            $imageCount++;
        } elseif (isDocumentExt($ext)) {
            $documentSize += $size;
            $documentCount++;
        }
    }

    jsonResponse([
        'status' => 'success',
        'success' => true,
        'size_bytes' => $totalSize,
        'size' => formatBytesSimple($totalSize),
        'total_files' => $totalFiles,
        'images' => [
            'count' => $imageCount,
            'size' => formatBytesSimple($imageSize),
            'size_bytes' => $imageSize,
        ],
        'documents' => [
            'count' => $documentCount,
            'size' => formatBytesSimple($documentSize),
            'size_bytes' => $documentSize,
        ],
    ], 200);
} catch (Throwable $e) {
    error_log('get-storage-size.php: ' . $e->getMessage());
    jsonResponse(['status' => 'error', 'message' => 'Failed to calculate storage size'], 500);
}

