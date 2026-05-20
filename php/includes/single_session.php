<?php
declare(strict_types=1);

/**
 * Enforce single active session per user using file-based token locks.
 */

function itsuiteSingleSessionDir(): string
{
    $basePath = defined('APP_ROOT') ? APP_ROOT : dirname(__DIR__, 2);
    return $basePath . DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR . 'session-locks';
}

function itsuiteSingleSessionFilePath(int $userId): string
{
    return itsuiteSingleSessionDir() . DIRECTORY_SEPARATOR . 'user_' . $userId . '.lock';
}

function itsuiteSingleSessionConflictFilePath(int $userId): string
{
    return itsuiteSingleSessionDir() . DIRECTORY_SEPARATOR . 'user_' . $userId . '.conflict';
}

function itsuiteSingleSessionEnsureDirExists(): bool
{
    $dir = itsuiteSingleSessionDir();
    if (is_dir($dir)) {
        return true;
    }
    return @mkdir($dir, 0775, true) || is_dir($dir);
}

function itsuiteSingleSessionLockTtlSeconds(): int
{
    // UI inactivity timeout is 5 minutes; keep small grace window.
    $defaultTtl = 420;
    if (defined('ITSUITE_SINGLE_SESSION_LOCK_TTL')) {
        $configured = (int) constant('ITSUITE_SINGLE_SESSION_LOCK_TTL');
        if ($configured > 0) {
            return $configured;
        }
    }
    return $defaultTtl;
}

function itsuiteSingleSessionLockIsStale(string $filePath): bool
{
    $mtime = @filemtime($filePath);
    if (!is_int($mtime) || $mtime <= 0) {
        return false;
    }
    return (time() - $mtime) > itsuiteSingleSessionLockTtlSeconds();
}

function itsuiteSingleSessionReadToken(int $userId): ?string
{
    if ($userId <= 0) {
        return null;
    }

    $file = itsuiteSingleSessionFilePath($userId);
    if (!is_file($file)) {
        return null;
    }

    if (itsuiteSingleSessionLockIsStale($file)) {
        @unlink($file);
        itsuiteSingleSessionClearConflict($userId);
        return null;
    }

    $raw = @file_get_contents($file);
    if ($raw === false) {
        return null;
    }

    $token = trim($raw);
    return $token !== '' ? $token : null;
}

function itsuiteSingleSessionWriteToken(int $userId, string $token): bool
{
    if ($userId <= 0 || trim($token) === '') {
        return false;
    }

    if (!itsuiteSingleSessionEnsureDirExists()) {
        return false;
    }

    $file = itsuiteSingleSessionFilePath($userId);
    return @file_put_contents($file, trim($token), LOCK_EX) !== false;
}

function itsuiteSingleSessionClearToken(int $userId, ?string $expectedToken = null): bool
{
    if ($userId <= 0) {
        return false;
    }

    $file = itsuiteSingleSessionFilePath($userId);
    if (!is_file($file)) {
        return true;
    }

    if ($expectedToken !== null) {
        $activeToken = itsuiteSingleSessionReadToken($userId);
        if ($activeToken !== null && !hash_equals($activeToken, $expectedToken)) {
            return false;
        }
    }

    return @unlink($file) || !is_file($file);
}

function itsuiteSingleSessionIsCurrentValid(): bool
{
    $isAuthenticated = isset($_SESSION['is_authenticated']) && $_SESSION['is_authenticated'] === true;
    if (!$isAuthenticated) {
        return true;
    }

    $userId = isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : 0;
    $currentToken = isset($_SESSION['single_session_token']) ? (string) $_SESSION['single_session_token'] : '';
    if ($userId <= 0 || $currentToken === '') {
        return true;
    }

    $activeToken = itsuiteSingleSessionReadToken($userId);
    if ($activeToken === null) {
        return false;
    }

    $isValid = hash_equals($activeToken, $currentToken);
    if ($isValid) {
        $lockFile = itsuiteSingleSessionFilePath($userId);
        if (is_file($lockFile)) {
            @touch($lockFile);
        }
    }

    return $isValid;
}

function itsuiteSingleSessionDestroyCurrentSession(): void
{
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            (bool) $params['secure'],
            (bool) $params['httponly']
        );
    }

    session_destroy();
}

function itsuiteSingleSessionMarkConflict(int $userId, array $payload = []): bool
{
    if ($userId <= 0) {
        return false;
    }
    if (!itsuiteSingleSessionEnsureDirExists()) {
        return false;
    }

    $record = [
        'pending' => true,
        'created_at' => gmdate('c'),
        'source_ip' => isset($payload['source_ip']) ? (string) $payload['source_ip'] : '',
        'source_username' => isset($payload['source_username']) ? (string) $payload['source_username'] : '',
    ];

    $file = itsuiteSingleSessionConflictFilePath($userId);
    return @file_put_contents($file, json_encode($record, JSON_UNESCAPED_SLASHES), LOCK_EX) !== false;
}

function itsuiteSingleSessionReadConflict(int $userId): ?array
{
    if ($userId <= 0) {
        return null;
    }

    $file = itsuiteSingleSessionConflictFilePath($userId);
    if (!is_file($file)) {
        return null;
    }

    $raw = @file_get_contents($file);
    if ($raw === false || trim($raw) === '') {
        return null;
    }

    $data = json_decode($raw, true);
    if (!is_array($data)) {
        return null;
    }

    return $data;
}

function itsuiteSingleSessionClearConflict(int $userId): bool
{
    if ($userId <= 0) {
        return false;
    }

    $file = itsuiteSingleSessionConflictFilePath($userId);
    if (!is_file($file)) {
        return true;
    }

    return @unlink($file) || !is_file($file);
}
