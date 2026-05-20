<?php
declare(strict_types=1);

require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';

/**
 * Write auth/API errors into error_log/error_log.txt.
 */
function writeAuthErrorLog(string $message, array $context = []): void
{
    $basePath = defined('APP_ROOT') ? APP_ROOT : dirname(__DIR__, 3);
    $logDir = $basePath . DIRECTORY_SEPARATOR . 'error_log';
    $logFile = $logDir . DIRECTORY_SEPARATOR . 'error_log.txt';
    if (!is_dir($logDir)) {
        @mkdir($logDir, 0777, true);
    }
    $payload = '';
    if ($context !== []) {
        $json = json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (is_string($json) && $json !== '') {
            $payload = ' | Context: ' . $json;
        }
    }
    $line = '[' . date('Y-m-d H:i:s') . '] [AUTH] ' . trim($message) . $payload . PHP_EOL;
    @file_put_contents($logFile, $line, FILE_APPEND);

    // Also persist into database table `error_log` for admin UI/reporting.
    try {
        $db = Database::getInstance()->getConnection();
        $db->exec(
            'CREATE TABLE IF NOT EXISTS `error_log` (
                `id` int(11) NOT NULL AUTO_INCREMENT,
                `type` varchar(255) NOT NULL,
                `module` varchar(255) NOT NULL,
                `data` text NOT NULL,
                PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci'
        );

        $dbPayload = [
            'timestamp' => date('Y-m-d H:i:s'),
            'message' => trim($message),
            'context' => $context,
        ];
        $dbJson = json_encode($dbPayload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (!is_string($dbJson) || $dbJson === '') {
            $dbJson = '{"message":"Failed to encode error log payload"}';
        }

        $stmt = $db->prepare(
            'INSERT INTO error_log (type, module, data)
             VALUES (:type, :module, :data)'
        );
        $stmt->execute([
            ':type' => 'auth_error',
            ':module' => 'auth',
            ':data' => $dbJson,
        ]);
    } catch (Throwable $e) {
        // Keep auth flow resilient: DB logging failures must never block requests.
    }
}

/**
 * Check whether a blocked_ips column exists in current database.
 */
function blockedIpsColumnExists(PDO $connection, string $columnName): bool
{
    static $columnCache = [];

    $normalizedColumn = strtolower(trim($columnName));
    if ($normalizedColumn === '') {
        return false;
    }

    $cacheKey = spl_object_id($connection) . ':' . $normalizedColumn;
    if (array_key_exists($cacheKey, $columnCache)) {
        return $columnCache[$cacheKey];
    }

    $stmt = $connection->prepare(
        'SELECT 1
         FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE()
           AND TABLE_NAME = :table_name
           AND COLUMN_NAME = :column_name
         LIMIT 1'
    );
    $stmt->execute([
        ':table_name' => 'blocked_ips',
        ':column_name' => $normalizedColumn,
    ]);

    $exists = (bool) $stmt->fetchColumn();
    $columnCache[$cacheKey] = $exists;

    return $exists;
}

/**
 * Resolve user_id by username or email from users table.
 */
function getUserIdByUsername(PDO $connection, string $username): ?int
{
    $normalizedUsername = trim($username);
    if ($normalizedUsername === '') {
        return null;
    }

    $stmt = $connection->prepare(
        'SELECT user_id FROM users WHERE username = :login_user OR email = :login_email LIMIT 1'
    );
    $stmt->execute([
        ':login_user' => $normalizedUsername,
        ':login_email' => $normalizedUsername,
    ]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!is_array($row) || !isset($row['user_id'])) {
        return null;
    }

    $userId = (int) $row['user_id'];
    return $userId > 0 ? $userId : null;
}

/**
 * Count consecutive failed login attempts for a username.
 * Stops counting when the latest "success" is reached.
 */
function getConsecutiveFailedLoginAttempts(PDO $connection, string $username): int
{
    $userId = getUserIdByUsername($connection, $username);
    if ($userId === null) {
        return 0;
    }

    $stmt = $connection->prepare(
        'SELECT status
         FROM login_attempts
         WHERE user_id = :user_id
         ORDER BY attempt_id DESC
         LIMIT 100'
    );
    $stmt->execute([':user_id' => $userId]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $failedCount = 0;
    foreach ($rows as $row) {
        $attemptStatus = strtolower((string) ($row['status'] ?? ''));
        if ($attemptStatus === 'failed') {
            $failedCount++;
            continue;
        }
        if ($attemptStatus === 'success') {
            break;
        }
    }

    return $failedCount;
}

/**
 * Return active blocked_ips row for an IP, if any.
 */
function getActiveBlockedIp(PDO $connection, string $ipAddress): ?array
{
    $normalizedIp = trim($ipAddress);
    if ($normalizedIp === '') {
        return null;
    }

    $hasBlockedUntil = blockedIpsColumnExists($connection, 'blocked_until');
    $selectBlockedUntil = $hasBlockedUntil ? 'blocked_until' : 'NULL AS blocked_until';
    $stmt = $connection->prepare(
        "SELECT block_id, ip_address, reason, blocked_at, {$selectBlockedUntil}, status
         FROM blocked_ips
         WHERE ip_address = :ip_address AND status = :status
         ORDER BY block_id DESC
         LIMIT 1"
    );
    $stmt->execute([
        ':ip_address' => substr($normalizedIp, 0, 45),
        ':status' => 'active',
    ]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    return is_array($row) ? $row : null;
}

/**
 * Create or refresh blocked_ips active record for an IP.
 */
function blockIpAddress(PDO $connection, string $ipAddress, string $reason, ?int $blockMinutes = null): bool
{
    $normalizedIp = trim($ipAddress);
    if ($normalizedIp === '') {
        return false;
    }

    $activeBlock = getActiveBlockedIp($connection, $normalizedIp);
    $hasBlockedUntil = blockedIpsColumnExists($connection, 'blocked_until');
    $blockedUntil = $blockMinutes !== null && $blockMinutes > 0
        ? (new DateTimeImmutable('now'))->modify("+{$blockMinutes} minutes")->format('Y-m-d H:i:s')
        : null;

    if ($activeBlock !== null) {
        if ($hasBlockedUntil) {
            $stmt = $connection->prepare(
                'UPDATE blocked_ips
                 SET reason = :reason, blocked_at = NOW(), blocked_until = :blocked_until
                 WHERE block_id = :block_id'
            );
            return $stmt->execute([
                ':reason' => trim($reason),
                ':blocked_until' => $blockedUntil,
                ':block_id' => (int) $activeBlock['block_id'],
            ]);
        }

        $stmt = $connection->prepare(
            'UPDATE blocked_ips
             SET reason = :reason, blocked_at = NOW()
             WHERE block_id = :block_id'
        );
        return $stmt->execute([
            ':reason' => trim($reason),
            ':block_id' => (int) $activeBlock['block_id'],
        ]);
    }

    if ($hasBlockedUntil) {
        $stmt = $connection->prepare(
            'INSERT INTO blocked_ips (ip_address, reason, blocked_at, blocked_until, status)
             VALUES (:ip_address, :reason, NOW(), :blocked_until, :status)'
        );
        return $stmt->execute([
            ':ip_address' => substr($normalizedIp, 0, 45),
            ':reason' => trim($reason),
            ':blocked_until' => $blockedUntil,
            ':status' => 'active',
        ]);
    }

    $stmt = $connection->prepare(
        'INSERT INTO blocked_ips (ip_address, reason, blocked_at, status)
         VALUES (:ip_address, :reason, NOW(), :status)'
    );
    return $stmt->execute([
        ':ip_address' => substr($normalizedIp, 0, 45),
        ':reason' => trim($reason),
        ':status' => 'active',
    ]);
}

/**
 * Mark active blocked_ips rows as removed when they are expired.
 */
function removeExpiredIpBlocks(PDO $connection, string $ipAddress): bool
{
    $normalizedIp = trim($ipAddress);
    if ($normalizedIp === '') {
        return false;
    }

    $hasBlockedUntil = blockedIpsColumnExists($connection, 'blocked_until');
    if (!$hasBlockedUntil) {
        return false;
    }

    $hasRemovedAt = blockedIpsColumnExists($connection, 'removed_at');
    $setClause = $hasRemovedAt
        ? "status = 'removed', removed_at = NOW()"
        : "status = 'removed'";

    $stmt = $connection->prepare(
        "UPDATE blocked_ips
         SET {$setClause}
         WHERE ip_address = :ip_address
           AND status = 'active'
           AND blocked_until IS NOT NULL
           AND blocked_until <= NOW()"
    );
    return $stmt->execute([
        ':ip_address' => substr($normalizedIp, 0, 45),
    ]);
}

/**
 * Calculate IP throttle/block status from recent failed login attempts.
 */
function getIpBlockState(
    PDO $connection,
    string $ipAddress,
    int $maxFailedAttempts,
    int $windowMinutes,
    int $blockMinutes
): array {
    $normalizedIp = trim($ipAddress);
    if ($normalizedIp === '' || $maxFailedAttempts <= 0 || $windowMinutes <= 0 || $blockMinutes <= 0) {
        return [
            'is_blocked' => false,
            'failed_count' => 0,
            'max_attempts' => $maxFailedAttempts,
            'remaining_seconds' => 0,
            'blocked_until' => null,
        ];
    }

    removeExpiredIpBlocks($connection, $normalizedIp);
    $activeBlock = getActiveBlockedIp($connection, $normalizedIp);
    if ($activeBlock !== null) {
        $blockedUntilRaw = isset($activeBlock['blocked_until']) ? (string) $activeBlock['blocked_until'] : '';
        if ($blockedUntilRaw === '') {
            return [
                'is_blocked' => true,
                'failed_count' => $maxFailedAttempts,
                'max_attempts' => $maxFailedAttempts,
                'remaining_seconds' => 0,
                'blocked_until' => null,
            ];
        }

        $blockedUntil = new DateTimeImmutable($blockedUntilRaw);
        $remainingSeconds = $blockedUntil->getTimestamp() - (new DateTimeImmutable('now'))->getTimestamp();
        if ($remainingSeconds > 0) {
            return [
                'is_blocked' => true,
                'failed_count' => $maxFailedAttempts,
                'max_attempts' => $maxFailedAttempts,
                'remaining_seconds' => $remainingSeconds,
                'blocked_until' => $blockedUntil->format('Y-m-d H:i:s'),
            ];
        }
    }

    $cutoffTime = (new DateTimeImmutable('now'))->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');
    $stmt = $connection->prepare(
        'SELECT COUNT(*) AS failed_count, MAX(created_at) AS last_failed_at
         FROM login_attempts
         WHERE ip_address = :ip_address
           AND status = :status
           AND created_at >= :cutoff_time'
    );
    $stmt->execute([
        ':ip_address' => substr($normalizedIp, 0, 45),
        ':status' => 'failed',
        ':cutoff_time' => $cutoffTime,
    ]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    $failedCount = (int) (($row['failed_count'] ?? 0));
    $lastFailedAtRaw = isset($row['last_failed_at']) ? (string) $row['last_failed_at'] : '';
    if ($failedCount < $maxFailedAttempts || $lastFailedAtRaw === '') {
        return [
            'is_blocked' => false,
            'failed_count' => $failedCount,
            'max_attempts' => $maxFailedAttempts,
            'remaining_seconds' => 0,
            'blocked_until' => null,
        ];
    }

    $lastFailedAt = new DateTimeImmutable($lastFailedAtRaw);
    $blockedUntil = $lastFailedAt->modify("+{$blockMinutes} minutes");
    $now = new DateTimeImmutable('now');
    $remainingSeconds = $blockedUntil->getTimestamp() - $now->getTimestamp();

    return [
        'is_blocked' => $remainingSeconds > 0,
        'failed_count' => $failedCount,
        'max_attempts' => $maxFailedAttempts,
        'remaining_seconds' => max(0, $remainingSeconds),
        'blocked_until' => $blockedUntil->format('Y-m-d H:i:s'),
    ];
}

/**
 * Insert one auth-related audit log row into audit_logs table.
 */
function insertAuthAuditLog(
    PDO $connection,
    string $action,
    string $description,
    ?string $username = null,
    ?int $userId = null
): bool {
    try {
        $resolvedUserId = ($userId !== null && $userId > 0) ? $userId : null;
        if ($resolvedUserId === null && $username !== null && trim($username) !== '') {
            $resolvedUserId = getUserIdByUsername($connection, $username);
        }

        $stmt = $connection->prepare(
            'INSERT INTO audit_logs (user_id, module, action, description, created_at)
             VALUES (:user_id, :module, :action, :description, NOW())'
        );

        return $stmt->execute([
            ':user_id' => $resolvedUserId,
            ':module' => 'auth',
            ':action' => substr(trim($action), 0, 100),
            ':description' => trim($description),
        ]);
    } catch (Throwable $e) {
        $msg = 'Failed to insert auth audit log: ' . $e->getMessage();
        error_log($msg);
        writeAuthErrorLog($msg, ['function' => 'insertAuthAuditLog']);
        return false;
    }
}

/**
 * Write one row to login_attempts.
 */
function logLoginAttempt(
    PDO $connection,
    ?int $userId,
    string $status,
    ?string $ipAddress = null,
    ?string $userAgent = null,
    ?string $username = null
): bool
{
    $normalizedStatus = strtolower(trim($status));
    if (!in_array($normalizedStatus, ['success', 'failed'], true)) {
        throw new InvalidArgumentException('Status must be success or failed.');
    }

    $resolvedIp = $ipAddress !== null && trim($ipAddress) !== '' ? trim($ipAddress) : getClientIpAddress();
    $resolvedUserAgent = $userAgent !== null && trim($userAgent) !== ''
        ? trim($userAgent)
        : (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
    $resolvedUserId = null;
    if ($username !== null && trim($username) !== '') {
        // Requirement: derive login_attempts.user_id from username in users table.
        $resolvedUserId = getUserIdByUsername($connection, $username);
    } elseif ($userId !== null && $userId > 0) {
        // Fallback for callers that still pass user_id only.
        $resolvedUserId = $userId;
    }

    $stmt = $connection->prepare(
        'INSERT INTO login_attempts (user_id, ip_address, user_agent, status) VALUES (:user_id, :ip_address, :user_agent, :status)'
    );

    return $stmt->execute([
        ':user_id' => $resolvedUserId,
        ':ip_address' => substr($resolvedIp, 0, 45),
        ':user_agent' => $resolvedUserAgent === '' ? null : substr($resolvedUserAgent, 0, 65535),
        ':status' => $normalizedStatus,
    ]);
}

/**
 * Optional direct API usage:
 * POST username (preferred), user_id (nullable fallback), status (success|failed), ip_address (optional), user_agent (optional)
 */
if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    header('Content-Type: application/json');

    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        echo json_encode([
            'status' => 'error',
            'message' => 'Method not allowed',
        ]);
        exit;
    }

    $status = isset($_POST['status']) ? (string) $_POST['status'] : '';
    $username = isset($_POST['username']) ? trim((string) $_POST['username']) : '';
    $userIdRaw = $_POST['user_id'] ?? null;
    $userId = null;
    if ($userIdRaw !== null && $userIdRaw !== '') {
        $userId = (int) $userIdRaw;
    }

    try {
        $db = Database::getInstance()->getConnection();
        logLoginAttempt(
            $db,
            $userId,
            $status,
            isset($_POST['ip_address']) ? (string) $_POST['ip_address'] : null,
            isset($_POST['user_agent']) ? (string) $_POST['user_agent'] : null,
            $username !== '' ? $username : null
        );

        echo json_encode([
            'status' => 'success',
            'message' => 'Login attempt logged',
        ]);
    } catch (Throwable $e) {
        writeAuthErrorLog('Failed to log login attempt', [
            'error' => $e->getMessage(),
            'status' => $status,
            'username' => $username,
            'user_id' => $userId,
        ]);
        http_response_code(500);
        echo json_encode([
            'status' => 'error',
            'message' => 'Failed to log login attempt',
            'error' => defined('DEBUG_MODE') && DEBUG_MODE ? $e->getMessage() : null,
        ]);
    }
}
