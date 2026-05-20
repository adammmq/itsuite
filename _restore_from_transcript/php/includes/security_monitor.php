<?php
declare(strict_types=1);

function smTableExists(PDO $db, string $table): bool
{
    try {
        $stmt = $db->prepare('SHOW TABLES LIKE ?');
        $stmt->execute([$table]);
        return (bool) $stmt->fetchColumn();
    } catch (Throwable $e) {
        return false;
    }
}

function smColumnExists(PDO $db, string $table, string $column): bool
{
    try {
        $stmt = $db->prepare("SHOW COLUMNS FROM `{$table}` LIKE ?");
        $stmt->execute([$column]);
        return (bool) $stmt->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        return false;
    }
}

function securityMonitorClientIp(): string
{
    return substr((string) ($_SERVER['REMOTE_ADDR'] ?? ''), 0, 64);
}

function securityMonitorEnsureSchema(PDO $db): void
{
    if (smTableExists($db, 'security_events')) {
        return;
    }
    $db->exec(
        "CREATE TABLE IF NOT EXISTS security_events (
            id INT(11) NOT NULL AUTO_INCREMENT,
            user_id INT(11) DEFAULT NULL,
            module VARCHAR(80) NOT NULL DEFAULT 'System',
            event_type VARCHAR(120) NOT NULL,
            severity ENUM('Low','Medium','High','Critical') NOT NULL DEFAULT 'Medium',
            description TEXT NOT NULL,
            action_taken VARCHAR(120) NOT NULL DEFAULT 'Logged',
            status VARCHAR(40) NOT NULL DEFAULT 'Open',
            ip_address VARCHAR(64) DEFAULT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_user_id (user_id),
            KEY idx_created_at (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );
}

function securityMonitorLogEvent(
    PDO $db,
    ?int $userId,
    string $module,
    string $eventType,
    string $severity,
    string $description,
    string $actionTaken = 'Logged for Review',
    string $status = 'Open',
    ?string $ip = null
): void {
    securityMonitorEnsureSchema($db);
    try {
        $db->prepare(
            'INSERT INTO security_events (user_id, module, event_type, severity, description, action_taken, status, ip_address, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())'
        )->execute([
            $userId,
            $module,
            $eventType,
            $severity,
            $description,
            $actionTaken,
            $status,
            $ip ?? securityMonitorClientIp(),
        ]);
    } catch (Throwable $e) {
        error_log('securityMonitorLogEvent: ' . $e->getMessage());
    }
}
