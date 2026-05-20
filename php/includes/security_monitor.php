<?php
declare(strict_types=1);

function smColumnExists(PDO $db, string $table, string $column): bool
{
    static $cache = [];
    $key = strtolower($table . '.' . $column);
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }
    $stmt = $db->prepare(
        'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1'
    );
    $stmt->execute([$table, $column]);
    $cache[$key] = (bool) $stmt->fetchColumn();
    return $cache[$key];
}

function smTableExists(PDO $db, string $table): bool
{
    static $cache = [];
    $key = strtolower($table);
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }
    $stmt = $db->prepare(
        'SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? LIMIT 1'
    );
    $stmt->execute([$table]);
    $cache[$key] = (bool) $stmt->fetchColumn();
    return $cache[$key];
}

function smAddColumnIfMissing(PDO $db, string $table, string $column, string $definition): void
{
    if (!smColumnExists($db, $table, $column)) {
        $db->exec("ALTER TABLE `{$table}` ADD COLUMN `{$column}` {$definition}");
    }
}

function securityMonitorEnsureSchema(PDO $db): void
{
    $db->exec(
        "CREATE TABLE IF NOT EXISTS security_events (
            id INT(11) NOT NULL AUTO_INCREMENT,
            user_id INT(11) DEFAULT NULL,
            module VARCHAR(80) NOT NULL,
            event_type VARCHAR(120) NOT NULL,
            severity ENUM('Low','Medium','High','Critical') NOT NULL DEFAULT 'Medium',
            description TEXT NOT NULL,
            action_taken VARCHAR(120) NOT NULL DEFAULT 'Logged for Review',
            status VARCHAR(60) NOT NULL DEFAULT 'Open',
            ip_address VARCHAR(64) DEFAULT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_user_id (user_id),
            KEY idx_module (module),
            KEY idx_severity (severity),
            KEY idx_created_at (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"
    );

    smAddColumnIfMissing($db, 'security_events', 'status', "VARCHAR(60) NOT NULL DEFAULT 'Open'");

    if (smTableExists($db, 'audit_logs')) {
        smAddColumnIfMissing($db, 'audit_logs', 'ip_address', 'VARCHAR(64) DEFAULT NULL');
        smAddColumnIfMissing($db, 'audit_logs', 'status', "VARCHAR(40) NOT NULL DEFAULT 'Success'");
    }

    $db->exec(
        "CREATE TABLE IF NOT EXISTS error_logs (
            id INT(11) NOT NULL AUTO_INCREMENT,
            module VARCHAR(80) NOT NULL DEFAULT 'system',
            error_type VARCHAR(120) NOT NULL,
            description TEXT NOT NULL,
            severity ENUM('Low','Medium','High','Critical') NOT NULL DEFAULT 'Medium',
            status ENUM('Resolved','Investigating','Critical') NOT NULL DEFAULT 'Investigating',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_module (module),
            KEY idx_severity (severity),
            KEY idx_status (status),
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
    ?string $ipAddress = null
): void {
    securityMonitorEnsureSchema($db);
    $allowed = ['Low', 'Medium', 'High', 'Critical'];
    $sev = in_array($severity, $allowed, true) ? $severity : 'Medium';
    $stmt = $db->prepare(
        'INSERT INTO security_events (user_id, module, event_type, severity, description, action_taken, status, ip_address, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())'
    );
    $stmt->execute([
        $userId,
        $module,
        $eventType,
        $sev,
        $description,
        $actionTaken,
        $status,
        $ipAddress,
    ]);
}

function securityMonitorSeverityClass(string $severity): string
{
    return match (strtolower($severity)) {
        'critical' => 'bg-red-600/30 text-red-100 border-red-500/40',
        'high' => 'bg-red-500/20 text-red-200 border-red-500/30',
        'medium' => 'bg-orange-500/20 text-orange-200 border-orange-500/30',
        default => 'bg-emerald-500/20 text-emerald-200 border-emerald-500/30',
    };
}

function securityMonitorStatusClass(string $status): string
{
    $normalized = strtolower($status);
    if (str_contains($normalized, 'block') || str_contains($normalized, 'critical') || str_contains($normalized, 'fail')) {
        return 'bg-red-500/20 text-red-200';
    }
    if (str_contains($normalized, 'warn') || str_contains($normalized, 'investig') || str_contains($normalized, 'open')) {
        return 'bg-orange-500/20 text-orange-200';
    }
    return 'bg-emerald-500/20 text-emerald-200';
}

function securityMonitorClientIp(): string
{
    if (!function_exists('getClientIpAddress')) {
        require_once __DIR__ . '/functions.php';
    }
    return mb_substr(getClientIpAddress(), 0, 63);
}

/**
 * Compact activity lines for module dashboards (full logs live in Security Monitor).
 *
 * @return list<array{label: string, meta: string, time: string, tone: string}>
 */
function securityMonitorRecentModuleActivity(PDO $db, string $module, int $limit = 5): array
{
    $limit = max(1, min(12, $limit));
    $items = [];

    if ($module === 'Attendance') {
        if (smTableExists($db, 'attendance_logs')) {
            $stmt = $db->query(
                "SELECT l.check_in AS created_at, u.username, l.attendance_status
                 FROM attendance_logs l
                 LEFT JOIN users u ON u.user_id = l.user_id
                 ORDER BY l.check_in DESC LIMIT {$limit}"
            );
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $status = (string) ($row['attendance_status'] ?? 'Verified');
                $tone = $status === 'Verified' ? 'ok' : (str_contains(strtolower($status), 'mock') || str_contains(strtolower($status), 'root') ? 'critical' : 'warn');
                $items[] = [
                    'label' => ((string) ($row['username'] ?? 'User')) . ' — ' . $status,
                    'meta' => 'Attendance verification',
                    'time' => (string) ($row['created_at'] ?? ''),
                    'tone' => $tone,
                ];
            }
        }
        return $items;
    }

    if ($module === 'File Manager') {
        if (smTableExists($db, 'file_activity_logs')) {
            $stmt = $db->query(
                "SELECT fal.created_at, u.username, fal.action, fal.status
                 FROM file_activity_logs fal
                 LEFT JOIN users u ON u.user_id = fal.user_id
                 ORDER BY fal.created_at DESC LIMIT {$limit}"
            );
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $tone = strtolower((string) ($row['status'] ?? '')) === 'blocked' ? 'warn' : 'ok';
                $items[] = [
                    'label' => ((string) ($row['username'] ?? 'User')) . ' — ' . (string) ($row['action'] ?? 'Activity'),
                    'meta' => (string) ($row['status'] ?? ''),
                    'time' => (string) ($row['created_at'] ?? ''),
                    'tone' => $tone,
                ];
            }
            return $items;
        }
        if (smTableExists($db, 'audit_logs')) {
            $stmt = $db->prepare(
                "SELECT a.created_at, u.username, a.action, a.description
                 FROM audit_logs a
                 LEFT JOIN users u ON u.user_id = a.user_id
                 WHERE a.module IN ('file-manager', 'storage')
                 ORDER BY a.created_at DESC
                 LIMIT {$limit}"
            );
            $stmt->execute();
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $items[] = [
                    'label' => ((string) ($row['username'] ?? 'User')) . ' — ' . (string) ($row['action'] ?? 'Transfer'),
                    'meta' => mb_substr((string) ($row['description'] ?? 'File activity'), 0, 72),
                    'time' => (string) ($row['created_at'] ?? ''),
                    'tone' => 'ok',
                ];
            }
        }
        return $items;
    }

    if ($module === 'Vault' && smTableExists($db, 'audit_logs')) {
        $stmt = $db->prepare(
            "SELECT a.created_at, u.username, a.action, a.description
             FROM audit_logs a
             LEFT JOIN users u ON u.user_id = a.user_id
             WHERE a.module IN ('vault', 'vault-password', 'vault_password')
             ORDER BY a.created_at DESC
             LIMIT {$limit}"
        );
        $stmt->execute();
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $items[] = [
                'label' => ((string) ($row['username'] ?? 'User')) . ' — ' . (string) ($row['action'] ?? 'Vault access'),
                'meta' => mb_substr((string) ($row['description'] ?? 'Credential activity'), 0, 72),
                'time' => (string) ($row['created_at'] ?? ''),
                'tone' => 'ok',
            ];
        }
    }

    return $items;
}
