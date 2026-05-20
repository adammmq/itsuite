<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';

if (session_status() === PHP_SESSION_NONE) session_start();

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login'); exit;
}
if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    header('Location: ' . APP_INDEX . '?page=login'); exit;
}

$currentUserId  = (int) $_SESSION['user_id'];
$isAdmin        = isCurrentUserAdmin();
$h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');

// ─── DB bootstrap ──────────────────────────────────────────────────────────────
function attGetDb(): PDO { return Database::getInstance()->getConnection(); }

function attBootstrap(PDO $db): void
{
    $db->exec("CREATE TABLE IF NOT EXISTS attendance_logs (
        id                INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        user_id           INT UNSIGNED NOT NULL,
        check_in          DATETIME NULL,
        check_out         DATETIME NULL,
        latitude          DECIMAL(10,7) NULL,
        longitude         DECIMAL(10,7) NULL,
        distance_m        DECIMAL(10,2) NULL,
        gps_accuracy      DECIMAL(10,2) NULL,
        wifi_ssid         VARCHAR(255) NULL,
        wifi_bssid        VARCHAR(50)  NULL,
        ip_address        VARCHAR(45)  NULL,
        developer_mode    TINYINT(1)   NOT NULL DEFAULT 0,
        rooted_device     TINYINT(1)   NOT NULL DEFAULT 0,
        spoof_detected    TINYINT(1)   NOT NULL DEFAULT 0,
        sync_status       ENUM('synced','pending') NOT NULL DEFAULT 'synced',
        attendance_status ENUM('verified','suspicious','blocked','pending_sync') NOT NULL DEFAULT 'verified',
        security_flags    TEXT NULL,
        source            VARCHAR(30)  NOT NULL DEFAULT 'web',
        created_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_user_date (user_id, check_in),
        INDEX idx_date (check_in),
        INDEX idx_status (attendance_status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $db->exec("CREATE TABLE IF NOT EXISTS suspicious_attendance_logs (
        id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        user_id     INT UNSIGNED NULL,
        event_type  VARCHAR(100) NOT NULL,
        description TEXT NULL,
        severity    ENUM('low','medium','high','critical') NOT NULL DEFAULT 'medium',
        ip_address  VARCHAR(45)  NULL,
        latitude    DECIMAL(10,7) NULL,
        longitude   DECIMAL(10,7) NULL,
        metadata    TEXT NULL,
        created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_user (user_id),
        INDEX idx_created (created_at),
        INDEX idx_severity (severity)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $db->exec("CREATE TABLE IF NOT EXISTS trusted_networks (
        id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        name       VARCHAR(200) NOT NULL DEFAULT 'Office Network',
        ssid       VARCHAR(255) NULL,
        bssid      VARCHAR(50)  NULL,
        subnet     VARCHAR(50)  NULL,
        gateway    VARCHAR(50)  NULL,
        is_active  TINYINT(1)   NOT NULL DEFAULT 1,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $db->exec("CREATE TABLE IF NOT EXISTS attendance_settings (
        setting_key   VARCHAR(100) NOT NULL PRIMARY KEY,
        setting_value TEXT NULL,
        updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    attMigrateSchema($db);
}

function attMigrateSchema(PDO $db): void
{
    if (!attTableExists($db, 'attendance_logs')) {
        return;
    }
    $cols = [];
    foreach ($db->query('SHOW COLUMNS FROM attendance_logs')->fetchAll(PDO::FETCH_ASSOC) as $col) {
        $cols[(string) $col['Field']] = true;
    }
    if (isset($cols['distance']) && !isset($cols['distance_m'])) {
        $db->exec('ALTER TABLE attendance_logs CHANGE COLUMN distance distance_m DECIMAL(10,2) NULL');
        $cols['distance_m'] = true;
        unset($cols['distance']);
    }
    if (!isset($cols['distance_m'])) {
        $db->exec('ALTER TABLE attendance_logs ADD COLUMN distance_m DECIMAL(10,2) NULL');
    }
    if (!isset($cols['security_flags'])) {
        $db->exec('ALTER TABLE attendance_logs ADD COLUMN security_flags TEXT NULL');
    }
    if (!isset($cols['source'])) {
        $db->exec("ALTER TABLE attendance_logs ADD COLUMN source VARCHAR(30) NOT NULL DEFAULT 'web'");
    }
}

function attTableExists(PDO $db, string $table): bool
{
    $stmt = $db->prepare(
        'SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?'
    );
    $stmt->execute([$table]);
    return (int) $stmt->fetchColumn() > 0;
}

// ─── Helpers ───────────────────────────────────────────────────────────────────
function attHaversine(float $lat1, float $lon1, float $lat2, float $lon2): float
{
    $R  = 6371000.0;
    $φ1 = deg2rad($lat1); $φ2 = deg2rad($lat2);
    $Δφ = deg2rad($lat2 - $lat1);
    $Δλ = deg2rad($lon2 - $lon1);
    $a  = sin($Δφ / 2) ** 2 + cos($φ1) * cos($φ2) * sin($Δλ / 2) ** 2;
    return $R * 2 * atan2(sqrt($a), sqrt(1 - $a));
}

function attIpInSubnet(string $ip, string $cidr): bool
{
    if ($cidr === '') return false;
    $parts = explode('/', trim($cidr));
    $base  = trim($parts[0]);
    $bits  = isset($parts[1]) ? (int) $parts[1] : 32;
    $ipL   = ip2long($ip);
    $baseL = ip2long($base);
    if ($ipL === false || $baseL === false) return false;
    $shift = 32 - $bits;
    return ($ipL >> $shift) === ($baseL >> $shift);
}

function attGetSettings(PDO $db): array
{
    $defaults = [
        'office_lat'              => '3.1390',
        'office_lng'              => '101.6869',
        'geofence_radius'         => '80',
        'min_gps_accuracy'        => '30',
        'trusted_ssid'            => '',
        'trusted_bssid'           => '',
        'trusted_subnet'          => '',
        'enable_mock_detection'   => '1',
        'enable_dev_detection'    => '1',
        'enable_root_detection'   => '1',
        'enable_offline_sync'     => '1',
        'work_start_hour'         => '8',
        'work_end_hour'           => '18',
    ];
    $rows = $db->query("SELECT setting_key, setting_value FROM attendance_settings")->fetchAll(PDO::FETCH_KEY_PAIR);
    return array_merge($defaults, $rows ?: []);
}

function attSaveSetting(PDO $db, string $key, string $value): void
{
    $db->prepare("INSERT INTO attendance_settings (setting_key, setting_value) VALUES (?, ?)
                  ON DUPLICATE KEY UPDATE setting_value = ?")->execute([$key, $value, $value]);
}

function attClientIp(): string
{
    return getClientIpAddress();
}

function attLogSuspicious(PDO $db, int $userId, string $type, string $desc, string $severity,
                           string $ip = '', ?float $lat = null, ?float $lng = null, array $meta = []): void
{
    $db->prepare(
        "INSERT INTO suspicious_attendance_logs (user_id, event_type, description, severity, ip_address, latitude, longitude, metadata)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )->execute([$userId ?: null, $type, $desc, $severity, $ip ?: null, $lat, $lng, $meta ? json_encode($meta) : null]);
    // Forward to security monitor audit log
    if ($userId > 0) {
        insertAuditLog($userId, 'attendance', 'Suspicious: ' . $type, $desc);
    }
}

function attTodayLog(PDO $db, int $userId): array|false
{
    $stmt = $db->prepare(
        "SELECT * FROM attendance_logs
         WHERE user_id = ? AND DATE(check_in) = CURDATE()
         ORDER BY id DESC LIMIT 1"
    );
    $stmt->execute([$userId]);
    return $stmt->fetch(PDO::FETCH_ASSOC);
}

function attStatusBadge(string $status): string
{
    return match ($status) {
        'verified'     => '<span class="att-badge att-badge-verified">Verified</span>',
        'suspicious'   => '<span class="att-badge att-badge-suspicious">Suspicious</span>',
        'blocked'      => '<span class="att-badge att-badge-blocked">Blocked</span>',
        'pending_sync' => '<span class="att-badge att-badge-pending">Pending Sync</span>',
        default        => '<span class="att-badge att-badge-pending">' . htmlspecialchars($status, ENT_QUOTES, 'UTF-8') . '</span>',
    };
}

// ─── Init ─────────────────────────────────────────────────────────────────────
try {
    $attDb = attGetDb();
    attBootstrap($attDb);
    $attSettings = attGetSettings($attDb);
    $attDbError  = '';
} catch (Throwable $e) {
    $attDb       = null;
    $attSettings = [];
    $attDbError  = $e->getMessage();
}

// ─── AJAX handlers ────────────────────────────────────────────────────────────
if (isset($_GET['att_ajax'])) {
    ob_start();
    ini_set('display_errors', '0');
    try {
        header('Content-Type: application/json; charset=utf-8');
        $act = trim((string) ($_GET['att_ajax'] ?? ''));

        if (!($attDb instanceof PDO)) {
            ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'DB unavailable']); exit;
        }

        // ── Submit check-in ─────────────────────────────────────────────────
        if ($act === 'submit_checkin') {
            $lat        = (float) ($_POST['latitude']    ?? 0);
            $lng        = (float) ($_POST['longitude']   ?? 0);
            $accuracy   = (float) ($_POST['accuracy']    ?? 9999);
            $ssid       = trim((string) ($_POST['wifi_ssid']  ?? ''));
            $bssid      = strtolower(trim((string) ($_POST['wifi_bssid'] ?? '')));
            $devMode    = (int) ($_POST['developer_mode'] ?? 0);
            $rooted     = (int) ($_POST['rooted_device']  ?? 0);
            $spoof      = (int) ($_POST['spoof_detected'] ?? 0);
            $source     = trim((string) ($_POST['source'] ?? 'web'));
            $clientIp   = attClientIp();

            $existing = attTodayLog($attDb, $currentUserId);
            if ($existing && $existing['check_out'] === null) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Already checked in today. Please check out first.']); exit;
            }
            if ($existing && $existing['check_out'] !== null) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'You have already completed attendance for today.']); exit;
            }

            $s = $attSettings;
            $officeLat = (float) $s['office_lat'];
            $officeLng = (float) $s['office_lng'];
            $radius    = (float) $s['geofence_radius'];
            $minAcc    = (float) $s['min_gps_accuracy'];

            $flags    = [];
            $status   = 'verified';
            $blocked  = false;

            // Rooted device → block
            if ($rooted && (int) $s['enable_root_detection']) {
                $blocked = true; $status = 'blocked'; $flags[] = 'rooted_device';
                attLogSuspicious($attDb, $currentUserId, 'Rooted Device', 'Check-in blocked: rooted/jailbroken device detected', 'critical', $clientIp, $lat, $lng);
            }

            // Mock GPS → block
            if (!$blocked && $spoof && (int) $s['enable_mock_detection']) {
                $blocked = true; $status = 'blocked'; $flags[] = 'mock_gps_detected';
                attLogSuspicious($attDb, $currentUserId, 'Mock GPS Detected', 'Check-in blocked: fake GPS / mock location active', 'critical', $clientIp, $lat, $lng);
            }

            // GPS accuracy
            if (!$blocked && $accuracy > $minAcc) {
                $status = 'suspicious'; $flags[] = 'weak_gps_accuracy';
                attLogSuspicious($attDb, $currentUserId, 'Weak GPS Accuracy', "GPS accuracy {$accuracy}m exceeds threshold {$minAcc}m", 'medium', $clientIp, $lat, $lng);
            }

            // Geofence
            $distance = 0.0;
            if (!$blocked && $lat !== 0.0 && $lng !== 0.0) {
                $distance = attHaversine($lat, $lng, $officeLat, $officeLng);
                if ($distance > $radius) {
                    $status = 'suspicious'; $flags[] = 'outside_geofence';
                    attLogSuspicious($attDb, $currentUserId, 'Outside Geofence',
                        sprintf('Distance %.1fm exceeds radius %.0fm from office', $distance, $radius),
                        'high', $clientIp, $lat, $lng, ['distance' => round($distance, 1), 'radius' => $radius]);
                }
            }

            // Developer mode
            if (!$blocked && $devMode && (int) $s['enable_dev_detection']) {
                if ($status === 'verified') $status = 'suspicious';
                $flags[] = 'developer_mode';
                attLogSuspicious($attDb, $currentUserId, 'Developer Mode Enabled', 'Device has developer options enabled during check-in', 'low', $clientIp, $lat, $lng);
            }

            // Network / BSSID validation (if bssid provided by mobile app)
            $trustedBssid  = strtolower(trim((string) $s['trusted_bssid']));
            $trustedSubnet = trim((string) $s['trusted_subnet']);
            if (!$blocked && $bssid !== '' && $trustedBssid !== '' && $bssid !== $trustedBssid) {
                if ($status === 'verified') $status = 'suspicious';
                $flags[] = 'invalid_bssid';
                attLogSuspicious($attDb, $currentUserId, 'Invalid BSSID', "BSSID mismatch: got {$bssid}, expected {$trustedBssid}", 'high', $clientIp, $lat, $lng);
            }
            if (!$blocked && $trustedSubnet !== '' && !attIpInSubnet($clientIp, $trustedSubnet)) {
                if ($status === 'verified') $status = 'suspicious';
                $flags[] = 'invalid_subnet';
                attLogSuspicious($attDb, $currentUserId, 'Invalid Subnet', "IP {$clientIp} not in trusted subnet {$trustedSubnet}", 'medium', $clientIp, $lat, $lng);
            }

            if (!$blocked) {
                $attDb->prepare(
                    "INSERT INTO attendance_logs
                     (user_id, check_in, latitude, longitude, distance_m, gps_accuracy, wifi_ssid, wifi_bssid,
                      ip_address, developer_mode, rooted_device, spoof_detected, sync_status, attendance_status, security_flags, source)
                     VALUES (?, NOW(), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'synced', ?, ?, ?)"
                )->execute([
                    $currentUserId, $lat ?: null, $lng ?: null,
                    round($distance, 2), $accuracy ?: null, $ssid ?: null, $bssid ?: null,
                    $clientIp, $devMode, $rooted, $spoof, $status,
                    $flags ? json_encode($flags) : null, $source,
                ]);
                insertAuditLog($currentUserId, 'attendance', 'Check-In', "Status: {$status}" . ($flags ? ' Flags: ' . implode(', ', $flags) : ''));
                ob_end_clean();
                echo json_encode(['ok' => true, 'status' => $status, 'distance' => round($distance, 1), 'flags' => $flags]);
            } else {
                ob_end_clean();
                echo json_encode(['ok' => false, 'blocked' => true, 'status' => $status, 'flags' => $flags,
                    'error' => 'Attendance blocked due to security policy violation.']);
            }
            exit;
        }

        // ── Submit check-out ────────────────────────────────────────────────
        if ($act === 'submit_checkout') {
            $log = attTodayLog($attDb, $currentUserId);
            if (!$log || $log['check_out'] !== null) {
                ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'No active check-in found for today.']); exit;
            }
            $attDb->prepare("UPDATE attendance_logs SET check_out = NOW() WHERE id = ?")->execute([(int) $log['id']]);
            insertAuditLog($currentUserId, 'attendance', 'Check-Out', 'Checked out successfully');
            ob_end_clean();
            echo json_encode(['ok' => true]);
            exit;
        }

        // ── Stats ────────────────────────────────────────────────────────────
        if ($act === 'get_stats') {
            $today = date('Y-m-d');
            $totalToday    = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in) = '{$today}'")->fetchColumn();
            $present       = (int) $attDb->query("SELECT COUNT(DISTINCT user_id) FROM attendance_logs WHERE DATE(check_in) = '{$today}' AND attendance_status != 'blocked'")->fetchColumn();
            $suspicious    = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in) = '{$today}' AND attendance_status = 'suspicious'")->fetchColumn();
            $blocked       = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in) = '{$today}' AND attendance_status = 'blocked'")->fetchColumn();
            $outside       = (int) $attDb->query("SELECT COUNT(*) FROM suspicious_attendance_logs WHERE event_type = 'Outside Geofence' AND DATE(created_at) = '{$today}'")->fetchColumn();
            $pending       = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE sync_status = 'pending'")->fetchColumn();
            $avgCheckin    = $attDb->query("SELECT AVG(TIME_TO_SEC(TIME(check_in))) FROM attendance_logs WHERE DATE(check_in) = '{$today}' AND attendance_status != 'blocked'")->fetchColumn();
            $avgTime       = $avgCheckin ? date('H:i', (int) $avgCheckin) : '--:--';
            $totalSuspicious = (int) $attDb->query("SELECT COUNT(*) FROM suspicious_attendance_logs WHERE DATE(created_at) = '{$today}'")->fetchColumn();
            ob_end_clean();
            echo json_encode(['ok' => true, 'total_today' => $totalToday, 'present' => $present,
                'suspicious' => $suspicious, 'blocked' => $blocked, 'outside_geofence' => $outside,
                'pending_sync' => $pending, 'avg_checkin' => $avgTime, 'total_suspicious' => $totalSuspicious]);
            exit;
        }

        // ── Attendance logs ──────────────────────────────────────────────────
        if ($act === 'get_attendance_logs') {
            $page   = max(1, (int) ($_POST['page'] ?? 1));
            $limit  = 20;
            $offset = ($page - 1) * $limit;
            $date   = trim((string) ($_POST['date'] ?? ''));
            $uid    = $isAdmin ? (int) ($_POST['user_id'] ?? 0) : $currentUserId;
            $statusF = trim((string) ($_POST['status'] ?? ''));

            $where  = ['1=1'];
            $params = [];
            if (!$isAdmin) { $where[] = 'al.user_id = ?'; $params[] = $currentUserId; }
            elseif ($uid > 0) { $where[] = 'al.user_id = ?'; $params[] = $uid; }
            if ($date !== '') { $where[] = 'DATE(al.check_in) = ?'; $params[] = $date; }
            if ($statusF !== '') { $where[] = 'al.attendance_status = ?'; $params[] = $statusF; }
            $w = implode(' AND ', $where);

            $cStmt = $attDb->prepare("SELECT COUNT(*) FROM attendance_logs al WHERE {$w}");
            $cStmt->execute($params);
            $total = (int) $cStmt->fetchColumn();

            $stmt = $attDb->prepare(
                "SELECT al.*, u.username
                 FROM attendance_logs al
                 LEFT JOIN users u ON u.user_id = al.user_id
                 WHERE {$w}
                 ORDER BY al.check_in DESC
                 LIMIT {$limit} OFFSET {$offset}"
            );
            $stmt->execute($params);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            ob_end_clean();
            echo json_encode(['ok' => true, 'rows' => $rows, 'total' => $total, 'page' => $page, 'pages' => ceil($total / $limit)]);
            exit;
        }

        // ── Suspicious logs ──────────────────────────────────────────────────
        if ($act === 'get_suspicious_logs') {
            $page   = max(1, (int) ($_POST['page'] ?? 1));
            $limit  = 20; $offset = ($page - 1) * $limit;
            $sev    = trim((string) ($_POST['severity'] ?? ''));
            $uid    = $isAdmin ? (int) ($_POST['user_id'] ?? 0) : $currentUserId;
            $where  = ['1=1']; $params = [];
            if (!$isAdmin) { $where[] = 'sl.user_id = ?'; $params[] = $currentUserId; }
            elseif ($uid > 0) { $where[] = 'sl.user_id = ?'; $params[] = $uid; }
            if ($sev !== '') { $where[] = 'sl.severity = ?'; $params[] = $sev; }
            $w = implode(' AND ', $where);
            $cStmt = $attDb->prepare("SELECT COUNT(*) FROM suspicious_attendance_logs sl WHERE {$w}"); $cStmt->execute($params);
            $total = (int) $cStmt->fetchColumn();
            $stmt = $attDb->prepare(
                "SELECT sl.*, u.username FROM suspicious_attendance_logs sl
                 LEFT JOIN users u ON u.user_id = sl.user_id
                 WHERE {$w} ORDER BY sl.created_at DESC LIMIT {$limit} OFFSET {$offset}"
            );
            $stmt->execute($params);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            ob_end_clean();
            echo json_encode(['ok' => true, 'rows' => $rows, 'total' => $total, 'pages' => max(1, (int) ceil($total / $limit))]);
            exit;
        }

        // ── Trusted networks ─────────────────────────────────────────────────
        if ($act === 'get_trusted_networks') {
            $rows = $attDb->query("SELECT * FROM trusted_networks ORDER BY id ASC")->fetchAll(PDO::FETCH_ASSOC);
            ob_end_clean(); echo json_encode(['ok' => true, 'rows' => $rows]); exit;
        }

        if ($act === 'add_trusted_network') {
            if (!$isAdmin) { ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Admin only']); exit; }
            $name   = trim((string) ($_POST['name']    ?? 'Office Network'));
            $ssid   = trim((string) ($_POST['ssid']    ?? ''));
            $bssid  = strtolower(trim((string) ($_POST['bssid']   ?? '')));
            $subnet = trim((string) ($_POST['subnet']  ?? ''));
            $gw     = trim((string) ($_POST['gateway'] ?? ''));
            $attDb->prepare("INSERT INTO trusted_networks (name, ssid, bssid, subnet, gateway) VALUES (?, ?, ?, ?, ?)")
                  ->execute([$name, $ssid ?: null, $bssid ?: null, $subnet ?: null, $gw ?: null]);
            // Auto-save BSSID + subnet to settings if trusted_bssid not yet set
            if ($bssid !== '' && trim((string) $attSettings['trusted_bssid']) === '') {
                attSaveSetting($attDb, 'trusted_bssid', $bssid);
            }
            if ($subnet !== '' && trim((string) $attSettings['trusted_subnet']) === '') {
                attSaveSetting($attDb, 'trusted_subnet', $subnet);
            }
            insertAuditLog($currentUserId, 'attendance', 'Add Trusted Network', "Added network \"{$name}\" BSSID={$bssid}");
            ob_end_clean(); echo json_encode(['ok' => true]); exit;
        }

        if ($act === 'delete_trusted_network') {
            if (!$isAdmin) { ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Admin only']); exit; }
            $nid = (int) ($_POST['id'] ?? 0);
            $attDb->prepare("DELETE FROM trusted_networks WHERE id = ?")->execute([$nid]);
            insertAuditLog($currentUserId, 'attendance', 'Delete Trusted Network', "Deleted network ID {$nid}");
            ob_end_clean(); echo json_encode(['ok' => true]); exit;
        }

        // ── Save settings ────────────────────────────────────────────────────
        if ($act === 'save_settings') {
            if (!$isAdmin) { ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Admin only']); exit; }
            $allowed = ['office_lat','office_lng','geofence_radius','min_gps_accuracy','trusted_ssid','trusted_bssid',
                        'trusted_subnet','enable_mock_detection','enable_dev_detection','enable_root_detection',
                        'enable_offline_sync','work_start_hour','work_end_hour'];
            foreach ($allowed as $key) {
                if (isset($_POST[$key])) {
                    attSaveSetting($attDb, $key, trim((string) $_POST[$key]));
                }
            }
            insertAuditLog($currentUserId, 'attendance', 'Save Settings', 'Attendance security settings updated');
            ob_end_clean(); echo json_encode(['ok' => true]); exit;
        }

        // ── Chart data ───────────────────────────────────────────────────────
        if ($act === 'get_chart_data') {
            $days   = []; $checkins = []; $suspArr = []; $blockedArr = [];
            $hourCounts = array_fill(0, 24, 0);
            for ($i = 6; $i >= 0; $i--) {
                $d  = date('Y-m-d', strtotime("-{$i} days"));
                $dl = date('M d', strtotime("-{$i} days"));
                $days[] = $dl;
                $checkins[]   = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in) = '{$d}'")->fetchColumn();
                $suspArr[]    = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in) = '{$d}' AND attendance_status = 'suspicious'")->fetchColumn();
                $blockedArr[] = (int) $attDb->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in) = '{$d}' AND attendance_status = 'blocked'")->fetchColumn();
            }
            $todayRows = $attDb->query("SELECT HOUR(check_in) as h, COUNT(*) as cnt FROM attendance_logs WHERE DATE(check_in) = CURDATE() GROUP BY h")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($todayRows as $r) { $hourCounts[(int)$r['h']] = (int)$r['cnt']; }
            $eventTypes = $attDb->query("SELECT event_type, COUNT(*) as cnt FROM suspicious_attendance_logs WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) GROUP BY event_type ORDER BY cnt DESC LIMIT 6")->fetchAll(PDO::FETCH_ASSOC);
            ob_end_clean();
            echo json_encode(['ok' => true, 'days' => $days, 'checkins' => $checkins,
                'suspicious' => $suspArr, 'blocked' => $blockedArr,
                'hour_labels' => array_map(fn($i) => sprintf('%02d:00', $i), range(0, 23)),
                'hour_counts' => $hourCounts,
                'event_types' => $eventTypes]);
            exit;
        }

        // ── My today status ──────────────────────────────────────────────────
        if ($act === 'my_status') {
            $log = attTodayLog($attDb, $currentUserId);
            ob_end_clean();
            echo json_encode(['ok' => true, 'log' => $log]);
            exit;
        }

        ob_end_clean(); echo json_encode(['ok' => false, 'error' => 'Unknown action']); exit;
    } catch (Throwable $e) {
        ob_end_clean();
        if (!headers_sent()) header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'Server error: ' . $e->getMessage()]);
        exit;
    }
}

// ─── Page data ─────────────────────────────────────────────────────────────────
$todayLog      = null;
$checkedInToday = false;
$checkedOutToday = false;
if ($attDb) {
    $todayLog = attTodayLog($attDb, $currentUserId);
    if ($todayLog) {
        $checkedInToday  = true;
        $checkedOutToday = $todayLog['check_out'] !== null;
    }
}

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>
<!DOCTYPE html>
<style>
/* ── Attendance-specific styles ────────────────────────────────────────────── */
.att-stat-card {
    background: rgba(255,255,255,0.03);
    border: 1px solid rgba(255,255,255,0.07);
    border-radius: 16px;
    padding: 20px;
    transition: border-color .2s;
}
.att-stat-card:hover { border-color: rgba(139,92,246,.4); }
.att-stat-value { font-size: 2rem; font-weight: 800; line-height: 1; }
.att-tab-btn {
    padding: 8px 18px; border-radius: 10px; font-size: 13px; font-weight: 600;
    color: #71717a; border: 1px solid transparent; cursor: pointer; transition: all .2s;
    background: transparent;
}
.att-tab-btn.active {
    background: rgba(139,92,246,.18); color: #c4b5fd; border-color: rgba(139,92,246,.35);
}
.att-tab-btn:hover:not(.active) { background: rgba(255,255,255,.05); color: #d4d4d8; }
.att-tab-panel { display: none; }
.att-tab-panel.active { display: block; }
.att-badge {
    display: inline-flex; align-items: center; padding: 2px 10px;
    border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: .03em;
}
.att-badge-verified  { background: rgba(52,211,153,.15); color: #34d399; border: 1px solid rgba(52,211,153,.3); }
.att-badge-suspicious{ background: rgba(251,191,36,.12);  color: #fbbf24; border: 1px solid rgba(251,191,36,.3); }
.att-badge-blocked   { background: rgba(239,68,68,.12);   color: #f87171; border: 1px solid rgba(239,68,68,.3); }
.att-badge-pending   { background: rgba(148,163,184,.1);  color: #94a3b8; border: 1px solid rgba(148,163,184,.25);}
.att-sev-low      { color: #6ee7b7; }
.att-sev-medium   { color: #fbbf24; }
.att-sev-high     { color: #f97316; }
.att-sev-critical { color: #f87171; font-weight: 700; }
.att-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.att-table th { padding: 10px 12px; text-align: left; font-size: 11px; font-weight: 700; color: #52525b; text-transform: uppercase; letter-spacing: .06em; border-bottom: 1px solid rgba(255,255,255,.06); }
.att-table td { padding: 10px 12px; border-bottom: 1px solid rgba(255,255,255,.04); color: #d4d4d8; vertical-align: middle; }
.att-table tbody tr:hover td { background: rgba(139,92,246,.04); }
.att-table .mono { font-family: 'Courier New', monospace; font-size: 12px; }
.att-checkin-btn {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 12px 28px; border-radius: 12px; font-weight: 700; font-size: 15px;
    cursor: pointer; border: none; transition: all .2s; letter-spacing: .02em;
}
.att-checkin-btn.checkin  { background: linear-gradient(135deg,#7c3aed,#4f46e5); color: #fff; box-shadow: 0 4px 20px rgba(124,58,237,.4); }
.att-checkin-btn.checkin:hover  { filter: brightness(1.1); box-shadow: 0 6px 28px rgba(124,58,237,.55); }
.att-checkin-btn.checkout { background: linear-gradient(135deg,#059669,#0d9488); color: #fff; box-shadow: 0 4px 20px rgba(5,150,105,.35); }
.att-checkin-btn.checkout:hover { filter: brightness(1.1); }
.att-checkin-btn.done     { background: rgba(255,255,255,.06); color: #71717a; cursor: default; }
.att-pulse { animation: attPulse 2s cubic-bezier(.4,0,.6,1) infinite; }
@keyframes attPulse { 0%,100%{opacity:1} 50%{opacity:.5} }
.att-step-dot {
    width: 36px; height: 36px; border-radius: 50%; display: flex; align-items: center; justify-content: center;
    font-size: 13px; font-weight: 700; border: 2px solid rgba(255,255,255,.1); background: rgba(255,255,255,.04);
}
.att-step-dot.done { background: rgba(52,211,153,.15); border-color: #34d399; color: #34d399; }
.att-step-dot.active { background: rgba(139,92,246,.2); border-color: #8b5cf6; color: #a78bfa; animation: attPulse 1.5s infinite; }
.att-step-dot.error { background: rgba(239,68,68,.15); border-color: #f87171; color: #f87171; }
.att-network-card {
    border: 1px solid rgba(255,255,255,.07); border-radius: 12px; padding: 14px 16px;
    background: rgba(255,255,255,.025); transition: border-color .2s;
}
.att-network-card:hover { border-color: rgba(139,92,246,.3); }
.att-setting-section { border-radius: 14px; background: rgba(255,255,255,.025); border: 1px solid rgba(255,255,255,.06); padding: 20px; }
.att-input {
    width: 100%; background: rgba(255,255,255,.05); border: 1px solid rgba(255,255,255,.1);
    border-radius: 9px; padding: 8px 12px; font-size: 13px; color: #e4e4e7;
    transition: border-color .2s; outline: none;
}
.att-input:focus { border-color: #7c3aed; }
.att-toggle { position: relative; display: inline-block; width: 44px; height: 24px; }
.att-toggle input { opacity: 0; width: 0; height: 0; }
.att-slider { position: absolute; cursor: pointer; inset: 0; background: rgba(255,255,255,.12); border-radius: 24px; transition: .25s; }
.att-slider:before { content:''; position: absolute; height: 18px; width: 18px; left: 3px; bottom: 3px; background: #fff; border-radius: 50%; transition: .25s; }
.att-toggle input:checked + .att-slider { background: #7c3aed; }
.att-toggle input:checked + .att-slider:before { transform: translateX(20px); }
</style>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
<div class="px-6 pb-8 pt-0">

    <!-- Breadcrumb -->
    <div class="mb-5">
        <nav class="text-sm text-zinc-500 mb-2">
            <ol class="flex flex-wrap items-center gap-1.5">
                <li><a href="<?php echo $h(APP_INDEX.'?page=home'); ?>" class="hover:text-purple-300 transition-colors">Home</a></li>
                <li class="text-zinc-600">/</li>
                <li class="text-zinc-300 font-medium">Attendance</li>
            </ol>
        </nav>
        <div class="flex flex-wrap items-center justify-between gap-4">
            <div class="flex items-center gap-3">
                <div class="w-10 h-10 rounded-xl flex items-center justify-center" style="background:linear-gradient(135deg,#1e1b4b,#312e81);">
                    <svg class="w-5 h-5 text-violet-300" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M17.657 16.657L13.414 20.9a1.998 1.998 0 01-2.827 0l-4.244-4.243a8 8 0 1111.314 0z"/>
                        <path stroke-linecap="round" stroke-linejoin="round" d="M15 11a3 3 0 11-6 0 3 3 0 016 0z"/>
                    </svg>
                </div>
                <div>
                    <h1 class="text-2xl font-bold text-gray-100">GPS Attendance</h1>
                    <p class="text-xs text-zinc-500">Secure layered verification · Anti-spoofing · Real-time monitoring</p>
                </div>
            </div>
            <!-- Check-in / Check-out button -->
            <div id="checkinArea">
                <?php if (!$checkedInToday): ?>
                <button type="button" class="att-checkin-btn checkin" id="btnCheckin">
                    <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M17.657 16.657L13.414 20.9a1.998 1.998 0 01-2.827 0l-4.244-4.243a8 8 0 1111.314 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M15 11a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
                    Secure Check-In
                </button>
                <?php elseif (!$checkedOutToday): ?>
                <button type="button" class="att-checkin-btn checkout" id="btnCheckout">
                    <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"/></svg>
                    Check-Out
                </button>
                <?php else: ?>
                <button type="button" class="att-checkin-btn done" disabled>
                    <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                    Attendance Complete
                </button>
                <?php endif; ?>
            </div>
        </div>
    </div>

    <?php if ($attDbError !== ''): ?>
    <div class="mb-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">
        Database error: <?php echo $h($attDbError); ?>
    </div>
    <?php endif; ?>

    <!-- Today's status bar (own) -->
    <?php if ($todayLog): ?>
    <div class="mb-5 rounded-xl border px-5 py-3 flex flex-wrap items-center gap-4 <?php echo $checkedOutToday ? 'border-emerald-500/25 bg-emerald-500/[0.06]' : 'border-amber-500/25 bg-amber-500/[0.06]'; ?>">
        <div class="flex items-center gap-2">
            <svg class="w-4 h-4 <?php echo $checkedOutToday ? 'text-emerald-400' : 'text-amber-400'; ?>" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
            <span class="text-sm font-semibold <?php echo $checkedOutToday ? 'text-emerald-300' : 'text-amber-300'; ?>">
                <?php echo $checkedOutToday ? 'Attendance Complete' : 'Checked In — Pending Check-Out'; ?>
            </span>
        </div>
        <span class="text-xs text-zinc-400">In: <strong class="text-zinc-200"><?php echo date('H:i', strtotime((string)$todayLog['check_in'])); ?></strong></span>
        <?php if ($checkedOutToday): ?>
        <span class="text-xs text-zinc-400">Out: <strong class="text-zinc-200"><?php echo date('H:i', strtotime((string)$todayLog['check_out'])); ?></strong></span>
        <?php endif; ?>
        <?php echo attStatusBadge((string)$todayLog['attendance_status']); ?>
        <?php if ($todayLog['distance_m']): ?>
        <span class="text-xs text-zinc-500"><?php echo round((float)$todayLog['distance_m']); ?>m from office</span>
        <?php endif; ?>
    </div>
    <?php endif; ?>

    <!-- Stats cards (admin only — full) -->
    <?php if ($isAdmin): ?>
    <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-5" id="statsGrid">
        <!-- Populated via JS -->
        <?php
        $statCards = [
            ['id'=>'statTotal',    'label'=>'Check-ins Today',       'icon'=>'M17.657 16.657L13.414 20.9a1.998 1.998 0 01-2.827 0l-4.244-4.243a8 8 0 1111.314 0zM15 11a3 3 0 11-6 0 3 3 0 016 0z', 'color'=>'#818cf8'],
            ['id'=>'statPresent',  'label'=>'Employees Present',      'icon'=>'M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z', 'color'=>'#34d399'],
            ['id'=>'statSuspicious','label'=>'Suspicious Today',      'icon'=>'M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z', 'color'=>'#fbbf24'],
            ['id'=>'statBlocked',  'label'=>'Blocked Attempts',       'icon'=>'M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636', 'color'=>'#f87171'],
        ];
        foreach ($statCards as $sc): ?>
        <div class="att-stat-card">
            <div class="flex items-center justify-between mb-3">
                <span class="text-xs font-semibold text-zinc-500 uppercase tracking-wider"><?php echo $h($sc['label']); ?></span>
                <div class="w-8 h-8 rounded-lg flex items-center justify-center" style="background:rgba(255,255,255,.04);">
                    <svg class="w-4 h-4" style="color:<?php echo $sc['color']; ?>" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="<?php echo $sc['icon']; ?>"/></svg>
                </div>
            </div>
            <div class="att-stat-value" id="<?php echo $sc['id']; ?>" style="color:<?php echo $sc['color']; ?>">—</div>
        </div>
        <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <!-- Tabs -->
    <div class="dashboard-glass-panel rounded-xl overflow-hidden">
        <div class="flex items-center gap-1 p-4 border-b border-white/[0.05] flex-wrap">
            <?php if ($isAdmin): ?>
            <button class="att-tab-btn active" data-tab="overview">Overview</button>
            <button class="att-tab-btn" data-tab="logs">Attendance Logs</button>
            <button class="att-tab-btn" data-tab="suspicious">Suspicious Activity</button>
            <button class="att-tab-btn" data-tab="networks">Trusted Networks</button>
            <button class="att-tab-btn" data-tab="settings">Settings</button>
            <?php else: ?>
            <button class="att-tab-btn active" data-tab="mylogs">My Attendance</button>
            <button class="att-tab-btn" data-tab="suspicious">Security Events</button>
            <?php endif; ?>
        </div>

        <div class="p-5">

        <!-- ── TAB: Overview (admin) ─────────────────────────────────────── -->
        <?php if ($isAdmin): ?>
        <div class="att-tab-panel active" id="tab-overview">
            <div class="grid lg:grid-cols-2 gap-5 mb-5">
                <!-- Weekly trend chart -->
                <div class="att-setting-section">
                    <p class="text-sm font-semibold text-zinc-300 mb-4">7-Day Attendance Trend</p>
                    <canvas id="chartWeekly" height="180"></canvas>
                </div>
                <!-- Today check-in distribution -->
                <div class="att-setting-section">
                    <p class="text-sm font-semibold text-zinc-300 mb-4">Today Check-in Distribution (by hour)</p>
                    <canvas id="chartHourly" height="180"></canvas>
                </div>
            </div>
            <!-- Suspicious events breakdown -->
            <div class="att-setting-section mb-5">
                <p class="text-sm font-semibold text-zinc-300 mb-4">Security Event Breakdown (last 7 days)</p>
                <canvas id="chartEvents" height="100"></canvas>
            </div>
            <!-- Recent suspicious activity -->
            <div>
                <p class="text-sm font-semibold text-zinc-300 mb-3">Recent Security Events</p>
                <div id="recentSuspiciousTable"><p class="text-xs text-zinc-500 att-pulse">Loading...</p></div>
            </div>
        </div>

        <!-- ── TAB: All Logs ─────────────────────────────────────────────── -->
        <div class="att-tab-panel" id="tab-logs">
            <!-- Filters -->
            <div class="flex flex-wrap gap-2 mb-4">
                <input type="date" id="logsFilterDate" class="att-input" style="width:160px;" value="<?php echo date('Y-m-d'); ?>">
                <select id="logsFilterStatus" class="att-input" style="width:160px;">
                    <option value="">All Statuses</option>
                    <option value="verified">Verified</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="blocked">Blocked</option>
                    <option value="pending_sync">Pending Sync</option>
                </select>
                <button type="button" id="btnLogsFilter"
                    class="px-4 py-2 text-xs font-semibold text-violet-200 bg-violet-600/25 border border-violet-500/25 rounded-lg hover:bg-violet-600/40 transition-colors">
                    Filter
                </button>
                <button type="button" id="btnLogsClear"
                    class="px-4 py-2 text-xs font-semibold text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                    Clear
                </button>
            </div>
            <div class="overflow-x-auto">
                <div id="logsTableWrap"><p class="text-xs text-zinc-500 att-pulse">Loading...</p></div>
            </div>
            <div id="logsPagination" class="flex justify-center gap-2 mt-4"></div>
        </div>

        <!-- ── TAB: Trusted Networks ─────────────────────────────────────── -->
        <div class="att-tab-panel" id="tab-networks">
            <div class="flex justify-between items-center mb-4">
                <p class="text-sm text-zinc-400">Registered office networks used for BSSID and subnet verification.</p>
                <button type="button" id="btnAddNetwork"
                    class="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-violet-200 bg-violet-600/25 border border-violet-500/25 rounded-lg hover:bg-violet-600/40 transition-colors">
                    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M12 4v16m8-8H4"/></svg>
                    Register Network
                </button>
            </div>
            <div id="networksGrid" class="grid sm:grid-cols-2 lg:grid-cols-3 gap-3"><p class="text-xs text-zinc-500 att-pulse">Loading...</p></div>
        </div>
        <?php endif; ?>

        <!-- ── TAB: Suspicious Activity (all roles) ──────────────────────── -->
        <div class="att-tab-panel <?php echo !$isAdmin ? 'active' : ''; ?>" id="tab-suspicious">
            <div class="flex flex-wrap gap-2 mb-4">
                <?php if ($isAdmin): ?>
                <select id="suspFilterSev" class="att-input" style="width:160px;">
                    <option value="">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                </select>
                <button type="button" id="btnSuspFilter"
                    class="px-4 py-2 text-xs font-semibold text-violet-200 bg-violet-600/25 border border-violet-500/25 rounded-lg hover:bg-violet-600/40 transition-colors">
                    Filter
                </button>
                <?php endif; ?>
            </div>
            <div class="overflow-x-auto">
                <div id="suspTableWrap"><p class="text-xs text-zinc-500 att-pulse">Loading...</p></div>
            </div>
            <div id="suspPagination" class="flex justify-center gap-2 mt-4"></div>
        </div>

        <!-- ── TAB: My Logs (staff) ──────────────────────────────────────── -->
        <?php if (!$isAdmin): ?>
        <div class="att-tab-panel active" id="tab-mylogs">
            <div class="overflow-x-auto">
                <div id="myLogsWrap"><p class="text-xs text-zinc-500 att-pulse">Loading...</p></div>
            </div>
            <div id="myLogsPagination" class="flex justify-center gap-2 mt-4"></div>
        </div>
        <?php endif; ?>

        <!-- ── TAB: Settings (admin) ─────────────────────────────────────── -->
        <?php if ($isAdmin): ?>
        <div class="att-tab-panel" id="tab-settings">
            <form id="settingsForm" class="flex flex-col gap-5">
                <!-- Office -->
                <div class="att-setting-section">
                    <p class="text-sm font-bold text-violet-300 mb-4 flex items-center gap-2">
                        <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M17.657 16.657L13.414 20.9a1.998 1.998 0 01-2.827 0l-4.244-4.243a8 8 0 1111.314 0zM15 11a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
                        Office Location &amp; Geofence
                    </p>
                    <div class="grid sm:grid-cols-3 gap-3">
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Office Latitude</label>
                            <input class="att-input" type="text" name="office_lat" value="<?php echo $h($attSettings['office_lat'] ?? ''); ?>" placeholder="3.1390">
                        </div>
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Office Longitude</label>
                            <input class="att-input" type="text" name="office_lng" value="<?php echo $h($attSettings['office_lng'] ?? ''); ?>" placeholder="101.6869">
                        </div>
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Geofence Radius (m)</label>
                            <input class="att-input" type="number" name="geofence_radius" value="<?php echo $h($attSettings['geofence_radius'] ?? '80'); ?>" min="10" max="500">
                        </div>
                    </div>
                    <p class="text-xs text-zinc-600 mt-2">Recommended: 50–80 m. Employees outside this radius will be marked suspicious.</p>
                </div>

                <!-- GPS -->
                <div class="att-setting-section">
                    <p class="text-sm font-bold text-violet-300 mb-4 flex items-center gap-2">
                        <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 20l-5.447-2.724A1 1 0 013 16.382V5.618a1 1 0 011.447-.894L9 7m0 13l6-3m-6 3V7m6 10l4.553 2.276A1 1 0 0021 18.382V7.618a1 1 0 00-.553-.894L15 4m0 13V4m0 0L9 7"/></svg>
                        GPS Settings
                    </p>
                    <div class="grid sm:grid-cols-2 gap-3">
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Max GPS Accuracy Threshold (m)</label>
                            <input class="att-input" type="number" name="min_gps_accuracy" value="<?php echo $h($attSettings['min_gps_accuracy'] ?? '30'); ?>" min="5" max="200">
                            <p class="text-xs text-zinc-600 mt-1">Reject check-ins with accuracy worse than this value. Recommended: 30m.</p>
                        </div>
                    </div>
                </div>

                <!-- Network -->
                <div class="att-setting-section">
                    <p class="text-sm font-bold text-violet-300 mb-4 flex items-center gap-2">
                        <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.14 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0"/></svg>
                        Network Verification
                    </p>
                    <div class="grid sm:grid-cols-3 gap-3">
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Trusted SSID</label>
                            <input class="att-input" type="text" name="trusted_ssid" value="<?php echo $h($attSettings['trusted_ssid'] ?? ''); ?>" placeholder="Office-WiFi">
                        </div>
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Trusted BSSID <span class="text-violet-400">(primary)</span></label>
                            <input class="att-input" type="text" name="trusted_bssid" value="<?php echo $h($attSettings['trusted_bssid'] ?? ''); ?>" placeholder="aa:bb:cc:dd:ee:ff">
                        </div>
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Trusted Subnet (CIDR)</label>
                            <input class="att-input" type="text" name="trusted_subnet" value="<?php echo $h($attSettings['trusted_subnet'] ?? ''); ?>" placeholder="192.168.1.0/24">
                        </div>
                    </div>
                    <p class="text-xs text-zinc-600 mt-2">BSSID is the router MAC address — cannot be cloned as easily as SSID. Leave blank to skip verification.</p>
                </div>

                <!-- Work hours -->
                <div class="att-setting-section">
                    <p class="text-sm font-bold text-violet-300 mb-4">Work Hours</p>
                    <div class="grid sm:grid-cols-2 gap-3">
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Work Start Hour (0–23)</label>
                            <input class="att-input" type="number" name="work_start_hour" value="<?php echo $h($attSettings['work_start_hour'] ?? '8'); ?>" min="0" max="23">
                        </div>
                        <div>
                            <label class="block text-xs text-zinc-500 mb-1">Work End Hour (0–23)</label>
                            <input class="att-input" type="number" name="work_end_hour" value="<?php echo $h($attSettings['work_end_hour'] ?? '18'); ?>" min="0" max="23">
                        </div>
                    </div>
                </div>

                <!-- Security toggles -->
                <div class="att-setting-section">
                    <p class="text-sm font-bold text-violet-300 mb-4 flex items-center gap-2">
                        <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                        Security Controls
                    </p>
                    <?php
                    $toggles = [
                        ['key'=>'enable_mock_detection',  'label'=>'Mock GPS Detection',      'desc'=>'Block check-in if fake GPS / mock location is active (requires mobile app).'],
                        ['key'=>'enable_dev_detection',   'label'=>'Developer Mode Detection', 'desc'=>'Flag check-in as suspicious if device developer options are enabled.'],
                        ['key'=>'enable_root_detection',  'label'=>'Rooted Device Detection',  'desc'=>'Block check-in completely if device is rooted or jailbroken.'],
                        ['key'=>'enable_offline_sync',    'label'=>'Offline Sync',             'desc'=>'Accept pending_sync records when backend is restored.'],
                    ];
                    foreach ($toggles as $t):
                        $checked = ($attSettings[$t['key']] ?? '1') === '1';
                    ?>
                    <div class="flex items-start gap-4 mb-4 last:mb-0">
                        <label class="att-toggle mt-0.5 flex-shrink-0">
                            <input type="checkbox" name="<?php echo $t['key']; ?>" value="1" <?php echo $checked ? 'checked' : ''; ?>>
                            <span class="att-slider"></span>
                        </label>
                        <div>
                            <p class="text-sm font-medium text-zinc-200"><?php echo $h($t['label']); ?></p>
                            <p class="text-xs text-zinc-500 mt-0.5"><?php echo $h($t['desc']); ?></p>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>

                <div class="flex items-center gap-3">
                    <button type="button" id="btnSaveSettings"
                        class="px-6 py-2.5 text-sm font-bold text-white bg-violet-600 rounded-xl hover:bg-violet-700 transition-colors">
                        Save Settings
                    </button>
                    <span id="settingsSaved" class="hidden text-xs text-emerald-400">Settings saved.</span>
                    <span id="settingsErr"   class="hidden text-xs text-red-400"></span>
                </div>
            </form>
        </div>
        <?php endif; ?>

        </div><!-- /tab content -->
    </div><!-- /glass panel -->

</div>
</main>

<!-- ══ Check-in Flow Modal ══════════════════════════════════════════════════ -->
<div id="modalCheckin" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,.75);">
    <div class="w-full max-w-md rounded-2xl border border-white/10 p-6" style="background:#0f0f1a;">
        <div class="flex items-center gap-3 mb-5">
            <div class="w-10 h-10 rounded-xl flex items-center justify-center" style="background:linear-gradient(135deg,#1e1b4b,#312e81);">
                <svg class="w-5 h-5 text-violet-300" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/>
                </svg>
            </div>
            <div>
                <h3 class="text-base font-bold text-zinc-100">Secure Attendance Check-In</h3>
                <p class="text-xs text-zinc-500">Multi-layer GPS verification</p>
            </div>
        </div>

        <!-- Verification steps -->
        <div class="flex flex-col gap-3 mb-5" id="checkinSteps">
            <?php
            $steps = [
                ['id'=>'step1', 'label'=>'GPS Location Capture',   'desc'=>'Requesting high-accuracy GPS position'],
                ['id'=>'step2', 'label'=>'Geofence Validation',    'desc'=>'Checking distance from office'],
                ['id'=>'step3', 'label'=>'GPS Accuracy Check',     'desc'=>'Verifying position precision'],
                ['id'=>'step4', 'label'=>'Network Verification',   'desc'=>'Checking IP subnet against trusted networks'],
                ['id'=>'step5', 'label'=>'Submitting Attendance',  'desc'=>'Sending to verification engine'],
            ];
            foreach ($steps as $i => $step): ?>
            <div class="flex items-center gap-3" id="<?php echo $step['id']; ?>Row">
                <div class="att-step-dot" id="<?php echo $step['id']; ?>Dot"><?php echo $i + 1; ?></div>
                <div class="flex-1">
                    <p class="text-sm font-medium text-zinc-300"><?php echo $h($step['label']); ?></p>
                    <p class="text-xs text-zinc-600" id="<?php echo $step['id']; ?>Desc"><?php echo $h($step['desc']); ?></p>
                </div>
            </div>
            <?php endforeach; ?>
        </div>

        <div id="checkinResult" class="hidden mb-4 rounded-xl p-4 text-sm font-medium"></div>

        <div class="flex justify-end gap-2">
            <button type="button" id="btnCheckinClose"
                class="px-4 py-2 text-sm text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">
                Close
            </button>
            <button type="button" id="btnCheckinStart"
                class="px-5 py-2 text-sm font-bold text-white bg-violet-600 rounded-lg hover:bg-violet-700 transition-colors">
                Start Verification
            </button>
        </div>
    </div>
</div>

<!-- ══ Add Network Modal ════════════════════════════════════════════════════ -->
<?php if ($isAdmin): ?>
<div id="modalNetwork" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,.75);">
    <div class="w-full max-w-sm rounded-2xl border border-white/10 p-6" style="background:#0f0f1a;">
        <h3 class="text-base font-bold text-zinc-100 mb-4">Register Office Network</h3>
        <div class="flex flex-col gap-3">
            <div>
                <label class="block text-xs text-zinc-500 mb-1">Network Name</label>
                <input type="text" id="netName" class="att-input" placeholder="Main Office Router">
            </div>
            <div>
                <label class="block text-xs text-zinc-500 mb-1">SSID (WiFi Name)</label>
                <input type="text" id="netSsid" class="att-input" placeholder="Office-WiFi">
            </div>
            <div>
                <label class="block text-xs text-zinc-500 mb-1">BSSID (Router MAC) <span class="text-violet-400 text-xs">Primary verification</span></label>
                <input type="text" id="netBssid" class="att-input" placeholder="aa:bb:cc:dd:ee:ff">
            </div>
            <div>
                <label class="block text-xs text-zinc-500 mb-1">Subnet (CIDR)</label>
                <input type="text" id="netSubnet" class="att-input" placeholder="192.168.1.0/24">
            </div>
            <div>
                <label class="block text-xs text-zinc-500 mb-1">Gateway IP</label>
                <input type="text" id="netGateway" class="att-input" placeholder="192.168.1.1">
            </div>
        </div>
        <div id="netError" class="hidden mt-3 text-xs text-red-400"></div>
        <div class="flex justify-end gap-2 mt-4">
            <button type="button" id="btnNetCancel" class="px-4 py-2 text-sm text-zinc-400 bg-white/5 border border-white/10 rounded-lg hover:bg-white/10 transition-colors">Cancel</button>
            <button type="button" id="btnNetSave" class="px-4 py-2 text-sm font-bold text-white bg-violet-600 rounded-lg hover:bg-violet-700 transition-colors">Register</button>
        </div>
    </div>
</div>
<?php endif; ?>

<!-- Chart.js -->
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<script>
(function () {
'use strict';

var ATT_URL = <?php echo json_encode(APP_INDEX . '?page=attendance', JSON_UNESCAPED_SLASHES); ?>;
var IS_ADMIN = <?php echo $isAdmin ? 'true' : 'false'; ?>;

// ── Utilities ──────────────────────────────────────────────────────────────────
function q(sel) { return document.querySelector(sel); }
function show(el) { if (el) { el.classList.remove('hidden'); el.classList.add('flex'); } }
function hide(el) { if (el) { el.classList.add('hidden'); el.classList.remove('flex'); } }
function showB(el) { if (el) { el.classList.remove('hidden'); } }
function hideB(el) { if (el) { el.classList.add('hidden'); } }

function attPost(action, data, cb, err) {
    var fd = new FormData();
    for (var k in data) fd.append(k, data[k]);
    fetch(ATT_URL + '&att_ajax=' + action, { method: 'POST', body: fd })
        .then(function (r) { return r.json(); })
        .then(function (j) { if (j.ok) cb(j); else (err || function (e) { alert(e); })(j.error || 'Error'); })
        .catch(function (e) { (err || function (e2) { alert(e2); })('Network error: ' + e.message); });
}

// ── Tabs ───────────────────────────────────────────────────────────────────────
document.querySelectorAll('.att-tab-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
        document.querySelectorAll('.att-tab-btn').forEach(function (b) { b.classList.remove('active'); });
        document.querySelectorAll('.att-tab-panel').forEach(function (p) { p.classList.remove('active'); });
        btn.classList.add('active');
        var panel = q('#tab-' + btn.dataset.tab);
        if (panel) panel.classList.add('active');
    });
});

// ── Check-in flow ──────────────────────────────────────────────────────────────
var modalCI = q('#modalCheckin');
var checkinRunning = false;

function openCheckinModal() {
    checkinRunning = false;
    resetSteps();
    q('#checkinResult').classList.add('hidden');
    q('#btnCheckinStart').disabled = false;
    q('#btnCheckinStart').textContent = 'Start Verification';
    show(modalCI);
}

function resetSteps() {
    ['step1','step2','step3','step4','step5'].forEach(function (id, i) {
        var dot = q('#' + id + 'Dot');
        dot.className = 'att-step-dot';
        dot.textContent = String(i + 1);
    });
}

function stepDone(id) {
    var d = q('#' + id + 'Dot');
    d.className = 'att-step-dot done';
    d.innerHTML = '<svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>';
}
function stepActive(id) {
    var d = q('#' + id + 'Dot');
    d.className = 'att-step-dot active';
}
function stepError(id, msg) {
    var d = q('#' + id + 'Dot');
    d.className = 'att-step-dot error';
    d.innerHTML = '<svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/></svg>';
    if (msg && q('#' + id + 'Desc')) q('#' + id + 'Desc').textContent = msg;
}
function showCheckinResult(ok, msg, sub) {
    var el = q('#checkinResult');
    el.className = ok
        ? 'mb-4 rounded-xl p-4 text-sm font-medium border border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
        : 'mb-4 rounded-xl p-4 text-sm font-medium border border-red-500/30 bg-red-500/10 text-red-300';
    el.innerHTML = msg + (sub ? '<p class="text-xs mt-1 opacity-70">' + sub + '</p>' : '');
    el.classList.remove('hidden');
}

if (q('#btnCheckin')) {
    q('#btnCheckin').addEventListener('click', openCheckinModal);
}
q('#btnCheckinClose').addEventListener('click', function () { hide(modalCI); });
modalCI.addEventListener('click', function (e) { if (e.target === modalCI) hide(modalCI); });

q('#btnCheckinStart').addEventListener('click', function () {
    if (checkinRunning) return;
    checkinRunning = true;
    q('#btnCheckinStart').disabled = true;
    q('#btnCheckinStart').textContent = 'Verifying...';
    q('#checkinResult').classList.add('hidden');
    resetSteps();

    // Step 1 — GPS
    stepActive('step1');
    if (!navigator.geolocation) {
        stepError('step1', 'Geolocation not supported by this browser.');
        showCheckinResult(false, 'GPS not available.', 'Use a modern browser or the mobile app for full security.');
        q('#btnCheckinStart').disabled = false; q('#btnCheckinStart').textContent = 'Retry';
        checkinRunning = false; return;
    }

    navigator.geolocation.getCurrentPosition(
        function (pos) {
            var lat      = pos.coords.latitude;
            var lng      = pos.coords.longitude;
            var accuracy = pos.coords.accuracy;
            stepDone('step1');

            // Step 2 — Geofence (client-side preview — server validates authoritatively)
            stepActive('step2');
            if (q('#step2Desc')) q('#step2Desc').textContent = 'Distance check running...';
            setTimeout(function () {
                stepDone('step2');
                // Step 3 — Accuracy
                stepActive('step3');
                if (q('#step3Desc')) q('#step3Desc').textContent = 'Accuracy: ' + accuracy.toFixed(1) + 'm';
                setTimeout(function () {
                    stepDone('step3');
                    // Step 4 — Network
                    stepActive('step4');
                    if (q('#step4Desc')) q('#step4Desc').textContent = 'Checking IP subnet...';
                    setTimeout(function () {
                        stepDone('step4');
                        // Step 5 — Submit
                        stepActive('step5');
                        attPost('submit_checkin', {
                            latitude: lat, longitude: lng, accuracy: accuracy,
                            developer_mode: 0, rooted_device: 0, spoof_detected: 0, source: 'web'
                        }, function (j) {
                            stepDone('step5');
                            checkinRunning = false;
                            q('#btnCheckinStart').textContent = 'Done';
                            if (j.status === 'verified') {
                                showCheckinResult(true, '✓ Attendance Verified',
                                    'Distance: ' + j.distance + 'm from office. Status: Verified.');
                            } else if (j.status === 'suspicious') {
                                showCheckinResult(true, '⚠ Attendance Recorded with Flags',
                                    'Flags: ' + (j.flags || []).join(', ') + '. Distance: ' + j.distance + 'm.');
                            } else {
                                showCheckinResult(false, 'Attendance recorded.', '');
                            }
                            setTimeout(function () { location.reload(); }, 2500);
                        }, function (err) {
                            stepError('step5', err);
                            showCheckinResult(false, 'Attendance blocked.', err);
                            checkinRunning = false;
                            q('#btnCheckinStart').disabled = false;
                            q('#btnCheckinStart').textContent = 'Retry';
                        });
                    }, 400);
                }, 300);
            }, 300);
        },
        function (err) {
            stepError('step1', err.message || 'Location access denied.');
            showCheckinResult(false, 'Could not get GPS location.', 'Please allow location access and try again.');
            q('#btnCheckinStart').disabled = false; q('#btnCheckinStart').textContent = 'Retry';
            checkinRunning = false;
        },
        { enableHighAccuracy: true, timeout: 15000, maximumAge: 0 }
    );
});

// ── Check-out ──────────────────────────────────────────────────────────────────
if (q('#btnCheckout')) {
    q('#btnCheckout').addEventListener('click', function () {
        if (!confirm('Confirm check-out for today?')) return;
        this.disabled = true; this.textContent = 'Processing...';
        var btn = this;
        attPost('submit_checkout', {}, function () {
            location.reload();
        }, function (err) {
            alert(err); btn.disabled = false; btn.textContent = 'Check-Out';
        });
    });
}

// ── Stats (admin) ──────────────────────────────────────────────────────────────
if (IS_ADMIN) {
    attPost('get_stats', {}, function (j) {
        function setS(id, v) { var e = q('#' + id); if (e) e.textContent = v; }
        setS('statTotal',     j.total_today);
        setS('statPresent',   j.present);
        setS('statSuspicious',j.suspicious);
        setS('statBlocked',   j.blocked);
    });
}

// ── Charts (admin) ─────────────────────────────────────────────────────────────
if (IS_ADMIN) {
    var chartCfgBase = {
        responsive: true,
        plugins: { legend: { labels: { color: '#71717a', font: { size: 11 } } } },
        scales: {
            x: { ticks: { color: '#52525b', font: { size: 11 } }, grid: { color: 'rgba(255,255,255,.04)' } },
            y: { ticks: { color: '#52525b', font: { size: 11 } }, grid: { color: 'rgba(255,255,255,.06)' }, beginAtZero: true }
        }
    };

    attPost('get_chart_data', {}, function (j) {
        // Weekly trend
        new Chart(q('#chartWeekly'), {
            type: 'bar',
            data: {
                labels: j.days,
                datasets: [
                    { label: 'Check-ins',  data: j.checkins,  backgroundColor: 'rgba(139,92,246,.55)',  borderColor: '#8b5cf6', borderWidth: 1.5, borderRadius: 5 },
                    { label: 'Suspicious', data: j.suspicious, backgroundColor: 'rgba(251,191,36,.4)',  borderColor: '#fbbf24', borderWidth: 1.5, borderRadius: 5 },
                    { label: 'Blocked',    data: j.blocked,    backgroundColor: 'rgba(239,68,68,.35)',   borderColor: '#f87171', borderWidth: 1.5, borderRadius: 5 },
                ]
            },
            options: { ...chartCfgBase }
        });

        // Hourly
        new Chart(q('#chartHourly'), {
            type: 'line',
            data: {
                labels: j.hour_labels,
                datasets: [{
                    label: 'Check-ins',
                    data: j.hour_counts,
                    borderColor: '#a78bfa',
                    backgroundColor: 'rgba(167,139,250,.12)',
                    fill: true,
                    tension: 0.4,
                    pointRadius: 3,
                    pointBackgroundColor: '#8b5cf6'
                }]
            },
            options: { ...chartCfgBase }
        });

        // Event types bar
        if (j.event_types && j.event_types.length) {
            var evLabels = j.event_types.map(function (e) { return e.event_type; });
            var evCounts = j.event_types.map(function (e) { return parseInt(e.cnt, 10); });
            new Chart(q('#chartEvents'), {
                type: 'bar',
                data: {
                    labels: evLabels,
                    datasets: [{ label: 'Events', data: evCounts, backgroundColor: 'rgba(251,146,60,.5)', borderColor: '#fb923c', borderWidth: 1.5, borderRadius: 6 }]
                },
                options: { ...chartCfgBase, indexAxis: 'y' }
            });
        } else {
            q('#chartEvents').parentElement.innerHTML = '<p class="text-xs text-zinc-600 text-center py-4">No suspicious events in the last 7 days.</p>';
        }
    });

    // Recent suspicious
    attPost('get_suspicious_logs', { page: 1 }, function (j) {
        var rows = j.rows.slice(0, 8);
        if (!rows.length) {
            q('#recentSuspiciousTable').innerHTML = '<p class="text-xs text-zinc-600">No suspicious events recorded.</p>';
            return;
        }
        var html = '<table class="att-table"><thead><tr><th>Time</th><th>User</th><th>Event</th><th>Severity</th><th>IP</th></tr></thead><tbody>';
        rows.forEach(function (r) {
            html += '<tr>'
                + '<td class="mono">' + (r.created_at || '').substring(0,16) + '</td>'
                + '<td>' + esc(r.username || 'Guest') + '</td>'
                + '<td>' + esc(r.event_type) + '</td>'
                + '<td><span class="att-sev-' + esc(r.severity) + ' font-bold text-xs uppercase">' + esc(r.severity) + '</span></td>'
                + '<td class="mono">' + esc(r.ip_address || '—') + '</td>'
                + '</tr>';
        });
        html += '</tbody></table>';
        q('#recentSuspiciousTable').innerHTML = html;
    });
}

// ── Attendance logs table ──────────────────────────────────────────────────────
var logsPage = 1;
function loadLogs() {
    var wrap = q('#logsTableWrap') || q('#myLogsWrap');
    if (!wrap) return;
    var date = IS_ADMIN && q('#logsFilterDate') ? q('#logsFilterDate').value : '';
    var stat = IS_ADMIN && q('#logsFilterStatus') ? q('#logsFilterStatus').value : '';
    wrap.innerHTML = '<p class="text-xs text-zinc-500 att-pulse">Loading...</p>';
    attPost('get_attendance_logs', { page: logsPage, date: date, status: stat }, function (j) {
        if (!j.rows.length) {
            wrap.innerHTML = '<p class="text-xs text-zinc-600 py-4 text-center">No attendance records found.</p>';
            var pg = q('#logsPagination') || q('#myLogsPagination');
            if (pg) pg.innerHTML = '';
            return;
        }
        var html = '<table class="att-table"><thead><tr>'
            + (IS_ADMIN ? '<th>Employee</th>' : '')
            + '<th>Check-In</th><th>Check-Out</th><th>Distance</th><th>Accuracy</th>'
            + '<th>BSSID</th><th>IP Address</th><th>Status</th><th>Flags</th>'
            + '</tr></thead><tbody>';
        j.rows.forEach(function (r) {
            var flags = '';
            try { var f = JSON.parse(r.security_flags || '[]'); flags = f.join(', '); } catch(e) {}
            html += '<tr>'
                + (IS_ADMIN ? '<td class="font-medium">' + esc(r.username || 'user_'+r.user_id) + '</td>' : '')
                + '<td class="mono">' + esc((r.check_in||'').substring(0,16)) + '</td>'
                + '<td class="mono">' + esc((r.check_out||'—').substring(0,16)) + '</td>'
                + '<td>' + (r.distance_m ? parseFloat(r.distance_m).toFixed(1) + 'm' : '—') + '</td>'
                + '<td>' + (r.gps_accuracy ? parseFloat(r.gps_accuracy).toFixed(1) + 'm' : '—') + '</td>'
                + '<td class="mono text-zinc-500">' + esc(r.wifi_bssid || '—') + '</td>'
                + '<td class="mono text-zinc-500">' + esc(r.ip_address || '—') + '</td>'
                + '<td>' + statusBadge(r.attendance_status) + '</td>'
                + '<td class="text-xs text-zinc-500">' + esc(flags || '—') + '</td>'
                + '</tr>';
        });
        html += '</tbody></table>';
        wrap.innerHTML = html;
        renderPagination(q('#logsPagination') || q('#myLogsPagination'), j.page, j.pages, function (p) { logsPage = p; loadLogs(); });
    });
}

if (IS_ADMIN) {
    if (q('#btnLogsFilter')) q('#btnLogsFilter').addEventListener('click', function () { logsPage = 1; loadLogs(); });
    if (q('#btnLogsClear')) q('#btnLogsClear').addEventListener('click', function () {
        if (q('#logsFilterDate')) q('#logsFilterDate').value = '';
        if (q('#logsFilterStatus')) q('#logsFilterStatus').value = '';
        logsPage = 1; loadLogs();
    });
}

// ── Suspicious logs ────────────────────────────────────────────────────────────
var suspPage = 1;
function loadSuspicious() {
    var wrap = q('#suspTableWrap');
    if (!wrap) return;
    var sev = IS_ADMIN && q('#suspFilterSev') ? q('#suspFilterSev').value : '';
    wrap.innerHTML = '<p class="text-xs text-zinc-500 att-pulse">Loading...</p>';
    attPost('get_suspicious_logs', { page: suspPage, severity: sev }, function (j) {
        if (!j.rows.length) {
            wrap.innerHTML = '<p class="text-xs text-zinc-600 py-4 text-center">No suspicious events found.</p>';
            if (q('#suspPagination')) q('#suspPagination').innerHTML = '';
            return;
        }
        var html = '<table class="att-table"><thead><tr>'
            + '<th>Time</th>' + (IS_ADMIN ? '<th>User</th>' : '')
            + '<th>Event Type</th><th>Description</th><th>Severity</th><th>IP Address</th>'
            + '</tr></thead><tbody>';
        j.rows.forEach(function (r) {
            html += '<tr>'
                + '<td class="mono">' + esc((r.created_at||'').substring(0,16)) + '</td>'
                + (IS_ADMIN ? '<td>' + esc(r.username || 'user_' + (r.user_id||'?')) + '</td>' : '')
                + '<td class="font-medium text-amber-400">' + esc(r.event_type) + '</td>'
                + '<td class="text-zinc-400 text-xs" style="max-width:200px;word-break:break-word;">' + esc(r.description||'') + '</td>'
                + '<td><span class="att-sev-' + esc(r.severity) + ' font-bold text-xs uppercase">' + esc(r.severity) + '</span></td>'
                + '<td class="mono text-zinc-500">' + esc(r.ip_address||'—') + '</td>'
                + '</tr>';
        });
        html += '</tbody></table>';
        wrap.innerHTML = html;
        renderPagination(q('#suspPagination'), j.page, j.pages, function (p) { suspPage = p; loadSuspicious(); });
    });
}
if (IS_ADMIN && q('#btnSuspFilter')) {
    q('#btnSuspFilter').addEventListener('click', function () { suspPage = 1; loadSuspicious(); });
}

// ── Trusted networks ───────────────────────────────────────────────────────────
function loadNetworks() {
    var grid = q('#networksGrid');
    if (!grid) return;
    attPost('get_trusted_networks', {}, function (j) {
        if (!j.rows.length) {
            grid.innerHTML = '<p class="text-xs text-zinc-600 col-span-full py-4">No trusted networks registered. Click "Register Network" to add one.</p>';
            return;
        }
        grid.innerHTML = j.rows.map(function (n) {
            return '<div class="att-network-card">'
                + '<div class="flex items-center justify-between mb-2">'
                + '<p class="text-sm font-bold text-zinc-200">' + esc(n.name) + '</p>'
                + '<button type="button" class="text-zinc-600 hover:text-red-400 transition-colors net-del-btn" data-id="' + n.id + '" title="Delete">'
                + '<svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>'
                + '</button></div>'
                + '<div class="flex flex-col gap-1 text-xs">'
                + (n.ssid   ? '<p><span class="text-zinc-500">SSID:</span> <span class="text-zinc-300">' + esc(n.ssid) + '</span></p>' : '')
                + (n.bssid  ? '<p><span class="text-zinc-500">BSSID:</span> <span class="font-mono text-violet-300">' + esc(n.bssid) + '</span></p>' : '')
                + (n.subnet ? '<p><span class="text-zinc-500">Subnet:</span> <span class="font-mono text-zinc-300">' + esc(n.subnet) + '</span></p>' : '')
                + (n.gateway? '<p><span class="text-zinc-500">Gateway:</span> <span class="font-mono text-zinc-400">' + esc(n.gateway) + '</span></p>' : '')
                + '<p class="text-zinc-600 mt-1">Added ' + (n.created_at||'').substring(0,10) + '</p>'
                + '</div></div>';
        }).join('');
        grid.querySelectorAll('.net-del-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                if (!confirm('Delete this trusted network?')) return;
                attPost('delete_trusted_network', { id: btn.dataset.id }, function () { loadNetworks(); }, function (e) { alert(e); });
            });
        });
    });
}
var modalNet = q('#modalNetwork');
if (q('#btnAddNetwork')) {
    q('#btnAddNetwork').addEventListener('click', function () {
        ['netName','netSsid','netBssid','netSubnet','netGateway'].forEach(function (id) { var e = q('#'+id); if (e) e.value = ''; });
        if (q('#netError')) q('#netError').classList.add('hidden');
        show(modalNet);
    });
}
if (q('#btnNetCancel')) q('#btnNetCancel').addEventListener('click', function () { hide(modalNet); });
if (modalNet) modalNet.addEventListener('click', function (e) { if (e.target === modalNet) hide(modalNet); });
if (q('#btnNetSave')) {
    q('#btnNetSave').addEventListener('click', function () {
        var name = (q('#netName').value||'').trim();
        if (!name) { q('#netError').textContent = 'Name is required.'; q('#netError').classList.remove('hidden'); return; }
        q('#btnNetSave').disabled = true;
        attPost('add_trusted_network', {
            name:    q('#netName').value,
            ssid:    q('#netSsid').value,
            bssid:   q('#netBssid').value,
            subnet:  q('#netSubnet').value,
            gateway: q('#netGateway').value,
        }, function () {
            hide(modalNet);
            q('#btnNetSave').disabled = false;
            loadNetworks();
        }, function (e) {
            q('#netError').textContent = e;
            q('#netError').classList.remove('hidden');
            q('#btnNetSave').disabled = false;
        });
    });
}

// ── Settings ───────────────────────────────────────────────────────────────────
if (q('#btnSaveSettings')) {
    q('#btnSaveSettings').addEventListener('click', function () {
        var form = q('#settingsForm');
        var fd = {};
        form.querySelectorAll('[name]').forEach(function (el) {
            if (el.type === 'checkbox') {
                fd[el.name] = el.checked ? '1' : '0';
            } else {
                fd[el.name] = el.value;
            }
        });
        q('#settingsSaved').classList.add('hidden');
        q('#settingsErr').classList.add('hidden');
        q('#btnSaveSettings').disabled = true;
        attPost('save_settings', fd, function () {
            q('#btnSaveSettings').disabled = false;
            q('#settingsSaved').classList.remove('hidden');
            setTimeout(function () { q('#settingsSaved').classList.add('hidden'); }, 3000);
        }, function (e) {
            q('#btnSaveSettings').disabled = false;
            q('#settingsErr').textContent = e;
            q('#settingsErr').classList.remove('hidden');
        });
    });
}

// ── Pagination helper ──────────────────────────────────────────────────────────
function renderPagination(container, current, total, cb) {
    if (!container) return;
    if (total <= 1) { container.innerHTML = ''; return; }
    var html = '';
    for (var i = 1; i <= total; i++) {
        html += '<button type="button" class="w-8 h-8 rounded-lg text-xs font-semibold transition-colors '
            + (i === current
                ? 'bg-violet-600 text-white'
                : 'bg-white/5 text-zinc-400 hover:bg-white/10')
            + '" data-page="' + i + '">' + i + '</button>';
    }
    container.innerHTML = html;
    container.querySelectorAll('button').forEach(function (btn) {
        btn.addEventListener('click', function () { cb(parseInt(btn.dataset.page, 10)); });
    });
}

// ── Badge + escape helpers ─────────────────────────────────────────────────────
function esc(s) {
    return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function statusBadge(s) {
    var map = {
        verified:     ['att-badge-verified',   'Verified'],
        suspicious:   ['att-badge-suspicious', 'Suspicious'],
        blocked:      ['att-badge-blocked',     'Blocked'],
        pending_sync: ['att-badge-pending',    'Pending Sync'],
    };
    var m = map[s] || ['att-badge-pending', s];
    return '<span class="att-badge ' + m[0] + '">' + m[1] + '</span>';
}

// ── Initial data load ──────────────────────────────────────────────────────────
loadLogs();
loadSuspicious();
if (IS_ADMIN) loadNetworks();

})();
</script>

<?php include __DIR__ . '/../footer/footer.php'; ?>
