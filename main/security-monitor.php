<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';
require_once __DIR__ . '/../php/includes/security_monitor.php';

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

$pageTitle = 'Security Monitor';
$isAdmin = isCurrentUserAdmin();
$tab = trim((string) ($_GET['tab'] ?? 'events'));
$allowedTabs = $isAdmin ? ['events', 'audit', 'errors', 'threats'] : ['events', 'audit'];
if (!in_array($tab, $allowedTabs, true)) {
    $tab = 'events';
}

$db = Database::getInstance()->getConnection();
securityMonitorEnsureSchema($db);

$evSearch = trim((string) ($_GET['ev_search'] ?? ''));
$evModule = trim((string) ($_GET['ev_module'] ?? 'all'));
$evSeverity = trim((string) ($_GET['ev_severity'] ?? 'all'));
$evDate = trim((string) ($_GET['ev_date'] ?? date('Y-m-d')));
$evUser = trim((string) ($_GET['ev_user'] ?? 'all'));

$auditSearch = trim((string) ($_GET['audit_search'] ?? ''));
$auditModule = trim((string) ($_GET['audit_module'] ?? 'all'));
$auditDate = trim((string) ($_GET['audit_date'] ?? date('Y-m-d')));

$errorSeverity = trim((string) ($_GET['error_severity'] ?? 'all'));
$errorStatus = trim((string) ($_GET['error_status'] ?? 'all'));

function smFetchSecurityEvents(PDO $db, array $filters, int $limit = 200): array
{
    $events = [];

    if (smTableExists($db, 'security_events')) {
        $where = ['DATE(se.created_at) = ?'];
        $params = [$filters['date']];
        if ($filters['module'] !== 'all') {
            $where[] = 'se.module = ?';
            $params[] = $filters['module'];
        }
        if ($filters['severity'] !== 'all') {
            $where[] = 'se.severity = ?';
            $params[] = $filters['severity'];
        }
        if ($filters['user'] !== 'all') {
            $where[] = 'se.user_id = ?';
            $params[] = (int) $filters['user'];
        }
        if ($filters['search'] !== '') {
            $where[] = '(se.event_type LIKE ? OR se.description LIKE ? OR u.username LIKE ?)';
            $like = '%' . $filters['search'] . '%';
            $params[] = $like;
            $params[] = $like;
            $params[] = $like;
        }
        $sql = "SELECT se.created_at, se.user_id, u.username, se.module, se.event_type, se.severity, se.description, se.action_taken, se.status, se.ip_address
                FROM security_events se
                LEFT JOIN users u ON u.user_id = se.user_id
                WHERE " . implode(' AND ', $where) . ' ORDER BY se.created_at DESC LIMIT ' . (int) $limit;
        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $events[] = $row;
        }
    }

    if (smTableExists($db, 'suspicious_logs')) {
        $where = ['DATE(s.created_at) = ?'];
        $params = [$filters['date']];
        if ($filters['severity'] !== 'all') {
            $where[] = 's.severity = ?';
            $params[] = $filters['severity'];
        }
        if ($filters['user'] !== 'all') {
            $where[] = 's.user_id = ?';
            $params[] = (int) $filters['user'];
        }
        if ($filters['search'] !== '') {
            $where[] = '(s.event_type LIKE ? OR s.description LIKE ? OR u.username LIKE ?)';
            $like = '%' . $filters['search'] . '%';
            $params[] = $like;
            $params[] = $like;
            $params[] = $like;
        }
        $moduleFilter = $filters['module'] === 'all' || $filters['module'] === 'Attendance';
        if ($moduleFilter) {
            $sql = "SELECT s.created_at, s.user_id, u.username, 'Attendance' AS module, s.event_type, s.severity, s.description, s.action_taken, 'Open' AS status, s.ip_address
                    FROM suspicious_logs s
                    LEFT JOIN users u ON u.user_id = s.user_id
                    WHERE " . implode(' AND ', $where) . ' ORDER BY s.created_at DESC LIMIT ' . (int) $limit;
            $stmt = $db->prepare($sql);
            $stmt->execute($params);
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $events[] = $row;
            }
        }
    }

    if (smTableExists($db, 'login_attempts') && ($filters['module'] === 'all' || $filters['module'] === 'Authentication')) {
        $sql = "SELECT la.created_at, la.user_id, u.username, 'Authentication' AS module,
                       CASE WHEN la.status = 'failed' THEN 'Failed Login Attempt' ELSE 'Successful Login' END AS event_type,
                       CASE WHEN la.status = 'failed' THEN 'Medium' ELSE 'Low' END AS severity,
                       CONCAT('Login attempt from IP ', COALESCE(la.ip_address, 'unknown'), ' (', la.status, ')') AS description,
                       CASE WHEN la.status = 'failed' THEN 'Warning Generated' ELSE 'Logged for Review' END AS action_taken,
                       CASE WHEN la.status = 'failed' THEN 'Open' ELSE 'Closed' END AS status,
                       la.ip_address
                FROM login_attempts la
                LEFT JOIN users u ON u.user_id = la.user_id
                WHERE DATE(la.created_at) = ?";
        $params = [$filters['date']];
        if ($filters['severity'] === 'Medium') {
            $sql .= " AND la.status = 'failed'";
        } elseif ($filters['severity'] === 'Low') {
            $sql .= " AND la.status = 'success'";
        }
        $sql .= ' ORDER BY la.created_at DESC LIMIT 80';
        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if ($filters['search'] !== '') {
                $hay = strtolower($row['event_type'] . ' ' . $row['description'] . ' ' . ($row['username'] ?? ''));
                if (!str_contains($hay, strtolower($filters['search']))) {
                    continue;
                }
            }
            $events[] = $row;
        }
    }

    usort($events, static function (array $a, array $b): int {
        return strtotime((string) ($b['created_at'] ?? '')) <=> strtotime((string) ($a['created_at'] ?? ''));
    });

    return array_slice($events, 0, $limit);
}

function smFetchAuditRows(PDO $db, array $filters, int $limit = 200): array
{
    if (!smTableExists($db, 'audit_logs')) {
        return [];
    }
    $hasIp = smColumnExists($db, 'audit_logs', 'ip_address');
    $hasStatus = smColumnExists($db, 'audit_logs', 'status');
    $ipCol = $hasIp ? 'a.ip_address' : "'' AS ip_address";
    $statusCol = $hasStatus ? 'a.status' : "'Success' AS status";

    $where = ['DATE(a.created_at) = ?'];
    $params = [$filters['date']];
    if ($filters['module'] !== 'all') {
        $where[] = 'a.module = ?';
        $params[] = $filters['module'];
    }
    if ($filters['search'] !== '') {
        $where[] = '(a.action LIKE ? OR a.description LIKE ? OR u.username LIKE ? OR a.module LIKE ?)';
        $like = '%' . $filters['search'] . '%';
        $params[] = $like;
        $params[] = $like;
        $params[] = $like;
        $params[] = $like;
    }

    $sql = "SELECT a.created_at, a.user_id, u.username, a.module, a.action, {$ipCol}, {$statusCol}
            FROM audit_logs a
            LEFT JOIN users u ON u.user_id = a.user_id
            WHERE " . implode(' AND ', $where) . '
            ORDER BY a.created_at DESC
            LIMIT ' . (int) $limit;
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

function smFetchErrorRows(PDO $db, int $limit = 200): array
{
    $rows = [];
    if (smTableExists($db, 'error_logs')) {
        $stmt = $db->query(
            "SELECT created_at, module, error_type, description, severity, status
             FROM error_logs ORDER BY created_at DESC LIMIT " . (int) $limit
        );
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    if ($rows === [] && smTableExists($db, 'error_log')) {
        $legacy = $db->query('SELECT id, type, module, data FROM error_log ORDER BY id DESC LIMIT ' . (int) $limit)->fetchAll(PDO::FETCH_ASSOC);
        foreach ($legacy as $row) {
            $decoded = json_decode((string) ($row['data'] ?? ''), true);
            $message = is_array($decoded) ? (string) ($decoded['message'] ?? $row['data']) : (string) $row['data'];
            $time = is_array($decoded) ? (string) ($decoded['timestamp'] ?? '') : '';
            $rows[] = [
                'created_at' => $time !== '' ? $time : date('Y-m-d H:i:s'),
                'module' => (string) ($row['module'] ?? 'system'),
                'error_type' => (string) ($row['type'] ?? 'SYSTEM'),
                'description' => $message,
                'severity' => 'High',
                'status' => 'Investigating',
            ];
        }
    }

    return $rows;
}

$securityEvents = smFetchSecurityEvents($db, [
    'search' => $evSearch,
    'module' => $evModule,
    'severity' => $evSeverity,
    'date' => $evDate,
    'user' => $evUser,
]);

$auditRows = smFetchAuditRows($db, [
    'search' => $auditSearch,
    'module' => $auditModule,
    'date' => $auditDate,
]);

$errorRows = $isAdmin ? smFetchErrorRows($db, 250) : [];
if ($isAdmin && $errorSeverity !== 'all') {
    $errorRows = array_values(array_filter($errorRows, static fn(array $r): bool => ($r['severity'] ?? '') === $errorSeverity));
}
if ($isAdmin && $errorStatus !== 'all') {
    $errorRows = array_values(array_filter($errorRows, static fn(array $r): bool => ($r['status'] ?? '') === $errorStatus));
}

$threatRows = array_values(array_filter($securityEvents, static function (array $row): bool {
    $sev = (string) ($row['severity'] ?? '');
    return in_array($sev, ['High', 'Critical'], true);
}));

$totalSecurityEvents = count($securityEvents);
$criticalAlerts = count(array_filter($securityEvents, static fn(array $r): bool => ($r['severity'] ?? '') === 'Critical'));
$failedAuthToday = smTableExists($db, 'login_attempts')
    ? (int) $db->query("SELECT COUNT(*) FROM login_attempts WHERE status='failed' AND DATE(created_at)=CURDATE()")->fetchColumn()
    : 0;
$suspiciousAttendance = smTableExists($db, 'attendance_logs')
    ? (int) $db->query("SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in)=CURDATE() AND attendance_status <> 'Verified'")->fetchColumn()
    : 0;
$systemErrors = smTableExists($db, 'error_logs')
    ? (int) $db->query('SELECT COUNT(*) FROM error_logs')->fetchColumn()
    : (smTableExists($db, 'error_log') ? (int) $db->query('SELECT COUNT(*) FROM error_log')->fetchColumn() : 0);
$blockedActivities = count(array_filter($securityEvents, static function (array $r): bool {
    return str_contains(strtolower((string) ($r['action_taken'] ?? '')), 'block');
}));

$employeeOptions = $db->query('SELECT user_id, username FROM users ORDER BY username ASC')->fetchAll(PDO::FETCH_ASSOC);

$recentActivity = array_slice($securityEvents, 0, 12);

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content flex-1" id="mainContent">
    <div class="px-3 sm:px-4 lg:px-6 pb-6 pt-3 max-w-[1700px] mx-auto w-full">
        <header class="mb-5">
            <nav class="text-xs sm:text-sm text-zinc-500 mb-2" aria-label="Breadcrumb">
                <ol class="flex flex-wrap items-center gap-1.5">
                    <li><a href="<?php echo htmlspecialchars(APP_INDEX . '?page=home', ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300 transition-colors">Home</a></li>
                    <li class="text-zinc-600" aria-hidden="true">/</li>
                    <li class="text-zinc-300 font-medium">Security Monitor</li>
                </ol>
            </nav>
            <h1 class="text-3xl font-bold text-zinc-100">Security Monitor</h1>
            <p class="text-zinc-400 mt-1">Centralized cybersecurity operations monitoring for ITSuite</p>
        </header>

        <div class="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3 mb-5">
            <div class="soc-stat-card rounded-xl p-3"><p class="soc-stat-label">Total Security Events</p><p class="soc-stat-value"><?php echo number_format($totalSecurityEvents); ?></p></div>
            <div class="soc-stat-card rounded-xl p-3 soc-stat-critical"><p class="soc-stat-label">Critical Alerts</p><p class="soc-stat-value text-red-200"><?php echo number_format($criticalAlerts); ?></p></div>
            <div class="soc-stat-card rounded-xl p-3"><p class="soc-stat-label">Failed Authentication</p><p class="soc-stat-value text-orange-200"><?php echo number_format($failedAuthToday); ?></p></div>
            <div class="soc-stat-card rounded-xl p-3"><p class="soc-stat-label">Suspicious Attendance</p><p class="soc-stat-value text-orange-200"><?php echo number_format($suspiciousAttendance); ?></p></div>
            <div class="soc-stat-card rounded-xl p-3"><p class="soc-stat-label">System Errors</p><p class="soc-stat-value"><?php echo number_format($systemErrors); ?></p></div>
            <div class="soc-stat-card rounded-xl p-3"><p class="soc-stat-label">Blocked Activities</p><p class="soc-stat-value text-red-200"><?php echo number_format($blockedActivities); ?></p></div>
        </div>

        <section class="dashboard-glass-panel rounded-xl p-2 sm:p-3 mb-5">
            <div class="flex flex-wrap gap-2">
                <?php
                $tabs = ['events' => 'Security Events', 'audit' => 'Audit Activity'];
                if ($isAdmin) {
                    $tabs['errors'] = 'Error Logs';
                    $tabs['threats'] = 'Threat Alerts';
                }
                foreach ($tabs as $tabKey => $tabLabel):
                    ?>
                    <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=security-monitor&tab=' . $tabKey, ENT_QUOTES, 'UTF-8'); ?>"
                       class="soc-tab-btn <?php echo $tab === $tabKey ? 'soc-tab-btn-active' : ''; ?>">
                        <?php echo htmlspecialchars($tabLabel, ENT_QUOTES, 'UTF-8'); ?>
                    </a>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="dashboard-glass-panel rounded-xl p-4 mb-5">
            <h2 class="text-sm font-semibold text-zinc-100 mb-3">Recent Activity</h2>
            <div class="soc-activity-feed max-h-44 overflow-y-auto pr-1">
                <?php if ($recentActivity === []): ?>
                    <p class="text-sm text-zinc-500">No recent security activity recorded.</p>
                <?php else: foreach ($recentActivity as $act): ?>
                    <div class="soc-activity-item">
                        <span class="soc-activity-dot"></span>
                        <p class="text-sm text-zinc-300">
                            <span class="text-zinc-100 font-medium"><?php echo htmlspecialchars((string) ($act['username'] ?? 'System'), ENT_QUOTES, 'UTF-8'); ?></span>
                            — <?php echo htmlspecialchars((string) ($act['event_type'] ?? 'Event'), ENT_QUOTES, 'UTF-8'); ?>
                            <span class="text-zinc-500">(<?php echo htmlspecialchars((string) ($act['module'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>)</span>
                        </p>
                        <span class="text-xs text-zinc-500"><?php echo htmlspecialchars(formatAppTime((string) ($act['created_at'] ?? '')), ENT_QUOTES, 'UTF-8'); ?></span>
                    </div>
                <?php endforeach; endif; ?>
            </div>
        </section>

        <?php if ($tab === 'events'): ?>
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">Security Events</h2>
                <form method="get" class="grid grid-cols-1 md:grid-cols-6 gap-2 mb-3">
                    <input type="hidden" name="page" value="security-monitor">
                    <input type="hidden" name="tab" value="events">
                    <input type="date" name="ev_date" value="<?php echo htmlspecialchars($evDate, ENT_QUOTES, 'UTF-8'); ?>" class="soc-input">
                    <select name="ev_module" class="soc-input">
                        <option value="all">All modules</option>
                        <?php foreach (['Attendance', 'Vault Password', 'File Manager', 'Authentication'] as $mod): ?>
                            <option value="<?php echo htmlspecialchars($mod, ENT_QUOTES, 'UTF-8'); ?>" <?php echo $evModule === $mod ? 'selected' : ''; ?>><?php echo htmlspecialchars($mod, ENT_QUOTES, 'UTF-8'); ?></option>
                        <?php endforeach; ?>
                    </select>
                    <select name="ev_severity" class="soc-input">
                        <option value="all">All severity</option>
                        <?php foreach (['Low', 'Medium', 'High', 'Critical'] as $sev): ?>
                            <option value="<?php echo $sev; ?>" <?php echo $evSeverity === $sev ? 'selected' : ''; ?>><?php echo $sev; ?></option>
                        <?php endforeach; ?>
                    </select>
                    <select name="ev_user" class="soc-input">
                        <option value="all">All users</option>
                        <?php foreach ($employeeOptions as $emp): ?>
                            <option value="<?php echo (int) $emp['user_id']; ?>" <?php echo $evUser === (string) $emp['user_id'] ? 'selected' : ''; ?>><?php echo htmlspecialchars((string) $emp['username'], ENT_QUOTES, 'UTF-8'); ?></option>
                        <?php endforeach; ?>
                    </select>
                    <input type="text" name="ev_search" value="<?php echo htmlspecialchars($evSearch, ENT_QUOTES, 'UTF-8'); ?>" placeholder="Search events" class="soc-input">
                    <button type="submit" class="soc-btn-primary">Apply</button>
                </form>
                <div class="overflow-x-auto rounded-lg border border-white/10">
                    <table class="min-w-[1200px] w-full divide-y divide-white/10 text-sm">
                        <thead>
                            <tr class="text-left text-xs uppercase tracking-wide text-zinc-400">
                                <th class="px-3 py-2">Timestamp</th>
                                <th class="px-3 py-2">User</th>
                                <th class="px-3 py-2">Module</th>
                                <th class="px-3 py-2">Event Type</th>
                                <th class="px-3 py-2">Severity</th>
                                <th class="px-3 py-2">Description</th>
                                <th class="px-3 py-2">Action Taken</th>
                                <th class="px-3 py-2">Status</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-white/10">
                            <?php if ($securityEvents === []): ?>
                                <tr><td colspan="8" class="px-3 py-8 text-center text-zinc-500">No security events for selected filters.</td></tr>
                            <?php else: foreach ($securityEvents as $row): ?>
                                <tr class="hover:bg-white/5">
                                    <td class="px-3 py-2 text-zinc-300"><?php echo htmlspecialchars(formatAppDateTime((string) ($row['created_at'] ?? '')), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-100"><?php echo htmlspecialchars((string) ($row['username'] ?? 'System'), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-violet-200"><?php echo htmlspecialchars((string) ($row['module'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-200"><?php echo htmlspecialchars((string) ($row['event_type'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2"><span class="inline-flex px-2 py-1 rounded-full text-xs border <?php echo securityMonitorSeverityClass((string) ($row['severity'] ?? 'Low')); ?>"><?php echo htmlspecialchars((string) ($row['severity'] ?? 'Low'), ENT_QUOTES, 'UTF-8'); ?></span></td>
                                    <td class="px-3 py-2 text-zinc-400"><?php echo htmlspecialchars((string) ($row['description'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-300"><?php echo htmlspecialchars((string) ($row['action_taken'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2"><span class="inline-flex px-2 py-1 rounded-full text-xs <?php echo securityMonitorStatusClass((string) ($row['status'] ?? 'Open')); ?>"><?php echo htmlspecialchars((string) ($row['status'] ?? 'Open'), ENT_QUOTES, 'UTF-8'); ?></span></td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </section>
        <?php endif; ?>

        <?php if ($tab === 'audit'): ?>
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">Audit Activity</h2>
                <form method="get" class="grid grid-cols-1 md:grid-cols-4 gap-2 mb-3">
                    <input type="hidden" name="page" value="security-monitor">
                    <input type="hidden" name="tab" value="audit">
                    <input type="date" name="audit_date" value="<?php echo htmlspecialchars($auditDate, ENT_QUOTES, 'UTF-8'); ?>" class="soc-input">
                    <select name="audit_module" class="soc-input">
                        <option value="all">All modules</option>
                        <?php foreach (['auth', 'attendance', 'users', 'file-manager', 'company', 'storage'] as $mod): ?>
                            <option value="<?php echo htmlspecialchars($mod, ENT_QUOTES, 'UTF-8'); ?>" <?php echo $auditModule === $mod ? 'selected' : ''; ?>><?php echo htmlspecialchars($mod, ENT_QUOTES, 'UTF-8'); ?></option>
                        <?php endforeach; ?>
                    </select>
                    <input type="text" name="audit_search" value="<?php echo htmlspecialchars($auditSearch, ENT_QUOTES, 'UTF-8'); ?>" placeholder="Search audit logs" class="soc-input">
                    <button type="submit" class="soc-btn-primary">Apply</button>
                </form>
                <div class="overflow-x-auto rounded-lg border border-white/10">
                    <table class="min-w-[900px] w-full divide-y divide-white/10 text-sm">
                        <thead>
                            <tr class="text-left text-xs uppercase tracking-wide text-zinc-400">
                                <th class="px-3 py-2">Timestamp</th>
                                <th class="px-3 py-2">User</th>
                                <th class="px-3 py-2">Module</th>
                                <th class="px-3 py-2">Action</th>
                                <th class="px-3 py-2">IP Address</th>
                                <th class="px-3 py-2">Status</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-white/10">
                            <?php if ($auditRows === []): ?>
                                <tr><td colspan="6" class="px-3 py-8 text-center text-zinc-500">No audit activity found.</td></tr>
                            <?php else: foreach ($auditRows as $row): ?>
                                <tr class="hover:bg-white/5">
                                    <td class="px-3 py-2 text-zinc-300"><?php echo htmlspecialchars(formatAppDateTime((string) ($row['created_at'] ?? '')), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-100"><?php echo htmlspecialchars((string) ($row['username'] ?? 'System'), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-violet-200"><?php echo htmlspecialchars((string) ($row['module'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-200"><?php echo htmlspecialchars((string) ($row['action'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-300 font-mono"><?php echo htmlspecialchars((string) ($row['ip_address'] ?? '—'), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2"><span class="inline-flex px-2 py-1 rounded-full text-xs <?php echo securityMonitorStatusClass((string) ($row['status'] ?? 'Success')); ?>"><?php echo htmlspecialchars((string) ($row['status'] ?? 'Success'), ENT_QUOTES, 'UTF-8'); ?></span></td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </section>
        <?php endif; ?>

        <?php if ($tab === 'errors' && $isAdmin): ?>
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">Error Logs</h2>
                <form method="get" class="grid grid-cols-1 md:grid-cols-4 gap-2 mb-3">
                    <input type="hidden" name="page" value="security-monitor">
                    <input type="hidden" name="tab" value="errors">
                    <select name="error_severity" class="soc-input">
                        <option value="all">All severity</option>
                        <?php foreach (['Low', 'Medium', 'High', 'Critical'] as $sev): ?>
                            <option value="<?php echo $sev; ?>" <?php echo $errorSeverity === $sev ? 'selected' : ''; ?>><?php echo $sev; ?></option>
                        <?php endforeach; ?>
                    </select>
                    <select name="error_status" class="soc-input">
                        <option value="all">All status</option>
                        <?php foreach (['Resolved', 'Investigating', 'Critical'] as $st): ?>
                            <option value="<?php echo $st; ?>" <?php echo $errorStatus === $st ? 'selected' : ''; ?>><?php echo $st; ?></option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="soc-btn-primary">Apply</button>
                </form>
                <div class="overflow-x-auto rounded-lg border border-white/10">
                    <table class="min-w-[1000px] w-full divide-y divide-white/10 text-sm">
                        <thead>
                            <tr class="text-left text-xs uppercase tracking-wide text-zinc-400">
                                <th class="px-3 py-2">Timestamp</th>
                                <th class="px-3 py-2">Module</th>
                                <th class="px-3 py-2">Error Type</th>
                                <th class="px-3 py-2">Description</th>
                                <th class="px-3 py-2">Severity</th>
                                <th class="px-3 py-2">Status</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-white/10">
                            <?php if ($errorRows === []): ?>
                                <tr><td colspan="6" class="px-3 py-8 text-center text-zinc-500">No error logs found.</td></tr>
                            <?php else: foreach ($errorRows as $row): ?>
                                <tr class="hover:bg-white/5">
                                    <td class="px-3 py-2 text-zinc-300"><?php echo htmlspecialchars(formatAppDateTime((string) ($row['created_at'] ?? '')), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-violet-200"><?php echo htmlspecialchars((string) ($row['module'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-200"><?php echo htmlspecialchars((string) ($row['error_type'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-400"><?php echo htmlspecialchars((string) ($row['description'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2"><span class="inline-flex px-2 py-1 rounded-full text-xs border <?php echo securityMonitorSeverityClass((string) ($row['severity'] ?? 'Medium')); ?>"><?php echo htmlspecialchars((string) ($row['severity'] ?? 'Medium'), ENT_QUOTES, 'UTF-8'); ?></span></td>
                                    <td class="px-3 py-2"><span class="inline-flex px-2 py-1 rounded-full text-xs <?php echo securityMonitorStatusClass((string) ($row['status'] ?? 'Investigating')); ?>"><?php echo htmlspecialchars((string) ($row['status'] ?? 'Investigating'), ENT_QUOTES, 'UTF-8'); ?></span></td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </section>
        <?php endif; ?>

        <?php if ($tab === 'threats' && $isAdmin): ?>
            <section class="dashboard-glass-panel rounded-xl p-4 soc-threat-panel">
                <h2 class="text-base font-semibold text-red-200 mb-4">Threat Alerts</h2>
                <div class="grid grid-cols-1 lg:grid-cols-2 gap-3">
                    <?php if ($threatRows === []): ?>
                        <p class="text-sm text-zinc-500 lg:col-span-2">No high-risk threat alerts for the selected period.</p>
                    <?php else: foreach ($threatRows as $threat): ?>
                        <article class="soc-threat-card">
                            <div class="flex items-start justify-between gap-2 mb-2">
                                <h3 class="text-sm font-semibold text-red-100"><?php echo htmlspecialchars((string) ($threat['event_type'] ?? 'Threat'), ENT_QUOTES, 'UTF-8'); ?></h3>
                                <span class="inline-flex px-2 py-1 rounded-full text-xs border <?php echo securityMonitorSeverityClass((string) ($threat['severity'] ?? 'High')); ?>"><?php echo htmlspecialchars((string) ($threat['severity'] ?? 'High'), ENT_QUOTES, 'UTF-8'); ?></span>
                            </div>
                            <p class="text-xs text-zinc-400 mb-1">Module: <span class="text-zinc-200"><?php echo htmlspecialchars((string) ($threat['module'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></span></p>
                            <p class="text-xs text-zinc-400 mb-1">User: <span class="text-zinc-200"><?php echo htmlspecialchars((string) ($threat['username'] ?? 'Unknown'), ENT_QUOTES, 'UTF-8'); ?></span></p>
                            <p class="text-xs text-zinc-400 mb-2">Time: <span class="text-zinc-200"><?php echo htmlspecialchars(formatAppDateTime((string) ($threat['created_at'] ?? '')), ENT_QUOTES, 'UTF-8'); ?></span></p>
                            <p class="text-sm text-zinc-300 mb-2"><?php echo htmlspecialchars((string) ($threat['description'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></p>
                            <p class="text-xs text-red-200 font-medium">Response: <?php echo htmlspecialchars((string) ($threat['action_taken'] ?? 'Security Alert Sent'), ENT_QUOTES, 'UTF-8'); ?></p>
                        </article>
                    <?php endforeach; endif; ?>
                </div>
            </section>
        <?php endif; ?>
    </div>
</main>

<style>
    #mainContent .dashboard-glass-panel {
        background: linear-gradient(165deg, rgba(255,255,255,.03) 0%, rgba(12,10,24,.18) 55%, rgba(6,4,14,.28) 100%);
        backdrop-filter: blur(16px) saturate(1.15);
        border: 1px solid rgba(255,255,255,.06);
        box-shadow: 0 16px 48px rgba(0,0,0,.25), inset 0 1px 0 rgba(255,255,255,.03);
    }
    .soc-stat-card {
        border: 1px solid rgba(255,255,255,.1);
        background: radial-gradient(ellipse at top right, rgba(168,85,247,.2), transparent 55%), linear-gradient(165deg, rgba(39,39,52,.78), rgba(12,12,18,.86));
        box-shadow: inset 0 1px 0 rgba(255,255,255,.08), 0 14px 28px rgba(0,0,0,.28);
    }
    .soc-stat-critical { border-color: rgba(244,63,94,.35); box-shadow: 0 0 18px rgba(244,63,94,.18); }
    .soc-stat-label { font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: #a1a1aa; font-weight: 600; }
    .soc-stat-value { font-size: 1.15rem; font-weight: 700; color: #fafafa; margin-top: .15rem; }
    .soc-tab-btn {
        display: inline-flex; align-items: center; border-radius: 10px; padding: .5rem .8rem; font-size: .78rem;
        color: #d4d4d8; border: 1px solid rgba(255,255,255,.1); background: rgba(255,255,255,.03);
    }
    .soc-tab-btn-active {
        background: linear-gradient(120deg, rgba(124,58,237,.55), rgba(219,39,119,.5));
        border-color: rgba(236,72,153,.5); color: #fff; box-shadow: 0 8px 24px rgba(124,58,237,.3);
    }
    .soc-input {
        width: 100%; border-radius: 10px; border: 1px solid rgba(255,255,255,.12); background: rgba(255,255,255,.05);
        color: #f4f4f5; padding: .5rem .65rem; font-size: .85rem;
    }
    .soc-btn-primary {
        border-radius: 10px; padding: .55rem .85rem; font-size: .85rem; font-weight: 600; color: #fff;
        background: linear-gradient(120deg, #7c3aed, #db2777); border: 1px solid rgba(255,255,255,.14);
    }
    .soc-activity-feed { display: flex; flex-direction: column; gap: .55rem; }
    .soc-activity-item {
        display: flex; align-items: center; justify-content: space-between; gap: .75rem;
        border: 1px solid rgba(255,255,255,.08); border-radius: 10px; padding: .45rem .65rem; background: rgba(255,255,255,.02);
    }
    .soc-activity-dot {
        width: 8px; height: 8px; border-radius: 999px; background: #a855f7; box-shadow: 0 0 10px rgba(168,85,247,.8);
        margin-right: .35rem; flex-shrink: 0;
    }
    .soc-threat-panel { border-color: rgba(244,63,94,.28); box-shadow: 0 0 28px rgba(244,63,94,.15); }
    .soc-threat-card {
        border: 1px solid rgba(244,63,94,.25); border-radius: 14px; padding: 1rem;
        background: linear-gradient(165deg, rgba(244,63,94,.08), rgba(12,10,24,.35));
        box-shadow: 0 0 20px rgba(244,63,94,.12);
        animation: socPulse 2.4s ease-in-out infinite;
    }
    @keyframes socPulse {
        0%, 100% { box-shadow: 0 0 16px rgba(244,63,94,.12); }
        50% { box-shadow: 0 0 24px rgba(244,63,94,.28); }
    }
</style>

<?php include __DIR__ . '/../footer/footer.php'; ?>
