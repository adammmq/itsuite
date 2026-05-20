<?php
/**
 * Main Entry Point - Dashboard
 * 
 * This is the main entry point for the application with dashboard.
 */

// Load configuration
require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/autoload.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';

// Start session
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Check if user is logged in
if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

$isDashboardAdmin = isCurrentUserAdmin();

$welcomeUsername = trim((string) ($_SESSION['username'] ?? ''));
$welcomeDisplayName = $welcomeUsername !== '' ? $welcomeUsername : 'User';
$welcomeHour = (int) date('G');
if ($welcomeHour < 12) {
    $welcomeGreeting = 'Good morning';
} elseif ($welcomeHour < 17) {
    $welcomeGreeting = 'Good afternoon';
} else {
    $welcomeGreeting = 'Good evening';
}

// Get database connection
$db = Database::getInstance()->getConnection();

function dashboardTableExists(PDO $db, string $table): bool
{
    static $cache = [];
    $key = strtolower(trim($table));
    if ($key === '') {
        return false;
    }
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

function dashboardColumnExists(PDO $db, string $table, string $column): bool
{
    static $cache = [];
    $key = strtolower(trim($table . '.' . $column));
    if ($key === '') {
        return false;
    }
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

function dashboardCountFromFirstExistingTable(PDO $db, array $tables): int
{
    foreach ($tables as $table) {
        if (!dashboardTableExists($db, $table)) {
            continue;
        }
        try {
            $n = (int) $db->query("SELECT COUNT(*) FROM `{$table}`")->fetchColumn();
            return $n;
        } catch (Throwable $e) {
            continue;
        }
    }
    return 0;
}

function dashboardCountTodayFromFirstExistingTable(PDO $db, array $tables, array $dateColumns): int
{
    foreach ($tables as $table) {
        if (!dashboardTableExists($db, $table)) {
            continue;
        }
        foreach ($dateColumns as $col) {
            if (!dashboardColumnExists($db, $table, $col)) {
                continue;
            }
            try {
                $n = (int) $db->query("SELECT COUNT(*) FROM `{$table}` WHERE DATE(`{$col}`) = CURDATE()")->fetchColumn();
                return $n;
            } catch (Throwable $e) {
                continue;
            }
        }
    }
    return 0;
}

// Defaults (kept for backward-compatible sections lower in this file)
$totalProducts = 0;
$totalTransactions = 0;
$totalRevenue = 0;
$totalDiscounts = 0;
$monthlyRevenue = [];
$monthlyRevenueByUser = [];
$usersList = [];
$paymentTypes = [];
$recentTransactions = [];
$recentAttendance = [];

$totalUsers = 0;
$activeUsers = 0;
$blockedUsers = 0;
$suspendedUsers = 0;
$todayAttendance = 0;
$totalVaultPasswords = 0;
$failedAttemptsToday = 0;
$failedAttemptsLast7Days = 0;
$activeBlockedIps = 0;
$pendingPasswordResetRequests = 0;
$recentBlockedIps = [];
$suspendedAccounts = [];
$topAttackIpsToday = [];

try {
    // Core user posture
    $totalUsers = (int) $db->query("SELECT COUNT(*) FROM users")->fetchColumn();
    $activeUsers = (int) $db->query("SELECT COUNT(*) FROM users WHERE status = 'active'")->fetchColumn();
    $blockedUsers = (int) $db->query("SELECT COUNT(*) FROM users WHERE status = 'blocked'")->fetchColumn();
    $suspendedUsers = (int) $db->query("SELECT COUNT(*) FROM users WHERE status = 'suspended'")->fetchColumn();

    // Attendance and vault counts from whichever project tables exist
    $todayAttendance = dashboardCountTodayFromFirstExistingTable(
        $db,
        ['attendance', 'attendance_logs', 'attendance_records', 'attendances'],
        ['attendance_date', 'check_in_date', 'check_in_at', 'created_at', 'recorded_at', 'date']
    );
    $totalVaultPasswords = dashboardCountFromFirstExistingTable(
        $db,
        ['vault_passwords', 'vault_password', 'password_vault', 'vault_entries']
    );

    // Attack / SOC signals
    if (dashboardTableExists($db, 'login_attempts')) {
        $failedAttemptsToday = (int) $db->query(
            "SELECT COUNT(*) FROM login_attempts WHERE status = 'failed' AND DATE(created_at) = CURDATE()"
        )->fetchColumn();
        $failedAttemptsLast7Days = (int) $db->query(
            "SELECT COUNT(*) FROM login_attempts WHERE status = 'failed' AND created_at >= (NOW() - INTERVAL 7 DAY)"
        )->fetchColumn();

        $stmtTopIps = $db->query(
            "SELECT ip_address, COUNT(*) AS failed_count
             FROM login_attempts
             WHERE status = 'failed' AND DATE(created_at) = CURDATE()
             GROUP BY ip_address
             ORDER BY failed_count DESC
             LIMIT 8"
        );
        $topAttackIpsToday = $stmtTopIps->fetchAll(PDO::FETCH_ASSOC);
    }

    if (dashboardTableExists($db, 'blocked_ips')) {
        $filters = [];
        if (dashboardColumnExists($db, 'blocked_ips', 'status')) {
            $filters[] = "status = 'active'";
        }
        if (dashboardColumnExists($db, 'blocked_ips', 'removed_at')) {
            $filters[] = 'removed_at IS NULL';
        }
        if (dashboardColumnExists($db, 'blocked_ips', 'blocked_until')) {
            $filters[] = '(blocked_until IS NULL OR blocked_until > NOW())';
        }
        $where = $filters !== [] ? implode(' AND ', $filters) : '1=1';

        $activeBlockedIps = (int) $db->query("SELECT COUNT(*) FROM blocked_ips WHERE {$where}")->fetchColumn();

        $selectBlockedUntil = dashboardColumnExists($db, 'blocked_ips', 'blocked_until')
            ? 'blocked_until'
            : 'NULL AS blocked_until';
        $stmtBlocked = $db->query(
            "SELECT ip_address, reason, blocked_at, {$selectBlockedUntil}
             FROM blocked_ips
             WHERE {$where}
             ORDER BY blocked_at DESC
             LIMIT 8"
        );
        $recentBlockedIps = $stmtBlocked->fetchAll(PDO::FETCH_ASSOC);
    }

    if (dashboardTableExists($db, 'password_reset_requests')) {
        $pendingPasswordResetRequests = (int) $db->query(
            'SELECT COUNT(*) FROM password_reset_requests WHERE resolved_at IS NULL'
        )->fetchColumn();
    }

    $stmtSuspended = $db->query(
        "SELECT user_id, username, email, updated_at
         FROM users
         WHERE status = 'suspended'
         ORDER BY updated_at DESC
         LIMIT 8"
    );
    $suspendedAccounts = $stmtSuspended->fetchAll(PDO::FETCH_ASSOC);

    // Chart datasets — attendance activity (company overview, not SOC metrics)
    $currentYear = date('Y');
    $usersList = [['id' => 1, 'username' => 'Check-ins']];
    $allMonths = [];
    for ($i = 1; $i <= 12; $i++) {
        $monthKey = $currentYear . '-' . str_pad((string) $i, 2, '0', STR_PAD_LEFT);
        $allMonths[] = $monthKey;
        $monthlyRevenueByUser[$monthKey] = [1 => 0];
    }
    foreach (['attendance_logs', 'attendance', 'attendance_records', 'attendances'] as $attTable) {
        if (!dashboardTableExists($db, $attTable)) {
            continue;
        }
        $dateCol = '';
        foreach (['check_in_at', 'created_at', 'attendance_date', 'recorded_at', 'date'] as $candidate) {
            if (dashboardColumnExists($db, $attTable, $candidate)) {
                $dateCol = $candidate;
                break;
            }
        }
        if ($dateCol === '') {
            continue;
        }
        $stmtMonth = $db->query(
            "SELECT DATE_FORMAT(`{$dateCol}`, '%Y-%m') AS month, COUNT(*) AS total_count
             FROM `{$attTable}`
             WHERE YEAR(`{$dateCol}`) = YEAR(CURDATE())
             GROUP BY DATE_FORMAT(`{$dateCol}`, '%Y-%m')"
        );
        foreach ($stmtMonth->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $month = (string) ($row['month'] ?? '');
            if (isset($monthlyRevenueByUser[$month])) {
                $monthlyRevenueByUser[$month][1] = (int) ($row['total_count'] ?? 0);
            }
        }
        break;
    }
    foreach ($allMonths as $monthKey) {
        $monthlyRevenue[] = [
            'month' => $monthKey,
            'revenue' => (int) ($monthlyRevenueByUser[$monthKey][1] ?? 0),
        ];
    }

    // Today attendance table (auto-detect attendance table/columns)
    $attendanceTables = ['attendance', 'attendance_logs', 'attendance_records', 'attendances'];
    foreach ($attendanceTables as $attendanceTable) {
        if (!dashboardTableExists($db, $attendanceTable)) {
            continue;
        }

        $dateColumns = ['attendance_date', 'check_in_date', 'check_in_at', 'clock_in', 'time_in', 'created_at', 'recorded_at', 'date'];
        $dateColumn = '';
        foreach ($dateColumns as $candidate) {
            if (dashboardColumnExists($db, $attendanceTable, $candidate)) {
                $dateColumn = $candidate;
                break;
            }
        }
        if ($dateColumn === '') {
            continue;
        }

        $nameExpr = "''";
        foreach (['username', 'full_name', 'name', 'employee_name', 'staff_name'] as $candidate) {
            if (dashboardColumnExists($db, $attendanceTable, $candidate)) {
                $nameExpr = "a.`{$candidate}`";
                break;
            }
        }
        $emailExpr = "''";
        foreach (['email', 'employee_email', 'staff_email'] as $candidate) {
            if (dashboardColumnExists($db, $attendanceTable, $candidate)) {
                $emailExpr = "a.`{$candidate}`";
                break;
            }
        }
        $statusExpr = "'present'";
        foreach (['status', 'attendance_status', 'check_status'] as $candidate) {
            if (dashboardColumnExists($db, $attendanceTable, $candidate)) {
                $statusExpr = "a.`{$candidate}`";
                break;
            }
        }
        $checkInExpr = "a.`{$dateColumn}`";
        foreach (['check_in_at', 'clock_in', 'time_in', 'check_in_time', 'created_at', 'recorded_at'] as $candidate) {
            if (dashboardColumnExists($db, $attendanceTable, $candidate)) {
                $checkInExpr = "a.`{$candidate}`";
                break;
            }
        }

        $joinUsers = dashboardColumnExists($db, $attendanceTable, 'user_id') && dashboardTableExists($db, 'users');
        $sql = $joinUsers
            ? "SELECT
                    COALESCE(u.username, {$nameExpr}, 'Unknown') AS attendee_name,
                    COALESCE(u.email, {$emailExpr}, '') AS attendee_email,
                    {$statusExpr} AS attendance_status,
                    {$checkInExpr} AS check_in_at
               FROM `{$attendanceTable}` a
               LEFT JOIN users u ON u.user_id = a.user_id
               WHERE DATE(a.`{$dateColumn}`) = CURDATE()
               ORDER BY a.`{$dateColumn}` DESC
               LIMIT 30"
            : "SELECT
                    COALESCE({$nameExpr}, 'Unknown') AS attendee_name,
                    COALESCE({$emailExpr}, '') AS attendee_email,
                    {$statusExpr} AS attendance_status,
                    {$checkInExpr} AS check_in_at
               FROM `{$attendanceTable}` a
               WHERE DATE(a.`{$dateColumn}`) = CURDATE()
               ORDER BY a.`{$dateColumn}` DESC
               LIMIT 30";

        $recentAttendance = $db->query($sql)->fetchAll(PDO::FETCH_ASSOC);
        break;
    }

    $attendanceStatusCounts = [];
    foreach ($recentAttendance as $row) {
        $status = trim((string) ($row['attendance_status'] ?? 'Present'));
        if ($status === '') {
            $status = 'Present';
        }
        $attendanceStatusCounts[$status] = ($attendanceStatusCounts[$status] ?? 0) + 1;
    }
    $paymentTypes = [];
    foreach ($attendanceStatusCounts as $statusLabel => $count) {
        $paymentTypes[] = [
            'payment_type' => $statusLabel,
            'count' => $count,
            'total' => $count,
        ];
    }
    if ($paymentTypes === []) {
        $paymentTypes[] = ['payment_type' => 'No check-ins yet today', 'count' => 0, 'total' => 0];
    }

    $recentTransactions = array_map(static function (array $row): array {
        return [
            'id' => 0,
            'invoice_no' => (string) ($row['attendee_name'] ?? 'Unknown'),
            'total_price' => 0,
            'payment_type' => (string) ($row['attendance_status'] ?? 'present'),
            'created_at' => (string) ($row['check_in_at'] ?? date('Y-m-d H:i:s')),
            'created_by_name' => (string) ($row['attendee_email'] ?? ''),
        ];
    }, $recentAttendance);
} catch (Throwable $e) {
    error_log('Dashboard statistics error: ' . $e->getMessage());
}

$recentTransactionCount = count($recentTransactions);

// Set page title for header
$pageTitle = 'Dashboard';
$loginHomeTransition = true;

// Include header
include __DIR__ . '/../header/header.php';

// Include sidebar
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content flex-1" id="mainContent">
    <div class="px-3 sm:px-4 lg:px-6 pb-4 pt-3 max-w-[1600px] mx-auto w-full login-transition-stagger">
        <!-- Glass dashboard hero (reference-style) -->
        <header class="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4 mb-5">
            <nav class="text-xs sm:text-sm text-zinc-500 order-2 lg:order-1" aria-label="Breadcrumb">
                <ol class="flex flex-wrap items-center gap-1.5">
                    <li><a href="<?php echo APP_INDEX; ?>?page=home" class="hover:text-purple-300 transition-colors">Home</a></li>
                    <li class="text-zinc-600" aria-hidden="true">/</li>
                    <li class="text-zinc-300 font-medium">Dashboard</li>
                </ol>
            </nav>
            <div class="relative w-full max-w-sm lg:max-w-md order-1 lg:order-2 lg:ml-auto">
                <label for="dashboardSearch" class="sr-only">Search dashboard</label>
                <span class="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-2.5 text-zinc-500">
                    <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"/></svg>
                </span>
                <input type="search" id="dashboardSearch" name="q" autocomplete="off" placeholder="Search modules, reports…" class="dashboard-search-input w-full rounded-xl border border-white/10 bg-white/5 py-2 pl-9 pr-3 text-xs sm:text-sm text-zinc-100 placeholder:text-zinc-500 focus:border-purple-400/50 focus:outline-none focus:ring-2 focus:ring-purple-500/30" />
            </div>
        </header>

        <section class="mb-6" aria-labelledby="dashboard-hero-title">
            <p id="dashboard-hero-title" class="text-xs font-medium uppercase tracking-wider text-zinc-500 mb-1"><?php echo htmlspecialchars(APP_NAME, ENT_QUOTES, 'UTF-8'); ?> portal</p>
            <h1 class="dashboard-hero-metric text-3xl sm:text-4xl md:text-5xl font-bold tracking-tight leading-none mb-2">
                <?php echo htmlspecialchars($welcomeGreeting, ENT_QUOTES, 'UTF-8'); ?>,
                <span class="text-transparent bg-clip-text bg-gradient-to-r from-purple-200 to-blue-200"><?php echo htmlspecialchars($welcomeDisplayName, ENT_QUOTES, 'UTF-8'); ?></span>
            </h1>
            <p class="text-zinc-400 text-xs sm:text-sm max-w-3xl">
                Welcome to your workspace. Today there are
                <span class="text-zinc-200"><?php echo number_format((int) $todayAttendance); ?></span> attendance check-ins
                <?php if ($isDashboardAdmin): ?>
                    and <span class="text-zinc-200"><?php echo number_format((int) $activeUsers); ?></span> active team members.
                <?php else: ?>
                    recorded across the team.
                <?php endif; ?>
            </p>
        </section>

        <!-- KPI glass cards -->
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-2 xl:grid-cols-4 gap-3 lg:gap-4 mb-6">
            <a href="<?php echo APP_INDEX; ?>?page=attendance" class="dashboard-glass-card rounded-lg p-3 flex flex-col justify-between min-h-[7rem] group hover:border-white/20 transition-colors">
                <div class="flex items-start justify-between gap-2">
                    <div>
                        <p class="text-[10px] sm:text-xs font-medium uppercase tracking-wide text-zinc-500 mb-0.5">Today attendance</p>
                        <p class="text-xl font-semibold text-zinc-50 tabular-nums"><?php echo number_format((int) $todayAttendance); ?></p>
                        <p class="text-[10px] sm:text-xs text-blue-300/80 mt-0.5 group-hover:text-blue-200">Check-ins recorded today →</p>
                    </div>
                    <div class="rounded-lg bg-blue-500/20 p-2 text-blue-300">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7V3m8 4V3m-9 8h10m-13 9h16a2 2 0 002-2V7a2 2 0 00-2-2H4a2 2 0 00-2 2v11a2 2 0 002 2z"/></svg>
                    </div>
                </div>
                <svg class="dashboard-sparkline mt-2 w-full h-6 text-blue-400/70" viewBox="0 0 120 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M0 20 L24 16 L48 18 L72 10 L96 14 L120 12" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </a>

            <a href="<?php echo APP_INDEX; ?>?page=file-manager" class="dashboard-glass-card rounded-lg p-3 flex flex-col justify-between min-h-[7rem] group hover:border-white/20 transition-colors">
                <div class="flex items-start justify-between gap-2">
                    <div>
                        <p class="text-[10px] sm:text-xs font-medium uppercase tracking-wide text-zinc-500 mb-0.5">File manager</p>
                        <p class="text-xl font-semibold text-zinc-50">Open</p>
                        <p class="text-[10px] sm:text-xs text-emerald-300/80 mt-0.5 group-hover:text-emerald-200">Browse and share team files →</p>
                    </div>
                    <div class="rounded-lg bg-emerald-500/20 p-2 text-emerald-300">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>
                    </div>
                </div>
                <svg class="dashboard-sparkline mt-2 w-full h-6 text-emerald-400/70" viewBox="0 0 120 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M0 22 L24 20 L48 16 L72 12 L96 9 L120 8" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </a>

            <?php if ($isDashboardAdmin): ?>
            <a href="<?php echo APP_INDEX; ?>?page=users" class="dashboard-glass-card rounded-lg p-3 flex flex-col justify-between min-h-[7rem] group hover:border-white/20 transition-colors">
                <div class="flex items-start justify-between gap-2">
                    <div>
                        <p class="text-[10px] sm:text-xs font-medium uppercase tracking-wide text-zinc-500 mb-0.5">Total users</p>
                        <p class="text-xl font-semibold text-zinc-50 tabular-nums"><?php echo number_format((int) $totalUsers); ?></p>
                        <p class="text-[10px] sm:text-xs text-purple-300/80 mt-0.5 group-hover:text-purple-200">Active: <?php echo number_format((int) $activeUsers); ?> →</p>
                    </div>
                    <div class="rounded-lg bg-purple-500/20 p-2 text-purple-300">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
                    </div>
                </div>
                <svg class="dashboard-sparkline mt-2 w-full h-6 text-purple-400/70" viewBox="0 0 120 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M0 24 L20 18 L40 22 L60 14 L80 16 L100 10 L120 12" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </a>

            

            <a href="<?php echo APP_INDEX; ?>?page=vault-password" class="dashboard-glass-card rounded-lg p-3 flex flex-col justify-between min-h-[7rem] group hover:border-white/20 transition-colors">
                <div class="flex items-start justify-between gap-2">
                    <div>
                        <p class="text-[10px] sm:text-xs font-medium uppercase tracking-wide text-zinc-500 mb-0.5">Total vault passwords</p>
                        <p class="text-xl font-semibold text-zinc-50 tabular-nums"><?php echo number_format((int) $totalVaultPasswords); ?></p>
                        <p class="text-[10px] sm:text-xs text-amber-300/80 mt-0.5 group-hover:text-amber-200">Stored secrets in vault →</p>
                    </div>
                    <div class="rounded-lg bg-amber-500/20 p-2 text-amber-300">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 11c1.105 0 2-.672 2-1.5S13.105 8 12 8s-2 .672-2 1.5.895 1.5 2 1.5z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 11V7a7 7 0 0114 0v4m-1 10H6a2 2 0 01-2-2v-6a2 2 0 012-2h12a2 2 0 012 2v6a2 2 0 01-2 2z"/></svg>
                    </div>
                </div>
                <svg class="dashboard-sparkline mt-2 w-full h-6 text-amber-400/70" viewBox="0 0 120 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M0 22 L24 20 L48 16 L72 12 L96 9 L120 8" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </a>

            <?php endif; ?>
        </div>
        <section class="mb-6" aria-labelledby="quick-access-title">
            <h2 id="quick-access-title" class="text-base font-semibold text-zinc-100 mb-3">Quick access</h2>
            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 lg:gap-4">
                <a href="<?php echo APP_INDEX; ?>?page=attendance" class="dashboard-glass-panel rounded-xl p-4 hover:border-white/20 transition-colors group">
                    <p class="text-sm font-medium text-zinc-100 group-hover:text-purple-200">Attendance</p>
                    <p class="text-xs text-zinc-500 mt-1">Clock in, view records, and manage schedules.</p>
                </a>
                <a href="<?php echo APP_INDEX; ?>?page=file-manager" class="dashboard-glass-panel rounded-xl p-4 hover:border-white/20 transition-colors group">
                    <p class="text-sm font-medium text-zinc-100 group-hover:text-emerald-200">File manager</p>
                    <p class="text-xs text-zinc-500 mt-1">Upload, organize, and share company files.</p>
                </a>
                <?php if ($isDashboardAdmin): ?>
                <a href="<?php echo APP_INDEX; ?>?page=security-monitor" class="dashboard-glass-panel rounded-xl p-4 hover:border-white/20 transition-colors group">
                    <p class="text-sm font-medium text-zinc-100 group-hover:text-blue-200">Security monitor</p>
                    <p class="text-xs text-zinc-500 mt-1">Audit activity, errors, and threat alerts.</p>
                </a>
                <a href="<?php echo APP_INDEX; ?>?page=reporting" class="dashboard-glass-panel rounded-xl p-4 hover:border-white/20 transition-colors group">
                    <p class="text-sm font-medium text-zinc-100 group-hover:text-amber-200">Reporting</p>
                    <p class="text-xs text-zinc-500 mt-1">Export summaries and operational reports.</p>
                </a>
                <?php endif; ?>
            </div>
        </section>

        <?php if ($isDashboardAdmin): ?>
        <!-- Charts Section -->
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-6">
            <!-- Bar Chart - Monthly Revenue -->
            <div class="dashboard-glass-panel rounded-xl p-4 transition-shadow">
                <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
                    <div>
                        <h2 class="text-lg font-bold text-zinc-100">Monthly attendance trend</h2>
                        <p class="text-xs text-zinc-400 mt-0.5"><?php echo date('Y'); ?> — January to December</p>
                    </div>
                    <a href="<?php echo APP_INDEX; ?>?page=attendance" class="dashboard-cta px-3 py-1.5 text-white text-xs font-medium rounded-lg hover:brightness-110 transition-all shadow-lg shadow-purple-500/25 flex items-center justify-center gap-1.5 shrink-0">
                        <span>View all</span>
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path>
                        </svg>
                    </a>
                </div>
                <div class="h-64">
                    <canvas id="revenueChart"></canvas>
                </div>
            </div>
            
            <!-- Payment Types Chart -->
            <div class="dashboard-glass-panel rounded-xl p-4 transition-shadow">
                <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
                    <div>
                        <h2 class="text-lg font-bold text-zinc-100">Today's attendance mix</h2>
                        <p class="text-xs text-zinc-400 mt-0.5">Check-in status breakdown for today</p>
                    </div>
                    <a href="<?php echo APP_INDEX; ?>?page=attendance" class="dashboard-cta px-3 py-1.5 text-white text-xs font-medium rounded-lg hover:brightness-110 transition-all shadow-lg shadow-purple-500/25 flex items-center justify-center gap-1.5 shrink-0">
                        <span>View all</span>
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path>
                        </svg>
                    </a>
                </div>
                <div class="flex items-center justify-center">
                    <div class="h-64 w-full max-w-md">
                        <canvas id="paymentChart"></canvas>
                    </div>
                </div>
            </div>
        </div>
        <?php endif; ?>
        
        <!-- Recent Transactions Report -->
        <div class="dashboard-glass-panel rounded-xl p-4">
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-3">
                <h2 class="text-lg font-semibold text-zinc-100">Recent attendance (today)</h2>
                <a href="<?php echo APP_INDEX; ?>?page=attendance" class="dashboard-cta px-3 py-1.5 text-white text-xs font-medium rounded-lg hover:brightness-110 transition-all shadow-lg shadow-purple-500/25 flex items-center gap-1.5 shrink-0">
                    <span>View all</span>
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path>
                    </svg>
                </a>
            </div>
            
            <!-- Search Input -->
            <div class="mb-4">
                <div class="relative max-w-md">
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-zinc-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"></path>
                        </svg>
                    </div>
                    <input 
                        type="text" 
                        id="transactionSearch" 
                        placeholder="Search attendance…" 
                        class="dashboard-search-input block w-full pl-10 pr-3 py-2.5 border border-white/10 rounded-xl leading-5 bg-white/5 text-zinc-100 placeholder-zinc-500 focus:outline-none focus:ring-2 focus:ring-purple-500/35 focus:border-purple-400/40 transition-colors"
                    >
                </div>
            </div>
            
            <div class="overflow-x-auto rounded-xl border border-white/10">
                <table class="dashboard-table min-w-full divide-y divide-white/10" id="transactionsTable">
                    <thead class="bg-transparent">
                        <tr>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider cursor-pointer hover:bg-white/5 transition-colors" onclick="sortTable(0)">
                                <div class="flex items-center space-x-1">
                                    <span>No.</span>
                                    <div class="flex flex-col">
                                        <svg class="w-3 h-3 sort-arrow-up" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 15l7-7 7 7"></path>
                                        </svg>
                                        <svg class="w-3 h-3 sort-arrow-down" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"></path>
                                        </svg>
                                    </div>
                                </div>
                            </th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Name</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Email</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Status</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider cursor-pointer hover:bg-white/5 transition-colors" onclick="sortTable(4)">
                                <div class="flex items-center space-x-1">
                                    <span>Date</span>
                                    <div class="flex flex-col">
                                        <svg class="w-3 h-3 sort-arrow-up" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 15l7-7 7 7"></path>
                                        </svg>
                                        <svg class="w-3 h-3 sort-arrow-down" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"></path>
                                        </svg>
                                    </div>
                                </div>
                            </th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Check in</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-white/10" id="transactionsTableBody">
                        <?php if (!empty($recentTransactions)): ?>
                            <?php foreach ($recentTransactions as $index => $transaction): ?>
                                <tr class="transition-colors">
                                    <td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-zinc-100" data-sort-value="<?php echo $index + 1; ?>">
                                        <?php echo $index + 1; ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-zinc-100">
                                        <?php echo htmlspecialchars($transaction['invoice_no'] ?? 'Unknown'); ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">
                                        <?php echo htmlspecialchars($transaction['created_by_name'] ?? '', ENT_QUOTES, 'UTF-8'); ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">
                                        <?php 
                                        $paymentType = strtolower($transaction['payment_type'] ?? 'n/a');
                                        $badgeColors = [
                                            'present' => ['bg' => 'bg-emerald-500/20', 'text' => 'text-emerald-200'],
                                            'late' => ['bg' => 'bg-amber-500/20', 'text' => 'text-amber-200'],
                                            'absent' => ['bg' => 'bg-red-500/20', 'text' => 'text-red-200'],
                                            'leave' => ['bg' => 'bg-blue-500/20', 'text' => 'text-blue-200']
                                        ];
                                        $colors = $badgeColors[$paymentType] ?? ['bg' => 'bg-zinc-500/25', 'text' => 'text-zinc-200'];
                                        ?>
                                        <span class="inline-block px-3 py-1 text-xs font-medium rounded-full <?php echo $colors['bg']; ?> <?php echo $colors['text']; ?> text-center">
                                            <?php echo ucfirst($paymentType); ?>
                                        </span>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-zinc-400" data-sort-value="<?php echo strtotime($transaction['created_at']); ?>">
                                        <?php echo date('M d, Y H:i', strtotime($transaction['created_at'])); ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
            
            <!-- Pagination -->
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mt-4 px-1">
                <div class="text-sm text-zinc-400">
                    Showing <span id="paginationInfo" class="font-medium text-zinc-200"><?php echo $recentTransactionCount === 0 ? '0-0' : '1-' . min(10, $recentTransactionCount); ?></span> of <span id="totalItems" class="font-medium text-zinc-200"><?php echo $recentTransactionCount; ?></span> attendance records
                </div>
                <div class="flex items-center space-x-2">
                    <button 
                        id="prevPage" 
                        class="px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                        disabled
                    >
                        Previous
                    </button>
                    <div id="pageNumbers" class="flex items-center space-x-1">
                        <!-- Page numbers will be generated here -->
                    </div>
                    <button 
                        id="nextPage" 
                        class="px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                    >
                        Next
                    </button>
                </div>
            </div>
        </div>
    </div>
</main>

<?php if ($isDashboardAdmin): ?>
<!-- Chart.js -->
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<?php endif; ?>

<script>
    const dashboardAdminCharts = <?php echo $isDashboardAdmin ? 'true' : 'false'; ?>;
    // Prepare data for charts (admin dashboard only)
    const monthlyRevenueData = <?php echo json_encode($monthlyRevenue); ?>;
    const monthlyRevenueByUser = <?php echo json_encode($monthlyRevenueByUser); ?>;
    const usersList = <?php echo json_encode($usersList); ?>;
    const paymentTypesData = <?php echo json_encode($paymentTypes); ?>;
    
    if (dashboardAdminCharts) {
    // Monthly Revenue Bar Chart - Grouped by User
    const revenueLabels = monthlyRevenueData.map(item => {
        const date = new Date(item.month + '-01');
        return date.toLocaleDateString('en-US', { month: 'short' });
    });
    
    // Color palette for users (distinct colors)
    const userColors = [
        { bg: 'rgba(59, 130, 246, 0.8)', border: 'rgba(59, 130, 246, 1)' },   // Blue
        { bg: 'rgba(16, 185, 129, 0.8)', border: 'rgba(16, 185, 129, 1)' },   // Green
        { bg: 'rgba(245, 158, 11, 0.8)', border: 'rgba(245, 158, 11, 1)' },    // Yellow/Orange
        { bg: 'rgba(239, 68, 68, 0.8)', border: 'rgba(239, 68, 68, 1)' },      // Red
        { bg: 'rgba(99, 102, 241, 0.8)', border: 'rgba(99, 102, 241, 1)' },   // Indigo
        { bg: 'rgba(236, 72, 153, 0.8)', border: 'rgba(236, 72, 153, 1)' },   // Pink
        { bg: 'rgba(20, 184, 166, 0.8)', border: 'rgba(20, 184, 166, 1)' },   // Teal
        { bg: 'rgba(251, 146, 60, 0.8)', border: 'rgba(251, 146, 60, 1)' },   // Orange
        { bg: 'rgba(99, 102, 241, 0.8)', border: 'rgba(99, 102, 241, 1)' },   // Indigo
        { bg: 'rgba(168, 85, 247, 0.8)', border: 'rgba(168, 85, 247, 1)' }    // Violet
    ];
    
    // Create datasets for each user
    const revenueDatasets = usersList && usersList.length > 0 ? usersList.map((user, index) => {
        const colorIndex = index % userColors.length;
        const color = userColors[colorIndex];
        const data = monthlyRevenueData.map(item => {
            return monthlyRevenueByUser && monthlyRevenueByUser[item.month] && monthlyRevenueByUser[item.month][user.id] 
                ? parseFloat(monthlyRevenueByUser[item.month][user.id]) 
                : 0;
        });
        
        return {
            label: user.username || 'User ' + user.id,
            data: data,
            backgroundColor: color.bg,
            borderColor: color.border,
            borderWidth: 2,
            borderRadius: 8,
            borderSkipped: false,
        };
    }) : [];
    
    // If no users, create a single dataset with total revenue
    const revenueValues = monthlyRevenueData.map(item => parseFloat(item.revenue));
    
    const revenueCtx = document.getElementById('revenueChart').getContext('2d');
    
    // Payment Types Chart - Enhanced Design
    const paymentLabels = paymentTypesData.map(item => {
        return item.payment_type ? item.payment_type.charAt(0).toUpperCase() + item.payment_type.slice(1) : 'Unknown';
    });
    const paymentCounts = paymentTypesData.map(item => parseInt(item.count));
    const paymentTotals = paymentTypesData.map(item => parseFloat(item.total));
    
    // Enhanced color scheme with gradients
    const paymentColors = [
        {
            backgroundColor: 'rgba(59, 130, 246, 0.9)',
            borderColor: 'rgba(59, 130, 246, 1)',
            hoverBackground: 'rgba(59, 130, 246, 1)'
        },
        {
            backgroundColor: 'rgba(16, 185, 129, 0.9)',
            borderColor: 'rgba(16, 185, 129, 1)',
            hoverBackground: 'rgba(16, 185, 129, 1)'
        },
        {
            backgroundColor: 'rgba(245, 158, 11, 0.9)',
            borderColor: 'rgba(245, 158, 11, 1)',
            hoverBackground: 'rgba(245, 158, 11, 1)'
        },
        {
            backgroundColor: 'rgba(236, 72, 153, 0.9)',
            borderColor: 'rgba(236, 72, 153, 1)',
            hoverBackground: 'rgba(236, 72, 153, 1)'
        }
    ];
    
    const paymentCtx = document.getElementById('paymentChart').getContext('2d');
    window.paymentChart = new Chart(paymentCtx, {
        type: 'doughnut',
        data: {
            labels: paymentLabels.length > 0 ? paymentLabels : ['No Data'],
            datasets: [{
                data: paymentCounts.length > 0 ? paymentCounts : [0],
                backgroundColor: paymentColors.map(c => c.backgroundColor),
                borderColor: paymentColors.map(c => c.borderColor),
                borderWidth: 4,
                hoverBorderWidth: 6,
                hoverOffset: 12
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            plugins: {
                legend: {
                    display: true,
                    position: 'bottom',
                    labels: {
                        padding: 20,
                        usePointStyle: true,
                        pointStyle: 'circle',
                        font: {
                            size: 13,
                            weight: '600',
                            family: "'Manrope', sans-serif"
                        },
                        color: document.body.classList.contains('dark-mode') 
                            ? '#e4e4e7' 
                            : '#374151',
                        boxWidth: 12,
                        boxHeight: 12
                    }
                },
                tooltip: {
                    enabled: true,
                    backgroundColor: 'rgba(0, 0, 0, 0.85)',
                    padding: 14,
                    titleFont: {
                        size: 15,
                        weight: 'bold',
                        family: "'Manrope', sans-serif"
                    },
                    bodyFont: {
                        size: 13,
                        family: "'Manrope', sans-serif"
                    },
                    footerFont: {
                        size: 12,
                        family: "'Manrope', sans-serif"
                    },
                    callbacks: {
                        title: function(context) {
                            return context[0].label;
                        },
                        label: function(context) {
                            const label = context.label || '';
                            const value = context.parsed || 0;
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const percentage = total > 0 ? ((value / total) * 100).toFixed(1) : 0;
                            const index = context.dataIndex;
                            const amount = paymentTotals[index] ? paymentTotals[index] : 0;
                            return [
                                'Events: ' + value,
                                'Share: ' + percentage + '%'
                            ];
                        }
                    },
                    displayColors: true,
                    boxPadding: 6
                }
            },
            animation: {
                animateRotate: true,
                animateScale: true,
                duration: 1500,
                easing: 'easeOutQuart'
            },
            interaction: {
                intersect: false,
                mode: 'point'
            }
        },
        plugins: [{
            id: 'centerText',
            beforeDraw: function(chart) {
                const ctx = chart.ctx;
                const centerX = chart.chartArea.left + (chart.chartArea.right - chart.chartArea.left) / 2;
                const centerY = chart.chartArea.top + (chart.chartArea.bottom - chart.chartArea.top) / 2;
                const isDarkMode = document.body.classList.contains('dark-mode');
                
                ctx.save();
                ctx.textAlign = 'center';
                ctx.textBaseline = 'middle';
                
                // Total categories
                ctx.font = 'bold 24px Manrope, sans-serif';
                ctx.fillStyle = isDarkMode ? '#f4f4f5' : '#111827';
                const total = paymentCounts.reduce((a, b) => a + b, 0);
                ctx.fillText(total, centerX, centerY - 10);
                
                // Label
                ctx.font = '12px Manrope, sans-serif';
                ctx.fillStyle = isDarkMode ? '#a1a1aa' : '#6b7280';
                ctx.fillText('Total', centerX, centerY + 15);
                
                ctx.restore();
            }
        }]
    });
    
    // Function to update chart colors based on dark mode
    function updateChartColors(chart) {
        const isDarkMode = document.body.classList.contains('dark-mode');
        
        if (chart.config.type === 'bar') {
            chart.options.scales.y.ticks.color = isDarkMode ? '#a1a1aa' : '#6b7280';
            chart.options.scales.x.ticks.color = isDarkMode ? '#a1a1aa' : '#6b7280';
            chart.options.scales.y.grid.color = isDarkMode ? 'rgba(255, 255, 255, 0.08)' : 'rgba(0, 0, 0, 0.05)';
            if (chart.options.plugins.legend && chart.options.plugins.legend.labels) {
                chart.options.plugins.legend.labels.color = isDarkMode ? '#e4e4e7' : '#374151';
            }
        } else if (chart.config.type === 'doughnut') {
            chart.options.plugins.legend.labels.color = isDarkMode ? '#e4e4e7' : '#374151';
        }
        
        chart.update('none');
    }
    
    // Function to update payment chart center text when dark mode changes
    function updatePaymentChartCenterText() {
        if (window.paymentChart) {
            window.paymentChart.update('none');
        }
    }
    
    // Update charts when dark mode changes
    const darkModeObserver = new MutationObserver(function(mutations) {
        mutations.forEach(function(mutation) {
            if (mutation.type === 'attributes' && mutation.attributeName === 'class') {
                if (window.revenueChart) updateChartColors(window.revenueChart);
                if (window.paymentChart) {
                    updateChartColors(window.paymentChart);
                    updatePaymentChartCenterText();
                }
            }
        });
    });
    
    darkModeObserver.observe(document.body, {
        attributes: true,
        attributeFilter: ['class']
    });
    
    // Store chart references
    window.revenueChart = new Chart(revenueCtx, {
        type: 'bar',
        data: {
            labels: revenueLabels.length > 0 ? revenueLabels : ['No Data'],
            datasets: revenueDatasets.length > 0 ? revenueDatasets : [{
                label: 'Check-ins',
                data: revenueValues.length > 0 ? revenueValues : [0],
                backgroundColor: 'rgba(59, 130, 246, 0.8)',
                borderColor: 'rgba(59, 130, 246, 1)',
                borderWidth: 2,
                borderRadius: 8,
                borderSkipped: false,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: revenueDatasets.length > 0,
                    position: 'top',
                    labels: {
                        padding: 15,
                        usePointStyle: true,
                        pointStyle: 'circle',
                        font: {
                            size: 12,
                            weight: '600',
                            family: "'Manrope', sans-serif"
                        },
                        color: document.body.classList.contains('dark-mode') 
                            ? '#e4e4e7' 
                            : '#374151',
                        boxWidth: 12,
                        boxHeight: 12
                    }
                },
                tooltip: {
                    backgroundColor: 'rgba(0, 0, 0, 0.85)',
                    padding: 12,
                    titleFont: {
                        size: 14,
                        weight: 'bold',
                        family: "'Manrope', sans-serif"
                    },
                    bodyFont: {
                        size: 13,
                        family: "'Manrope', sans-serif"
                    },
                    callbacks: {
                        label: function(context) {
                            const label = context.dataset.label || '';
                            const value = context.parsed.y;
                            return label + ': ' + value.toLocaleString() + ' check-ins';
                        },
                        footer: function(tooltipItems) {
                            let total = 0;
                            tooltipItems.forEach(function(tooltipItem) {
                                total += tooltipItem.parsed.y;
                            });
                            return 'Total check-ins: ' + total.toLocaleString();
                        }
                    }
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    grid: {
                        color: document.body.classList.contains('dark-mode') 
                            ? 'rgba(255, 255, 255, 0.08)' 
                            : 'rgba(0, 0, 0, 0.05)',
                        drawBorder: false
                    },
                    ticks: {
                        color: document.body.classList.contains('dark-mode') 
                            ? '#a1a1aa' 
                            : '#6b7280',
                        font: {
                            size: 11
                        },
                        callback: function(value) {
                            return value.toLocaleString();
                        }
                    }
                },
                x: {
                    grid: {
                        display: false,
                        drawBorder: false
                    },
                    ticks: {
                        color: document.body.classList.contains('dark-mode') 
                            ? '#a1a1aa' 
                            : '#6b7280',
                        font: {
                            size: 11
                        }
                    }
                }
            }
        }
    });
    }
    
    // Pagination variables
    let currentPage = 1;
    const itemsPerPage = 10;
    let allRows = [];
    let filteredRows = [];
    
    // Initialize pagination
    function initializePagination() {
        const tableBody = document.getElementById('transactionsTableBody');
        if (!tableBody) return;
        allRows = Array.from(tableBody.querySelectorAll('tr')).filter(row => 
            !row.querySelector('td[colspan]') && !row.classList.contains('no-results')
        );
        filteredRows = [...allRows];
        updatePagination();
    }
    
    // Update pagination display
    function updatePagination() {
        const tableBody = document.getElementById('transactionsTableBody');
        const totalItems = filteredRows.length;
        const totalPages = Math.ceil(totalItems / itemsPerPage);
        
        // Hide all rows first
        allRows.forEach(row => {
            row.style.display = 'none';
        });
        
        // Remove existing "no results" row
        const existingNoResults = tableBody.querySelector('tr.no-results');
        if (existingNoResults) {
            existingNoResults.remove();
        }
        
        // Show rows for current page
        if (totalItems === 0) {
            const noResultsRow = document.createElement('tr');
            noResultsRow.className = 'no-results';
            noResultsRow.innerHTML = '<td colspan="5" class="px-6 py-4 text-center text-zinc-400">No attendance records found for today.</td>';
            tableBody.appendChild(noResultsRow);
        } else {
            const startIndex = (currentPage - 1) * itemsPerPage;
            const endIndex = startIndex + itemsPerPage;
            const rowsToShow = filteredRows.slice(startIndex, endIndex);
            
            rowsToShow.forEach(row => {
                row.style.display = '';
            });
        }
        
        // Update pagination info
        const startItem = totalItems === 0 ? 0 : (currentPage - 1) * itemsPerPage + 1;
        const endItem = Math.min(currentPage * itemsPerPage, totalItems);
        document.getElementById('paginationInfo').textContent = `${startItem}-${endItem}`;
        document.getElementById('totalItems').textContent = totalItems;
        
        // Update pagination buttons
        const prevButton = document.getElementById('prevPage');
        const nextButton = document.getElementById('nextPage');
        prevButton.disabled = currentPage === 1;
        nextButton.disabled = currentPage >= totalPages || totalPages === 0;
        
        // Update page numbers
        updatePageNumbers(totalPages);
    }
    
    // Update page number buttons
    function updatePageNumbers(totalPages) {
        const pageNumbersContainer = document.getElementById('pageNumbers');
        pageNumbersContainer.innerHTML = '';
        
        if (totalPages === 0) return;
        
        // Show max 5 page numbers
        let startPage = Math.max(1, currentPage - 2);
        let endPage = Math.min(totalPages, startPage + 4);
        
        if (endPage - startPage < 4) {
            startPage = Math.max(1, endPage - 4);
        }
        
        for (let i = startPage; i <= endPage; i++) {
            const pageButton = document.createElement('button');
            pageButton.className = `px-3 py-2 text-sm font-medium rounded-xl transition-colors ${
                i === currentPage
                    ? 'bg-violet-600 text-white shadow-md shadow-violet-900/40'
                    : 'text-zinc-300 bg-white/5 border border-white/10 hover:bg-white/10'
            }`;
            pageButton.textContent = i;
            pageButton.onclick = () => goToPage(i);
            pageNumbersContainer.appendChild(pageButton);
        }
    }
    
    // Go to specific page
    function goToPage(page) {
        const totalPages = Math.ceil(filteredRows.length / itemsPerPage);
        if (page >= 1 && page <= totalPages) {
            currentPage = page;
            updatePagination();
        }
    }
    
    // Previous page
    document.getElementById('prevPage').addEventListener('click', () => {
        if (currentPage > 1) {
            currentPage--;
            updatePagination();
        }
    });
    
    // Next page
    document.getElementById('nextPage').addEventListener('click', () => {
        const totalPages = Math.ceil(filteredRows.length / itemsPerPage);
        if (currentPage < totalPages) {
            currentPage++;
            updatePagination();
        }
    });
    
    // Table search functionality
    const transactionSearch = document.getElementById('transactionSearch');
    if (transactionSearch) {
        transactionSearch.addEventListener('input', function(e) {
            const searchTerm = e.target.value.toLowerCase();
            
            filteredRows = allRows.filter(row => {
                const cells = row.querySelectorAll('td');
                for (let i = 1; i < cells.length; i++) {
                    const cellText = cells[i].textContent.toLowerCase();
                    if (cellText.includes(searchTerm)) {
                        return true;
                    }
                }
                return false;
            });
            
            // Reset to first page when searching
            currentPage = 1;
            updatePagination();
        });
    }
    
    // Initialize pagination on page load
    initializePagination();
    
    // Action button functions
    function viewInvoice(invoiceNo) {
        if (invoiceNo) {
            window.location.href = '<?php echo APP_INDEX; ?>?page=invoice&invoice=' + encodeURIComponent(invoiceNo);
        }
    }
    
    function viewDetails(transactionId) {
        // Navigate to transaction page with focus on the transaction
        if (transactionId) {
            window.location.href = '<?php echo APP_INDEX; ?>?page=transaction#transaction-' + transactionId;
        }
    }
    
    // Table sorting functionality
    let sortDirection = {};
    
    function sortTable(columnIndex) {
        const table = document.getElementById('transactionsTable');
        const tbody = document.getElementById('transactionsTableBody');
        const rows = Array.from(tbody.querySelectorAll('tr'));
        
        // Skip if no data rows
        if (rows.length === 0 || rows[0].querySelector('td[colspan]')) {
            return;
        }
        
        // Toggle sort direction
        if (!sortDirection[columnIndex]) {
            sortDirection[columnIndex] = 'asc';
        } else if (sortDirection[columnIndex] === 'asc') {
            sortDirection[columnIndex] = 'desc';
        } else {
            sortDirection[columnIndex] = 'asc';
        }
        
        const direction = sortDirection[columnIndex];
        
        // Sort rows
        rows.sort((a, b) => {
            const aCell = a.querySelectorAll('td')[columnIndex];
            const bCell = b.querySelectorAll('td')[columnIndex];
            
            if (!aCell || !bCell) return 0;
            
            let aValue = aCell.getAttribute('data-sort-value') || aCell.textContent.trim();
            let bValue = bCell.getAttribute('data-sort-value') || bCell.textContent.trim();
            
            // Convert to numbers if possible
            const aNum = parseFloat(aValue);
            const bNum = parseFloat(bValue);
            
            if (!isNaN(aNum) && !isNaN(bNum)) {
                return direction === 'asc' ? aNum - bNum : bNum - aNum;
            }
            
            // String comparison
            if (direction === 'asc') {
                return aValue.localeCompare(bValue);
            } else {
                return bValue.localeCompare(aValue);
            }
        });
        
        // Clear tbody and append sorted rows
        tbody.innerHTML = '';
        rows.forEach(row => tbody.appendChild(row));
        
        // Update sort indicators
        updateSortIndicators(columnIndex, direction);
    }
    
    function updateSortIndicators(activeColumn, direction) {
        const headers = document.querySelectorAll('#transactionsTable thead th');
        headers.forEach((header, index) => {
            const arrows = header.querySelectorAll('.sort-arrow-up, .sort-arrow-down');
            arrows.forEach(arrow => {
                arrow.classList.remove('text-violet-400', 'opacity-100');
                arrow.classList.add('text-zinc-500', 'opacity-50');
            });
            
            if (header.onclick && index === activeColumn) {
                const upArrow = header.querySelector('.sort-arrow-up');
                const downArrow = header.querySelector('.sort-arrow-down');
                
                if (direction === 'asc' && upArrow) {
                    upArrow.classList.remove('text-zinc-500', 'opacity-50');
                    upArrow.classList.add('text-violet-400', 'opacity-100');
                } else if (direction === 'desc' && downArrow) {
                    downArrow.classList.remove('text-zinc-500', 'opacity-50');
                    downArrow.classList.add('text-violet-400', 'opacity-100');
                }
            }
        });
    }

    // Dashboard module search (KPI cards + quick access links)
    (function () {
        const dashboardSearch = document.getElementById('dashboardSearch');
        if (!dashboardSearch) return;

        const searchTargets = Array.from(document.querySelectorAll(
            '#mainContent a.dashboard-glass-card, #mainContent a.dashboard-glass-panel'
        ));
        let searchHint = document.getElementById('dashboardSearchHint');

        function ensureSearchHint() {
            if (searchHint || searchTargets.length === 0) return;
            searchHint = document.createElement('p');
            searchHint.id = 'dashboardSearchHint';
            searchHint.className = 'text-xs text-zinc-500 mt-1 hidden';
            searchHint.setAttribute('role', 'status');
            dashboardSearch.parentElement?.appendChild(searchHint);
        }

        function applyDashboardSearch() {
            const query = dashboardSearch.value.trim().toLowerCase();
            let visibleCount = 0;

            searchTargets.forEach(function (el) {
                const text = (el.textContent || '').toLowerCase();
                const href = (el.getAttribute('href') || '').toLowerCase();
                const match = query === '' || text.includes(query) || href.includes(query);
                el.classList.toggle('hidden', !match);
                if (match) visibleCount++;
            });

            ensureSearchHint();
            if (!searchHint) return;
            if (query !== '' && visibleCount === 0) {
                searchHint.textContent = 'No modules match your search.';
                searchHint.classList.remove('hidden');
            } else if (query !== '' && visibleCount === 1) {
                searchHint.textContent = 'Press Enter to open the matching module.';
                searchHint.classList.remove('hidden');
            } else {
                searchHint.textContent = '';
                searchHint.classList.add('hidden');
            }
        }

        dashboardSearch.addEventListener('input', applyDashboardSearch);
        dashboardSearch.addEventListener('keydown', function (e) {
            if (e.key !== 'Enter') return;
            e.preventDefault();
            const first = searchTargets.find(function (el) {
                return !el.classList.contains('hidden');
            });
            if (first && first.href) {
                window.location.href = first.href;
            }
        });
    })();
</script>

<style>
    /* Glass dashboard (home) — nested panels on #mainContent shell */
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

    #mainContent .dashboard-cta {
        background: var(--gradient-button) !important;
        border: 1px solid rgba(255, 255, 255, 0.16) !important;
    }
    #mainContent .dashboard-hero-metric {
        background: linear-gradient(115deg, #c4b5fd 0%, #e879f9 38%, #fb923c 88%);
        -webkit-background-clip: text;
        background-clip: text;
        color: transparent;
    }
    #mainContent .dashboard-glass-card {
        background: linear-gradient(
            165deg,
            rgba(255, 255, 255, 0.035) 0%,
            rgba(255, 255, 255, 0.008) 100%
        );
        backdrop-filter: blur(14px) saturate(1.2);
        -webkit-backdrop-filter: blur(14px) saturate(1.2);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow:
            0 12px 40px rgba(0, 0, 0, 0.2),
            inset 0 1px 0 rgba(255, 255, 255, 0.035);
    }
    #mainContent .dashboard-glass-panel {
        background: linear-gradient(
            165deg,
            rgba(255, 255, 255, 0.03) 0%,
            rgba(12, 10, 24, 0.18) 55%,
            rgba(6, 4, 14, 0.28) 100%
        );
        backdrop-filter: blur(16px) saturate(1.15);
        -webkit-backdrop-filter: blur(16px) saturate(1.15);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow:
            0 16px 48px rgba(0, 0, 0, 0.25),
            inset 0 1px 0 rgba(255, 255, 255, 0.03);
    }
    #mainContent .dashboard-glass-panel table.dashboard-table thead tr:first-child th,
    #mainContent .dashboard-glass-panel table.min-w-full thead tr:first-child th {
        background-color: rgba(63, 63, 70, 0.5) !important;
        color: rgba(244, 244, 245, 0.98) !important;
        border-color: rgba(255, 255, 255, 0.1) !important;
    }
    #mainContent .dashboard-glass-panel table.dashboard-table tbody tr,
    #mainContent .dashboard-glass-panel table.min-w-full tbody tr {
        background-color: rgba(255, 255, 255, 0.02);
    }
    #mainContent .dashboard-glass-panel table.dashboard-table tbody tr:hover,
    #mainContent .dashboard-glass-panel table.min-w-full tbody tr:hover {
        background-color: rgba(255, 255, 255, 0.06) !important;
    }
    /* Dashboard card/table scrolling style */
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

    /* Dark mode styles for dashboard */
    body.dark-mode .bg-white {
        background-color: #1f2937 !important;
        border-color: #374151 !important;
    }
    body.dark-mode .text-gray-900 {
        color: #f9fafb !important;
    }
    body.dark-mode .text-gray-600 {
        color: #d1d5db !important;
    }
    body.dark-mode .text-gray-500 {
        color: #9ca3af !important;
    }
    body.dark-mode .border-gray-200 {
        border-color: #374151 !important;
    }
    body.dark-mode .bg-gray-50 {
        background-color: #374151 !important;
    }
    body.dark-mode .hover\:bg-gray-50:hover {
        background-color: #4b5563 !important;
    }
    body.dark-mode .divide-gray-200 > * {
        border-color: #374151 !important;
    }
    
    /* Sort arrows styling */
    .sort-arrow-up,
    .sort-arrow-down {
        color: #9ca3af;
        opacity: 0.5;
        transition: all 0.2s;
    }
    
    th:hover .sort-arrow-up,
    th:hover .sort-arrow-down {
        opacity: 0.8;
    }
    
    /* View All and CTA buttons — solid pink style */
    a[href*="page=report"]:not(.dashboard-cta) {
        background: var(--gradient-button) !important;
        border: 1px solid rgba(255, 255, 255, 0.16) !important;
    }
    body.dark-mode a[href*="page=report"]:not(.dashboard-cta) {
        background: var(--gradient-button) !important;
    }
    a[href*="page=report"]:not(.dashboard-cta):hover {
        filter: brightness(1.08);
        box-shadow: 0 0 14px rgba(219, 39, 119, 0.35);
    }
    body.dark-mode a[href*="page=report"]:not(.dashboard-cta):hover {
        filter: brightness(1.1);
    }
    a.dashboard-cta:hover {
        filter: brightness(1.08);
        box-shadow: 0 0 14px rgba(219, 39, 119, 0.35);
    }
</style>

<?php if (!empty($loginHomeTransition)): ?>
<div id="loginHomeTransitionOverlay" class="login-home-transition-overlay" hidden aria-hidden="true">
    <div class="login-home-transition-ripples" aria-hidden="true">
        <span></span><span></span><span></span><span></span>
    </div>
    <div class="login-home-transition-shimmer" aria-hidden="true">
        <svg viewBox="0 0 120 140" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMidYMax meet">
            <g fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="0.6" stroke-linejoin="round">
                <path d="M60 8 L112 132 L8 132 Z" opacity="0.9" />
                <path d="M60 22 L100 120 L20 120 Z" opacity="0.75" />
                <path d="M60 36 L92 112 L28 112 Z" opacity="0.6" />
                <path d="M60 50 L84 104 L36 104 Z" opacity="0.5" />
                <path d="M60 64 L76 96 L44 96 Z" opacity="0.4" />
                <path d="M60 78 L68 88 L52 88 Z" opacity="0.35" />
            </g>
        </svg>
    </div>
</div>
<script src="<?php echo htmlspecialchars(APP_URL . '/js/components/login-home-transition.js', ENT_QUOTES, 'UTF-8'); ?>"></script>
<?php endif; ?>

<?php
// Include footer
include __DIR__ . '/../footer/footer.php';
?>
