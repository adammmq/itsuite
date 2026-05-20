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

if (!isCurrentUserAdmin()) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

$pageTitle = 'Reporting';
$db = Database::getInstance()->getConnection();
securityMonitorEnsureSchema($db);

function rpTableExists(PDO $db, string $table): bool
{
    return smTableExists($db, $table);
}

function rpScalar(PDO $db, string $sql, array $params = []): int
{
    try {
        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        return (int) $stmt->fetchColumn();
    } catch (Throwable $e) {
        return 0;
    }
}

$verifiedToday = rpTableExists($db, 'attendance_logs')
    ? rpScalar($db, "SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in)=CURDATE() AND attendance_status='Verified'")
    : 0;
$spoofAttempts7d = rpTableExists($db, 'suspicious_logs')
    ? rpScalar($db, 'SELECT COUNT(*) FROM suspicious_logs WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)')
    : 0;
$securityEvents7d = rpTableExists($db, 'security_events')
    ? rpScalar($db, 'SELECT COUNT(*) FROM security_events WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)')
    : 0;
$fileActions7d = rpTableExists($db, 'audit_logs')
    ? rpScalar($db, "SELECT COUNT(*) FROM audit_logs WHERE module IN ('file-manager','storage') AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)")
    : 0;
$failedAuth7d = rpTableExists($db, 'login_attempts')
    ? rpScalar($db, "SELECT COUNT(*) FROM login_attempts WHERE status='failed' AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)")
    : 0;
$systemErrorsOpen = rpTableExists($db, 'error_logs')
    ? rpScalar($db, "SELECT COUNT(*) FROM error_logs WHERE status IN ('Investigating','Critical')")
    : 0;

$attendanceTrendLabels = [];
$attendanceTrendVerified = [];
$attendanceTrendSuspicious = [];
if (rpTableExists($db, 'attendance_logs')) {
    for ($i = 6; $i >= 0; $i--) {
        $day = date('Y-m-d', strtotime("-{$i} days"));
        $attendanceTrendLabels[] = date('D', strtotime($day));
        $attendanceTrendVerified[] = rpScalar(
            $db,
            "SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in)=? AND attendance_status='Verified'",
            [$day]
        );
        $attendanceTrendSuspicious[] = rpScalar(
            $db,
            "SELECT COUNT(*) FROM attendance_logs WHERE DATE(check_in)=? AND attendance_status <> 'Verified'",
            [$day]
        );
    }
}

$spoofTypeLabels = [];
$spoofTypeCounts = [];
if (rpTableExists($db, 'suspicious_logs')) {
    $stmt = $db->query(
        "SELECT event_type, COUNT(*) AS c FROM suspicious_logs
         WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
         GROUP BY event_type ORDER BY c DESC LIMIT 8"
    );
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $spoofTypeLabels[] = (string) ($row['event_type'] ?? 'Unknown');
        $spoofTypeCounts[] = (int) ($row['c'] ?? 0);
    }
}

$moduleEventLabels = ['Attendance', 'Authentication', 'File Manager', 'Vault'];
$moduleEventCounts = [
    rpTableExists($db, 'security_events')
        ? rpScalar($db, "SELECT COUNT(*) FROM security_events WHERE module='Attendance' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)")
        : 0,
    rpTableExists($db, 'security_events')
        ? rpScalar($db, "SELECT COUNT(*) FROM security_events WHERE module='Authentication' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)")
        : 0,
    rpTableExists($db, 'security_events')
        ? rpScalar($db, "SELECT COUNT(*) FROM security_events WHERE module='File Manager' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)")
        : 0,
    rpTableExists($db, 'security_events')
        ? rpScalar($db, "SELECT COUNT(*) FROM security_events WHERE module='Vault' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)")
        : 0,
];

$fileTrendLabels = [];
$fileTrendCounts = [];
if (rpTableExists($db, 'audit_logs')) {
    for ($i = 6; $i >= 0; $i--) {
        $day = date('Y-m-d', strtotime("-{$i} days"));
        $fileTrendLabels[] = date('D', strtotime($day));
        $fileTrendCounts[] = rpScalar(
            $db,
            "SELECT COUNT(*) FROM audit_logs WHERE module IN ('file-manager','storage') AND DATE(created_at)=?",
            [$day]
        );
    }
}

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
                    <li class="text-zinc-300 font-medium">Reporting</li>
                </ol>
            </nav>
            <h1 class="text-2xl sm:text-3xl font-bold bg-gradient-to-r from-white via-purple-200 to-fuchsia-300 bg-clip-text text-transparent">Security Analytics &amp; Reporting</h1>
            <p class="text-sm text-zinc-400 mt-1">Trends, summaries, and exports — raw security logs live in <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=security-monitor', ENT_QUOTES, 'UTF-8'); ?>" class="text-purple-300 hover:text-purple-200">Security Monitor</a>.</p>
        </header>

        <div class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 mb-5">
            <div class="rpt-stat-card rounded-xl p-3">
                <p class="rpt-stat-label">Verified Today</p>
                <p class="rpt-stat-value text-emerald-200"><?php echo number_format($verifiedToday); ?></p>
            </div>
            <div class="rpt-stat-card rounded-xl p-3">
                <p class="rpt-stat-label">Spoof Attempts (7d)</p>
                <p class="rpt-stat-value text-orange-200"><?php echo number_format($spoofAttempts7d); ?></p>
            </div>
            <div class="rpt-stat-card rounded-xl p-3">
                <p class="rpt-stat-label">Security Events (7d)</p>
                <p class="rpt-stat-value text-purple-200"><?php echo number_format($securityEvents7d); ?></p>
            </div>
            <div class="rpt-stat-card rounded-xl p-3">
                <p class="rpt-stat-label">File Actions (7d)</p>
                <p class="rpt-stat-value"><?php echo number_format($fileActions7d); ?></p>
            </div>
            <div class="rpt-stat-card rounded-xl p-3">
                <p class="rpt-stat-label">Failed Auth (7d)</p>
                <p class="rpt-stat-value text-red-200"><?php echo number_format($failedAuth7d); ?></p>
            </div>
            <div class="rpt-stat-card rounded-xl p-3">
                <p class="rpt-stat-label">Open System Errors</p>
                <p class="rpt-stat-value text-red-200"><?php echo number_format($systemErrorsOpen); ?></p>
            </div>
        </div>

        <div class="grid grid-cols-1 xl:grid-cols-2 gap-4 mb-5">
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">Attendance Trends (7 days)</h2>
                <div class="h-72"><canvas id="rptAttendanceChart"></canvas></div>
            </section>
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">Spoof Attempt Statistics (30 days)</h2>
                <div class="h-72"><canvas id="rptSpoofChart"></canvas></div>
            </section>
        </div>

        <div class="grid grid-cols-1 xl:grid-cols-2 gap-4 mb-5">
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">Suspicious Activity by Module (30 days)</h2>
                <div class="h-72"><canvas id="rptModuleChart"></canvas></div>
            </section>
            <section class="dashboard-glass-panel rounded-xl p-4">
                <h2 class="text-base font-semibold text-zinc-100 mb-3">File Transfer Analytics (7 days)</h2>
                <div class="h-72"><canvas id="rptFileChart"></canvas></div>
            </section>
        </div>

        <section class="dashboard-glass-panel rounded-xl p-4">
            <h2 class="text-base font-semibold text-zinc-100 mb-2">Export &amp; Drill-down</h2>
            <p class="text-sm text-zinc-400 mb-3">Use Security Monitor for event-level investigation. Reporting focuses on aggregated intelligence only.</p>
            <div class="flex flex-wrap gap-2">
                <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=security-monitor&tab=events', ENT_QUOTES, 'UTF-8'); ?>" class="rpt-btn">Security Events</a>
                <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=security-monitor&tab=threats', ENT_QUOTES, 'UTF-8'); ?>" class="rpt-btn">Threat Alerts</a>
                <a href="<?php echo htmlspecialchars(APP_INDEX . '?page=attandance&view=suspicious', ENT_QUOTES, 'UTF-8'); ?>" class="rpt-btn-secondary">Attendance Suspicious View</a>
            </div>
        </section>
    </div>
</main>

<style>
    #mainContent .dashboard-glass-panel {
        background: linear-gradient(165deg, rgba(255,255,255,.03) 0%, rgba(12,10,24,.18) 55%, rgba(6,4,14,.28) 100%);
        backdrop-filter: blur(16px) saturate(1.15);
        border: 1px solid rgba(255,255,255,.06);
        box-shadow: 0 16px 48px rgba(0,0,0,.25), inset 0 1px 0 rgba(255,255,255,.03);
    }
    .rpt-stat-card {
        border: 1px solid rgba(255,255,255,.1);
        background: radial-gradient(ellipse at top right, rgba(168,85,247,.18), transparent 55%), linear-gradient(165deg, rgba(39,39,52,.78), rgba(12,12,18,.86));
    }
    .rpt-stat-label { font-size: 10px; letter-spacing: .08em; text-transform: uppercase; color: #a1a1aa; font-weight: 600; }
    .rpt-stat-value { font-size: 1.1rem; font-weight: 700; color: #fafafa; margin-top: .2rem; }
    .rpt-btn {
        display: inline-flex; align-items: center; border-radius: 10px; padding: .5rem .85rem; font-size: .85rem; font-weight: 600; color: #fff;
        background: linear-gradient(120deg, #7c3aed, #db2777); border: 1px solid rgba(255,255,255,.14);
    }
    .rpt-btn-secondary {
        display: inline-flex; align-items: center; border-radius: 10px; padding: .5rem .85rem; font-size: .85rem; font-weight: 600; color: #e4e4e7;
        background: rgba(255,255,255,.05); border: 1px solid rgba(255,255,255,.12);
    }
</style>

<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<script>
(function () {
    const gridColor = 'rgba(255,255,255,0.08)';
    const tickColor = '#a1a1aa';
    const baseOpts = {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#d4d4d8' } } },
        scales: {
            x: { ticks: { color: tickColor }, grid: { color: gridColor } },
            y: { ticks: { color: tickColor }, grid: { color: gridColor }, beginAtZero: true }
        }
    };

    const attEl = document.getElementById('rptAttendanceChart');
    if (attEl) {
        new Chart(attEl.getContext('2d'), {
            type: 'line',
            data: {
                labels: <?php echo json_encode($attendanceTrendLabels, JSON_THROW_ON_ERROR); ?>,
                datasets: [
                    { label: 'Verified', data: <?php echo json_encode($attendanceTrendVerified, JSON_THROW_ON_ERROR); ?>, borderColor: '#34d399', backgroundColor: 'rgba(52,211,153,.15)', tension: .35, fill: true },
                    { label: 'Non-verified', data: <?php echo json_encode($attendanceTrendSuspicious, JSON_THROW_ON_ERROR); ?>, borderColor: '#fb923c', backgroundColor: 'rgba(251,146,60,.12)', tension: .35, fill: true }
                ]
            },
            options: baseOpts
        });
    }

    const spoofEl = document.getElementById('rptSpoofChart');
    if (spoofEl) {
        new Chart(spoofEl.getContext('2d'), {
            type: 'bar',
            data: {
                labels: <?php echo json_encode($spoofTypeLabels, JSON_THROW_ON_ERROR); ?>,
                datasets: [{ label: 'Attempts', data: <?php echo json_encode($spoofTypeCounts, JSON_THROW_ON_ERROR); ?>, backgroundColor: 'rgba(244,63,94,.55)', borderRadius: 8 }]
            },
            options: { ...baseOpts, indexAxis: 'y' }
        });
    }

    const modEl = document.getElementById('rptModuleChart');
    if (modEl) {
        new Chart(modEl.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: <?php echo json_encode($moduleEventLabels, JSON_THROW_ON_ERROR); ?>,
                datasets: [{ data: <?php echo json_encode($moduleEventCounts, JSON_THROW_ON_ERROR); ?>, backgroundColor: ['#a855f7','#f97316','#38bdf8','#f472b6'] }]
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: '#d4d4d8' } } } }
        });
    }

    const fileEl = document.getElementById('rptFileChart');
    if (fileEl) {
        new Chart(fileEl.getContext('2d'), {
            type: 'bar',
            data: {
                labels: <?php echo json_encode($fileTrendLabels, JSON_THROW_ON_ERROR); ?>,
                datasets: [{ label: 'Transfers', data: <?php echo json_encode($fileTrendCounts, JSON_THROW_ON_ERROR); ?>, backgroundColor: 'rgba(168,85,247,.55)', borderRadius: 8 }]
            },
            options: baseOpts
        });
    }
})();
</script>

<?php include __DIR__ . '/../footer/footer.php'; ?>
