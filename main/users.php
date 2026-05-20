<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/password_reset_requests_table.php';
require_once __DIR__ . '/../php/includes/single_session.php';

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

$pageTitle = 'Users';

$currentUserId = (int) ($_SESSION['user_id'] ?? 0);

function resolveUserProfilePicUrl(?string $profilePic): string
{
    $fallback = rtrim(APP_URL, '/') . '/assets/memoji/1.png';
    $raw = trim((string) $profilePic);
    if ($raw === '') {
        return $fallback;
    }

    if (preg_match('#^https?://#i', $raw)) {
        return $raw;
    }

    $normalized = str_replace('\\', '/', $raw);
    $baseUrl = rtrim(APP_URL, '/');

    if (strpos($normalized, '/assets/') === 0 || strpos($normalized, '/uploads/') === 0) {
        return $baseUrl . $normalized;
    }
    if (strpos($normalized, 'assets/') === 0 || strpos($normalized, 'uploads/') === 0) {
        return $baseUrl . '/' . ltrim($normalized, '/');
    }
    if (strpos($normalized, '/') !== false) {
        return $baseUrl . '/' . ltrim($normalized, '/');
    }
    if (preg_match('/^profile_/i', $normalized)) {
        return $baseUrl . '/assets/uploads/storage/profile-user/' . rawurlencode($normalized);
    }
    return $baseUrl . '/assets/memoji/' . rawurlencode($normalized);
}

$users = [];
$pendingResetRequests = [];
$pendingUserIds = [];
$roles = [];
$userIpBlockStatus = []; // [user_id => ['ip' => '...', 'blocked' => bool, 'block_count' => int]]
$userFailCounts    = []; // [user_id => int]
try {
    $db = Database::getInstance()->getConnection();
    ensurePasswordResetRequestsTable($db);
    $stmt = $db->query(
        'SELECT u.user_id, u.username, u.email, u.profile_pic, u.role_id, u.status, u.force_password_change, u.last_login, u.created_at,
                r.role_name
         FROM users u
         LEFT JOIN roles r ON u.role_id = r.role_id
         ORDER BY u.created_at DESC'
    );
    $users = $stmt->fetchAll(PDO::FETCH_ASSOC);
    try {
        $pr = $db->query(
            'SELECT r.user_id, r.requested_at, u.username, u.email
             FROM password_reset_requests r
             INNER JOIN users u ON u.user_id = r.user_id
             WHERE r.resolved_at IS NULL
             ORDER BY r.requested_at DESC'
        );
        $pendingResetRequests = $pr->fetchAll(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        $pendingResetRequests = [];
    }
    try {
        $rs = $db->query('SELECT role_id, role_name FROM roles ORDER BY role_id ASC');
        $roles = $rs->fetchAll(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        $roles = [];
    }
    // Load last-known IP per user and whether it's actively blocked
    try {
        $ipRows = $db->query(
            "SELECT la.user_id, la.ip_address,
                    (SELECT COUNT(*) FROM blocked_ips bi
                     WHERE bi.ip_address = la.ip_address AND bi.status = 'active'
                     AND (bi.blocked_until IS NULL OR bi.blocked_until > NOW())) AS block_count
             FROM (
                 SELECT user_id, ip_address
                 FROM login_attempts
                 WHERE ip_address IS NOT NULL AND ip_address != '' AND ip_address != '0.0.0.0'
                   AND attempt_id = (
                       SELECT MAX(la2.attempt_id)
                       FROM login_attempts la2
                       WHERE la2.user_id = login_attempts.user_id
                         AND la2.ip_address IS NOT NULL AND la2.ip_address != '' AND la2.ip_address != '0.0.0.0'
                   )
             ) la"
        );
        foreach ($ipRows->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $userIpBlockStatus[(int) $row['user_id']] = [
                'ip'          => (string) $row['ip_address'],
                'blocked'     => (int) $row['block_count'] > 0,
                'block_count' => (int) $row['block_count'],
            ];
        }
    } catch (Throwable $e) {
        $userIpBlockStatus = [];
    }
    // Count recent consecutive failed logins per user (last 24 h as a quick indicator)
    try {
        $failRows = $db->query(
            "SELECT user_id, COUNT(*) AS fail_count
             FROM login_attempts
             WHERE status = 'failed' AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
               AND user_id IS NOT NULL
             GROUP BY user_id"
        );
        foreach ($failRows->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $userFailCounts[(int) $row['user_id']] = (int) $row['fail_count'];
        }
    } catch (Throwable $e) {
        $userFailCounts = [];
    }
} catch (Throwable $e) {
    error_log('users.php: ' . $e->getMessage());
    $users = [];
    $pendingResetRequests = [];
    $roles = [];
}

$pendingUserIds = array_map(static function ($r) {
    return (int) ($r['user_id'] ?? 0);
}, $pendingResetRequests);

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <div class="mb-6 flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
            <div>
                <nav class="text-sm text-zinc-500 mb-2" aria-label="Breadcrumb">
                    <ol class="flex flex-wrap items-center gap-1.5">
                        <li><a href="<?php echo htmlspecialchars(APP_INDEX . '?page=home', ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300 transition-colors">Home</a></li>
                        <li class="text-zinc-600" aria-hidden="true">/</li>
                        <li class="text-zinc-300 font-medium">Users</li>
                    </ol>
                </nav>
                <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">Users</h1>
                <p class="text-gray-600 dark:text-gray-400">Accounts in your workspace</p>
            </div>
            <button type="button" id="openAddUserModalBtn"
               class="inline-flex items-center justify-center px-5 py-2.5 bg-[#000080] dark:bg-blue-500 text-white text-sm font-medium rounded-lg hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors shrink-0">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18 9v3m0 0v3m0-3h3m-3 0h-3m-2-5a4 4 0 11-8 0 4 4 0 018 0zM3 20a6 6 0 0112 0v1H3v-1z"/>
                </svg>
                Add user
            </button>
        </div>

        <?php if ($pendingResetRequests !== []): ?>
        <div class="mb-6 rounded-lg border border-amber-500/35 bg-amber-500/[0.08] dark:bg-amber-500/10 px-4 py-3 text-sm text-amber-950 dark:text-amber-100">
            <p class="font-semibold mb-2 text-amber-900 dark:text-amber-100">Password reset requested (from Sign in → Forgot password)</p>
            <p class="text-amber-800/90 dark:text-amber-200/90 mb-2">These users asked for help resetting their password. Use <strong>Reset password</strong> on their row, then optionally send the email with the temporary password.</p>
            <ul class="list-disc list-inside space-y-1 text-amber-900/95 dark:text-amber-100/95">
                <?php foreach ($pendingResetRequests as $pr): ?>
                    <li>
                        <?php echo htmlspecialchars((string) ($pr['username'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>
                        — <?php echo htmlspecialchars((string) ($pr['email'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>
                        <span class="text-amber-700/80 dark:text-amber-300/80">(
                            <?php
                            $reqAt = $pr['requested_at'] ?? '';
                            echo $reqAt !== '' ? htmlspecialchars(date('M j, Y g:i A', strtotime((string) $reqAt)), ENT_QUOTES, 'UTF-8') : '—';
                            ?>
                        )</span>
                    </li>
                <?php endforeach; ?>
            </ul>
        </div>
        <?php endif; ?>

        <div class="dashboard-glass-panel rounded-xl p-6">
            <div class="mb-4">
                <label for="userSearch" class="sr-only">Search users</label>
                <input type="search" id="userSearch" placeholder="Search by username or email…" autocomplete="off"
                    class="dashboard-search-input block w-full max-w-md px-4 py-2.5 border border-white/10 rounded-xl bg-white/5 text-zinc-100 placeholder-zinc-500 focus:ring-2 focus:ring-purple-500/35 focus:border-purple-400/40">
            </div>

            <div class="overflow-x-auto dashboard-card-scroll rounded-xl border border-white/10">
                <table class="dashboard-table min-w-full divide-y divide-white/10" id="usersTable">
                    <thead class="bg-transparent">
                        <tr>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">#</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Profile Img</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Username</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Email</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Role</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Status</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Last login IP</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Last login</th>
                            <th scope="col" class="px-4 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Created</th>
                            <th scope="col" class="px-4 py-3 text-right text-xs font-medium text-zinc-400 uppercase tracking-wider">Actions</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-white/10" id="usersTableBody">
                        <?php if ($users === []): ?>
                            <tr>
                                <td colspan="10" class="px-4 py-8 text-center text-gray-500 dark:text-gray-400">No users found or could not load the list.</td>
                            </tr>
                        <?php else: ?>
                            <?php foreach ($users as $i => $row): ?>
                                <?php
                                $status = strtolower((string) ($row['status'] ?? ''));
                                $statusClass = match ($status) {
                                    'active' => 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
                                    'blocked' => 'bg-red-500/15 text-red-700 dark:text-red-300',
                                    'suspended' => 'bg-amber-500/15 text-amber-800 dark:text-amber-200',
                                    'pending' => 'bg-sky-500/15 text-sky-700 dark:text-sky-300',
                                    default => 'bg-gray-100 dark:bg-gray-600 text-gray-700 dark:text-gray-200',
                                };
                                $lastLogin = $row['last_login'] ?? null;
                                $created = $row['created_at'] ?? '';
                                $roleLabel = $row['role_name'] ?? '';
                                if ($roleLabel === '' || $roleLabel === null) {
                                    $rid = $row['role_id'] ?? null;
                                    $roleLabel = $rid !== null && $rid !== '' ? ('#' . (string) $rid) : '—';
                                }
                                $haystack = strtolower(
                                    ($row['username'] ?? '') . ' ' . ($row['email'] ?? '') . ' ' . $roleLabel . ' ' . $status
                                );
                                $uid = (int) ($row['user_id'] ?? 0);
                                $isSelf = $uid > 0 && $uid === $currentUserId;
                                $profilePicUrl = resolveUserProfilePicUrl((string) ($row['profile_pic'] ?? ''));
                                $ipInfo = $userIpBlockStatus[$uid] ?? null;
                                $ipAddr = $ipInfo ? $ipInfo['ip'] : '';
                                $ipBlocked = $ipInfo ? $ipInfo['blocked'] : false;
                                $failCount = $userFailCounts[$uid] ?? 0;
                                ?>
                                <tr class="user-row hover:bg-white/5" data-search="<?php echo htmlspecialchars($haystack, ENT_QUOTES, 'UTF-8'); ?>">
                                    <td class="px-4 py-3 text-sm text-zinc-400 user-row-index" data-row-index="<?php echo (int) $i + 1; ?>"><?php echo (int) $i + 1; ?></td>
                                    <td class="px-4 py-3">
                                        <img src="<?php echo htmlspecialchars($profilePicUrl, ENT_QUOTES, 'UTF-8'); ?>"
                                             alt="Profile picture"
                                             class="h-9 w-9 rounded-full object-cover border border-white/10 bg-zinc-800/70"
                                             loading="lazy"
                                             onerror="this.onerror=null;this.src='<?php echo htmlspecialchars(rtrim(APP_URL, '/') . '/assets/memoji/1.png', ENT_QUOTES, 'UTF-8'); ?>';">
                                    </td>
                                    <td class="px-4 py-3 text-sm font-medium text-zinc-100">
                                        <?php echo htmlspecialchars((string) ($row['username'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>
                                        <?php if (in_array($uid, $pendingUserIds, true)): ?>
                                            <span class="ml-1.5 inline-block text-[10px] font-semibold uppercase tracking-wide text-amber-700 dark:text-amber-300" title="User requested password reset from sign-in">Reset requested</span>
                                        <?php endif; ?>
                                    </td>
                                    <td class="px-4 py-3 text-sm text-zinc-300"><?php echo htmlspecialchars((string) ($row['email'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-4 py-3 text-sm text-zinc-300"><?php echo htmlspecialchars((string) $roleLabel, ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-4 py-3">
                                        <span class="inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium <?php echo $statusClass; ?>">
                                            <?php echo htmlspecialchars($status !== '' ? ucfirst($status) : '—', ENT_QUOTES, 'UTF-8'); ?>
                                        </span>
                                    </td>
                                    <td class="px-4 py-3 text-xs text-zinc-400 whitespace-nowrap">
                                        <?php if ($ipAddr !== ''): ?>
                                            <div class="flex items-center gap-1.5">
                                                <span class="font-mono"><?php echo htmlspecialchars($ipAddr, ENT_QUOTES, 'UTF-8'); ?></span>
                                                <?php if ($ipBlocked): ?>
                                                    <span class="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-red-500/15 text-red-400 border border-red-500/30" title="IP is currently blocked">
                                                        <svg class="w-2.5 h-2.5" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M13.477 14.89A6 6 0 015.11 6.524l8.367 8.368zm1.414-1.414L6.524 5.11a6 6 0 018.367 8.367zM18 10a8 8 0 11-16 0 8 8 0 0116 0z" clip-rule="evenodd"/></svg>
                                                        IP Blocked
                                                    </span>
                                                <?php elseif ($failCount > 0): ?>
                                                    <span class="inline-flex items-center px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/15 text-amber-400 border border-amber-500/30" title="<?php echo $failCount; ?> failed attempt(s) in last 24h">
                                                        <?php echo $failCount; ?> fail<?php echo $failCount !== 1 ? 's' : ''; ?>
                                                    </span>
                                                <?php endif; ?>
                                            </div>
                                        <?php else: ?>
                                            <span class="text-zinc-600">—</span>
                                        <?php endif; ?>
                                    </td>
                                    <td class="px-4 py-3 text-sm text-zinc-400 whitespace-nowrap">
                                        <?php echo $lastLogin ? htmlspecialchars(date('M j, Y g:i A', strtotime((string) $lastLogin)), ENT_QUOTES, 'UTF-8') : '—'; ?>
                                    </td>
                                    <td class="px-4 py-3 text-sm text-zinc-400 whitespace-nowrap">
                                        <?php echo $created !== '' ? htmlspecialchars(date('M j, Y', strtotime((string) $created)), ENT_QUOTES, 'UTF-8') : '—'; ?>
                                    </td>
                                    <td class="px-4 py-3 text-right whitespace-nowrap">
                                        <?php if ($isSelf): ?>
                                            <span class="text-xs text-gray-400 dark:text-gray-500">—</span>
                                        <?php else: ?>
                                            <div class="flex flex-wrap items-center justify-end gap-1.5">
                                                <?php if ($status === 'blocked'): ?>
                                                    <button type="button" class="user-action-btn px-2.5 py-1 text-xs font-medium rounded-md bg-emerald-600/90 text-white hover:bg-emerald-500 disabled:opacity-50" data-action="unblock" data-user-id="<?php echo $uid; ?>">Unblock Account</button>
                                                <?php else: ?>
                                                    <button type="button" class="user-action-btn px-2.5 py-1 text-xs font-medium rounded-md bg-red-600/90 text-white hover:bg-red-500 disabled:opacity-50" data-action="block" data-user-id="<?php echo $uid; ?>">Block</button>
                                                <?php endif; ?>
                                                <?php if ($ipBlocked): ?>
                                                    <button type="button" class="user-action-btn px-2.5 py-1 text-xs font-medium rounded-md bg-orange-600/90 text-white hover:bg-orange-500 disabled:opacity-50" data-action="unblock-ip" data-user-id="<?php echo $uid; ?>" title="Remove active IP block for <?php echo htmlspecialchars($ipAddr, ENT_QUOTES, 'UTF-8'); ?>">Unblock IP</button>
                                                <?php endif; ?>
                                                <?php if ($failCount > 0): ?>
                                                    <button type="button" class="user-action-btn px-2.5 py-1 text-xs font-medium rounded-md bg-amber-600/90 text-white hover:bg-amber-500 disabled:opacity-50" data-action="clear-fails" data-user-id="<?php echo $uid; ?>" title="Clear <?php echo $failCount; ?> failed login attempt(s) to unlock sign-in">Clear Login Lock</button>
                                                <?php endif; ?>
                                                <button type="button" class="user-action-btn px-2.5 py-1 text-xs font-medium rounded-md bg-[#000080] dark:bg-blue-600 text-white hover:opacity-90 disabled:opacity-50" data-action="reset" data-user-id="<?php echo $uid; ?>" data-username="<?php echo htmlspecialchars((string) ($row['username'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>">Reset password</button>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
            <div class="mt-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 px-1">
                <div class="text-sm text-zinc-400">
                    Showing <span id="usersPaginationInfo" class="font-medium text-zinc-200"><?php echo $users === [] ? '0-0' : '1-' . min(10, count($users)); ?></span>
                    of <span id="usersTotalItems" class="font-medium text-zinc-200"><?php echo count($users); ?></span> users
                </div>
                <div class="flex items-center space-x-2">
                    <button id="usersPrevPage" type="button" class="px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 disabled:opacity-50 disabled:cursor-not-allowed transition-colors" disabled>
                        Previous
                    </button>
                    <div id="usersPageNumbers" class="flex items-center space-x-1"></div>
                    <button id="usersNextPage" type="button" class="px-3 py-2 text-sm font-medium text-zinc-300 bg-white/5 border border-white/10 rounded-xl hover:bg-white/10 disabled:opacity-50 disabled:cursor-not-allowed transition-colors">
                        Next
                    </button>
                </div>
            </div>
        </div>
    </div>
</main>

<div id="addUserModal" class="modal-hidden fixed inset-0 z-[70] overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="addUserModalTitle">
    <div class="flex min-h-full items-center justify-center p-4">
        <div id="addUserOverlay" class="modal-overlay fixed inset-0 bg-black/50 backdrop-blur-sm" aria-hidden="true"></div>
        <div id="addUserPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
            <form id="addUserForm" class="p-6 sm:p-7">
                <h3 id="addUserModalTitle" class="text-lg font-semibold text-zinc-100 mb-2">Add user</h3>
                <p class="text-sm text-zinc-400 mb-4">Create an inactive user with temporary password and send invitation email.</p>
                <label for="addUserEmail" class="block text-xs font-semibold text-zinc-200 mb-1.5">Email</label>
                <input type="email" id="addUserEmail" name="email" required
                    class="block w-full px-4 py-2.5 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 placeholder-zinc-500 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 mb-4"
                    placeholder="user@email.com">
                <p id="addUserEmailCheck" class="text-xs text-zinc-500 -mt-2 mb-3">Enter email to check availability.</p>
                <label for="addUserRole" class="block text-xs font-semibold text-zinc-200 mb-1.5">Role</label>
                <select id="addUserRole" name="role_id" class="block w-full px-4 py-2.5 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 mb-5">
                    <?php if ($roles !== []): ?>
                        <?php foreach ($roles as $role): ?>
                            <option value="<?php echo (int) ($role['role_id'] ?? 0); ?>">
                                <?php echo htmlspecialchars((string) ($role['role_name'] ?? ('Role #' . (string) ($role['role_id'] ?? ''))), ENT_QUOTES, 'UTF-8'); ?>
                            </option>
                        <?php endforeach; ?>
                    <?php else: ?>
                        <option value="2">Staff</option>
                        <option value="1">Admin</option>
                    <?php endif; ?>
                </select>
                <div class="flex gap-3">
                    <button type="button" id="addUserCancelBtn" class="flex-1 px-4 py-2.5 rounded-lg text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 border border-zinc-600/80 transition-colors">Cancel</button>
                    <button type="submit" id="addUserSubmitBtn" class="flex-1 bg-[#000080] dark:bg-blue-600 hover:bg-[#0000a0] dark:hover:bg-blue-500 text-white font-semibold py-2.5 rounded-lg text-sm transition-colors">Add user</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
(function () {
    var input = document.getElementById('userSearch');
    var body = document.getElementById('usersTableBody');
    if (!input || !body) return;

    var usersPrevPage = document.getElementById('usersPrevPage');
    var usersNextPage = document.getElementById('usersNextPage');
    var usersPageNumbers = document.getElementById('usersPageNumbers');
    var usersPaginationInfo = document.getElementById('usersPaginationInfo');
    var usersTotalItems = document.getElementById('usersTotalItems');
    var usersRows = Array.prototype.slice.call(body.querySelectorAll('tr.user-row'));
    var filteredRows = usersRows.slice();
    var currentPage = 1;
    var itemsPerPage = 10;

    function updateUsersPageNumbers(totalPages) {
        if (!usersPageNumbers) return;
        usersPageNumbers.innerHTML = '';
        if (totalPages <= 0) return;

        var startPage = Math.max(1, currentPage - 2);
        var endPage = Math.min(totalPages, startPage + 4);
        if ((endPage - startPage) < 4) {
            startPage = Math.max(1, endPage - 4);
        }

        for (var i = startPage; i <= endPage; i++) {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'px-3 py-2 text-sm font-medium rounded-xl transition-colors ' + (
                i === currentPage
                    ? 'bg-violet-600 text-white shadow-md shadow-violet-900/40'
                    : 'text-zinc-300 bg-white/5 border border-white/10 hover:bg-white/10'
            );
            btn.textContent = String(i);
            (function (targetPage) {
                btn.addEventListener('click', function () {
                    currentPage = targetPage;
                    renderUsersPagination();
                });
            })(i);
            usersPageNumbers.appendChild(btn);
        }
    }

    function renderUsersPagination() {
        var totalItems = filteredRows.length;
        var totalPages = Math.ceil(totalItems / itemsPerPage);

        usersRows.forEach(function (row) {
            row.style.display = 'none';
        });

        var existingNoResults = body.querySelector('tr.users-no-results');
        if (existingNoResults) {
            existingNoResults.remove();
        }

        if (totalItems === 0) {
            var noResultsRow = document.createElement('tr');
            noResultsRow.className = 'users-no-results';
            noResultsRow.innerHTML = '<td colspan="10" class="px-4 py-8 text-center text-zinc-400">No users match your search.</td>';
            body.appendChild(noResultsRow);
            currentPage = 1;
        } else {
            if (currentPage > totalPages) currentPage = totalPages;
            var startIndex = (currentPage - 1) * itemsPerPage;
            var endIndex = startIndex + itemsPerPage;
            var rowsToShow = filteredRows.slice(startIndex, endIndex);
            rowsToShow.forEach(function (row, idx) {
                row.style.display = '';
                var indexCell = row.querySelector('.user-row-index');
                if (indexCell) {
                    indexCell.textContent = String(startIndex + idx + 1);
                }
            });
        }

        if (usersPaginationInfo) {
            var startItem = totalItems === 0 ? 0 : ((currentPage - 1) * itemsPerPage + 1);
            var endItem = Math.min(currentPage * itemsPerPage, totalItems);
            usersPaginationInfo.textContent = startItem + '-' + endItem;
        }
        if (usersTotalItems) {
            usersTotalItems.textContent = String(totalItems);
        }
        if (usersPrevPage) {
            usersPrevPage.disabled = currentPage <= 1 || totalItems === 0;
        }
        if (usersNextPage) {
            usersNextPage.disabled = totalPages <= 0 || currentPage >= totalPages;
        }
        updateUsersPageNumbers(totalPages);
    }

    usersPrevPage?.addEventListener('click', function () {
        if (currentPage > 1) {
            currentPage--;
            renderUsersPagination();
        }
    });
    usersNextPage?.addEventListener('click', function () {
        var totalPages = Math.ceil(filteredRows.length / itemsPerPage);
        if (currentPage < totalPages) {
            currentPage++;
            renderUsersPagination();
        }
    });

    input.addEventListener('input', function () {
        var q = (input.value || '').toLowerCase().trim();
        filteredRows = usersRows.filter(function (row) {
            var h = row.getAttribute('data-search') || '';
            return (q === '' || h.indexOf(q) !== -1);
        });
        currentPage = 1;
        renderUsersPagination();
    });
    renderUsersPagination();

    function showToast(message, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(message, type);
        }
    }

    var statusUrl       = <?php echo json_encode(APP_URL . '/network/api/users/update-status.php', JSON_UNESCAPED_SLASHES); ?>;
    var resetUrl        = <?php echo json_encode(APP_URL . '/network/api/users/reset-password.php', JSON_UNESCAPED_SLASHES); ?>;
    var inviteUrl       = <?php echo json_encode(APP_URL . '/network/api/users/invite.php', JSON_UNESCAPED_SLASHES); ?>;
    var checkEmailUrl   = <?php echo json_encode(APP_URL . '/network/api/users/check-email.php', JSON_UNESCAPED_SLASHES); ?>;
    var unblockIpUrl    = <?php echo json_encode(APP_URL . '/network/api/users/unblock-ip.php', JSON_UNESCAPED_SLASHES); ?>;
    var clearFailsUrl   = <?php echo json_encode(APP_URL . '/network/api/users/clear-login-attempts.php', JSON_UNESCAPED_SLASHES); ?>;

    var addUserModal = document.getElementById('addUserModal');
    var addUserOverlay = document.getElementById('addUserOverlay');
    var addUserPanel = document.getElementById('addUserPanel');
    var addUserForm = document.getElementById('addUserForm');
    var addUserEmailInput = document.getElementById('addUserEmail');
    var addUserEmailCheck = document.getElementById('addUserEmailCheck');
    var openAddUserModalBtn = document.getElementById('openAddUserModalBtn');
    var addUserCancelBtn = document.getElementById('addUserCancelBtn');
    var addUserEmailExists = false;
    var addUserEmailCheckTimer = null;

    function openAddUserModal() {
        if (!addUserModal || !addUserOverlay || !addUserPanel) return;
        addUserModal.classList.remove('modal-hidden');
        addUserOverlay.classList.remove('closing');
        addUserPanel.classList.remove('closing');
        addUserOverlay.classList.add('modal-overlay');
        addUserPanel.classList.add('modal-panel');
        document.getElementById('addUserEmail')?.focus();
    }
    function closeAddUserModal() {
        if (!addUserModal || !addUserOverlay || !addUserPanel) return;
        addUserOverlay.classList.add('closing');
        addUserPanel.classList.add('closing');
        setTimeout(function () {
            addUserModal.classList.add('modal-hidden');
            addUserOverlay.classList.remove('closing', 'modal-overlay');
            addUserPanel.classList.remove('closing', 'modal-panel');
        }, 300);
    }
    openAddUserModalBtn?.addEventListener('click', openAddUserModal);
    addUserCancelBtn?.addEventListener('click', closeAddUserModal);
    addUserOverlay?.addEventListener('click', closeAddUserModal);

    function setEmailCheckMessage(message, type) {
        if (!addUserEmailCheck) return;
        addUserEmailCheck.textContent = message;
        addUserEmailCheck.className = 'text-xs -mt-2 mb-3';
        if (type === 'success') {
            addUserEmailCheck.classList.add('text-emerald-400');
        } else if (type === 'error') {
            addUserEmailCheck.classList.add('text-red-400');
        } else {
            addUserEmailCheck.classList.add('text-zinc-500');
        }
    }

    async function checkAddUserEmailAvailability() {
        var email = (addUserEmailInput && addUserEmailInput.value) ? addUserEmailInput.value.trim() : '';
        addUserEmailExists = false;
        if (!email) {
            setEmailCheckMessage('Enter email to check availability.', 'info');
            return;
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            setEmailCheckMessage('Please enter a valid email format.', 'error');
            return;
        }
        setEmailCheckMessage('Checking email...', 'info');
        try {
            var url = checkEmailUrl + '?email=' + encodeURIComponent(email);
            var res = await fetch(url, { method: 'GET', credentials: 'same-origin' });
            var data = await res.json().catch(function () { return {}; });
            if (!res.ok || data.status !== 'success') {
                setEmailCheckMessage('Could not verify email right now.', 'error');
                return;
            }
            addUserEmailExists = !!data.exists;
            if (addUserEmailExists) {
                setEmailCheckMessage('Email already registered.', 'error');
            } else {
                setEmailCheckMessage('Email is available.', 'success');
            }
        } catch (err) {
            setEmailCheckMessage('Could not verify email right now.', 'error');
        }
    }

    addUserEmailInput?.addEventListener('input', function () {
        if (addUserEmailCheckTimer) clearTimeout(addUserEmailCheckTimer);
        addUserEmailCheckTimer = setTimeout(checkAddUserEmailAvailability, 350);
    });
    addUserEmailInput?.addEventListener('blur', function () {
        checkAddUserEmailAvailability();
    });

    addUserForm?.addEventListener('submit', async function (e) {
        e.preventDefault();
        var submitBtn = document.getElementById('addUserSubmitBtn');
        var prev = submitBtn ? submitBtn.textContent : 'Add user';
        if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.textContent = 'Adding...';
        }
        try {
            await checkAddUserEmailAvailability();
            if (addUserEmailExists) {
                showToast('Email already registered. Please use another email.', 'error');
                return;
            }
            var res = await fetch(inviteUrl, {
                method: 'POST',
                body: new FormData(addUserForm),
                credentials: 'same-origin'
            });
            var data = await res.json().catch(function () { return {}; });
            if (res.ok && data.status === 'success') {
                showToast(data.message || 'User added successfully.', 'success');
                closeAddUserModal();
                window.location.reload();
            } else {
                showToast(data.message || 'Could not add user.', 'error');
            }
        } catch (err) {
            showToast('Network error. Try again.', 'error');
        } finally {
            if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.textContent = prev;
            }
        }
    });

    body.addEventListener('click', async function (e) {
        var btn = e.target.closest('.user-action-btn');
        if (!btn || btn.disabled) return;
        var action = btn.getAttribute('data-action');
        var userId = btn.getAttribute('data-user-id');
        if (!userId) return;

        btn.disabled = true;
        var prev = btn.textContent;

        try {
            if (action === 'block') {
                var okBlock = await window.showConfirmDialog({
                    title: 'Block user?',
                    message: 'They will be signed out and unable to log in until unblocked.',
                    confirmLabel: 'Block',
                    cancelLabel: 'Cancel'
                });
                if (!okBlock) {
                    btn.disabled = false;
                    return;
                }
                var fd1 = new FormData();
                fd1.append('user_id', userId);
                fd1.append('status', 'blocked');
                var res1 = await fetch(statusUrl, { method: 'POST', body: fd1, credentials: 'same-origin' });
                var data1 = await res1.json().catch(function () { return {}; });
                if (res1.ok && data1.status === 'success') {
                    showToast(data1.message || 'User blocked.', 'success');
                    window.location.reload();
                } else {
                    showToast(data1.message || 'Could not block user.', 'error');
                }
            } else if (action === 'unblock') {
                var fd2 = new FormData();
                fd2.append('user_id', userId);
                fd2.append('status', 'active');
                var res2 = await fetch(statusUrl, { method: 'POST', body: fd2, credentials: 'same-origin' });
                var data2 = await res2.json().catch(function () { return {}; });
                if (res2.ok && data2.status === 'success') {
                    showToast(data2.message || 'User unblocked.', 'success');
                    window.location.reload();
                } else {
                    showToast(data2.message || 'Could not unblock user.', 'error');
                }
            } else if (action === 'reset') {
                var okReset = await window.showConfirmDialog({
                    title: 'Reset password?',
                    message: 'They will be signed out immediately and must sign in with the new temporary password, then change it under Profile.',
                    confirmLabel: 'Reset password',
                    cancelLabel: 'Cancel'
                });
                if (!okReset) {
                    btn.disabled = false;
                    return;
                }
                btn.textContent = '…';
                var fd3 = new FormData();
                fd3.append('user_id', userId);
                var res3 = await fetch(resetUrl, { method: 'POST', body: fd3, credentials: 'same-origin' });
                var data3 = await res3.json().catch(function () { return {}; });
                if (res3.ok && data3.status === 'success' && data3.temporary_password) {
                    var uname = btn.getAttribute('data-username') || 'user';
                    var pw = data3.temporary_password;
                    try {
                        await navigator.clipboard.writeText(pw);
                        showToast('Temporary password copied to clipboard.', 'success');
                    } catch (err) {
                        showToast('Use Copy in the dialog if needed.', 'info');
                    }
                    if (typeof window.showTemporaryPasswordModal === 'function') {
                        await window.showTemporaryPasswordModal(uname, pw, { userId: parseInt(userId, 10) });
                    }
                    window.location.reload();
                } else {
                    showToast(data3.message || 'Could not reset password.', 'error');
                }
            } else if (action === 'unblock-ip') {
                var okIp = await window.showConfirmDialog({
                    title: 'Unblock IP?',
                    message: 'This will remove the active IP block for this user\'s known login address(es), allowing them to attempt sign-in again.',
                    confirmLabel: 'Unblock IP',
                    cancelLabel: 'Cancel'
                });
                if (!okIp) { btn.disabled = false; return; }
                btn.textContent = '…';
                var fdIp = new FormData();
                fdIp.append('user_id', userId);
                var resIp = await fetch(unblockIpUrl, { method: 'POST', body: fdIp, credentials: 'same-origin' });
                var dataIp = await resIp.json().catch(function () { return {}; });
                if (resIp.ok && dataIp.status === 'success') {
                    showToast(dataIp.message || 'IP unblocked.', 'success');
                    window.location.reload();
                } else {
                    showToast(dataIp.message || 'Could not unblock IP.', 'error');
                }
            } else if (action === 'clear-fails') {
                var okFails = await window.showConfirmDialog({
                    title: 'Clear login lock?',
                    message: 'This resets the failed-login counter for this user so they can attempt to sign in again immediately.',
                    confirmLabel: 'Clear lock',
                    cancelLabel: 'Cancel'
                });
                if (!okFails) { btn.disabled = false; return; }
                btn.textContent = '…';
                var fdFails = new FormData();
                fdFails.append('user_id', userId);
                var resFails = await fetch(clearFailsUrl, { method: 'POST', body: fdFails, credentials: 'same-origin' });
                var dataFails = await resFails.json().catch(function () { return {}; });
                if (resFails.ok && dataFails.status === 'success') {
                    showToast(dataFails.message || 'Login lock cleared.', 'success');
                    window.location.reload();
                } else {
                    showToast(dataFails.message || 'Could not clear login lock.', 'error');
                }
            }
        } catch (err) {
            showToast('Network error. Try again.', 'error');
        } finally {
            btn.disabled = false;
            btn.textContent = prev;
        }
    });
})();
</script>

<style>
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

    #mainContent .dashboard-glass-panel {
        background: linear-gradient(165deg, rgba(255, 255, 255, 0.03) 0%, rgba(12, 10, 24, 0.18) 55%, rgba(6, 4, 14, 0.28) 100%);
        backdrop-filter: blur(16px) saturate(1.15);
        -webkit-backdrop-filter: blur(16px) saturate(1.15);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow: 0 16px 48px rgba(0, 0, 0, 0.25), inset 0 1px 0 rgba(255, 255, 255, 0.03);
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
    #mainContent .dashboard-search-input {
        background: rgba(255, 255, 255, 0.05);
        color: #f4f4f5;
    }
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
</style>

<?php include __DIR__ . '/../footer/footer.php'; ?>
