<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

$db = Database::getInstance()->getConnection();
$userId = (int) $_SESSION['user_id'];
$user = null;

try {
    $stmt = $db->prepare(
        'SELECT u.user_id, u.username, u.email, u.phone_number, u.profile_pic, u.status, u.created_at, u.role_id, r.role_name
         FROM users u
         LEFT JOIN roles r ON r.role_id = u.role_id
         WHERE u.user_id = :user_id
         LIMIT 1'
    );
    $stmt->execute([':user_id' => $userId]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    $user = null;
}

if (!$user) {
    $user = [
        'user_id' => $userId,
        'username' => (string) ($_SESSION['username'] ?? ''),
        'email' => (string) ($_SESSION['email'] ?? ''),
        'phone_number' => '',
        'profile_pic' => '',
        'status' => 'active',
        'created_at' => date('Y-m-d H:i:s'),
        'role_id' => (int) ($_SESSION['role_id'] ?? 0),
        'role_name' => (string) ($_SESSION['role'] ?? 'staff'),
    ];
}

// UI-only demo stats requested by user (dummy data)
$dummyPasswordChangeCount = 5;
$dummyLastPasswordChange = '2 months ago';

$memojiDir = APP_ROOT . '/assets/memoji';
$memojiFiles = [];
if (is_dir($memojiDir)) {
    $memojiCandidates = scandir($memojiDir);
    if (is_array($memojiCandidates)) {
        foreach ($memojiCandidates as $file) {
            if ($file === '.' || $file === '..') {
                continue;
            }
            if (preg_match('/\.(png|jpg|jpeg|webp|svg)$/i', $file)) {
                $memojiFiles[] = $file;
            }
        }
    }
}
sort($memojiFiles);

$selectedMemoji = basename((string) ($user['profile_pic'] ?? ''));
if (($selectedMemoji === '' || !in_array($selectedMemoji, $memojiFiles, true)) && $memojiFiles !== []) {
    $selectedMemoji = $memojiFiles[0];
}
$selectedMemojiUrl = ($selectedMemoji !== '' && is_file($memojiDir . '/' . $selectedMemoji))
    ? rtrim(APP_URL, '/') . '/assets/memoji/' . rawurlencode($selectedMemoji)
    : '';
$uploadedProfilePath = APP_ROOT . '/assets/uploads/storage/profile-user/' . basename((string) ($user['profile_pic'] ?? ''));
$uploadedProfileUrl = rtrim(APP_URL, '/') . '/assets/uploads/storage/profile-user/' . rawurlencode(basename((string) ($user['profile_pic'] ?? '')));
$activeProfileUrl = '';
if ($selectedMemojiUrl !== '') {
    $activeProfileUrl = $selectedMemojiUrl;
} elseif (is_file($uploadedProfilePath)) {
    $activeProfileUrl = $uploadedProfileUrl;
}

$currentClientIp = getClientIpAddress();

$loginIpHistory = [];
try {
    $stmtIp = $db->prepare(
        'SELECT ip_address, status, created_at
         FROM login_attempts
         WHERE user_id = :user_id
         ORDER BY created_at DESC
         LIMIT 15'
    );
    $stmtIp->execute([':user_id' => $userId]);
    $loginIpHistory = $stmtIp->fetchAll(PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    $loginIpHistory = [];
}

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <div class="mb-6">
            <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">My Profile</h1>
            <p class="text-gray-600 dark:text-gray-400">Manage your account information and settings</p>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div class="lg:col-span-2 space-y-6">
                <section class="profile-glass-card rounded-xl p-6">
                    <div class="flex flex-col sm:flex-row items-center sm:items-start gap-6">
                        <div class="relative">
                            <div class="w-28 h-28 rounded-full bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-3xl font-bold text-white shadow-lg overflow-hidden">
                                <img id="profileMemojiPreview" src="<?php echo htmlspecialchars($activeProfileUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="Profile picture" class="w-full h-full object-cover <?php echo $activeProfileUrl === '' ? 'hidden' : ''; ?>">
                                <span id="profileMemojiFallback" class="<?php echo $activeProfileUrl !== '' ? 'hidden' : ''; ?>"><?php echo strtoupper(substr((string) ($user['username'] ?? 'U'), 0, 1)); ?></span>
                            </div>
                            <button type="button" id="openProfilePictureModalBtn" class="absolute bottom-0 right-0 p-2 bg-[#000080] dark:bg-blue-500 text-white rounded-full shadow-md hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors border-2 border-white dark:border-gray-800" aria-label="Update profile picture">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 9a2 2 0 012-2h.93a2 2 0 001.664-.89l.812-1.22A2 2 0 0110.07 4h3.86a2 2 0 011.664.89l.812 1.22A2 2 0 0018.07 7H19a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2V9z"></path>
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 13a3 3 0 11-6 0 3 3 0 016 0z"></path>
                                </svg>
                            </button>
                        </div>
                        <div class="flex-1 text-center sm:text-left">
                            <h2 class="text-2xl font-bold text-gray-900 dark:text-gray-100 mb-1">
                                <?php echo htmlspecialchars((string) ($user['username'] ?? 'User'), ENT_QUOTES, 'UTF-8'); ?>
                            </h2>
                            <p class="text-gray-600 dark:text-gray-400 mb-2">
                                <?php echo htmlspecialchars((string) ($user['email'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>
                            </p>
                            <div class="flex flex-wrap items-center gap-2 justify-center sm:justify-start">
                                <?php
                                $roleLabel = (string) ($user['role_name'] ?? '');
                                if ($roleLabel === '') {
                                    $roleLabel = ((int) ($user['role_id'] ?? 0) === 1) ? 'Admin' : 'Staff';
                                }
                                $statusLabel = strtolower((string) ($user['status'] ?? 'active'));
                                ?>
                                <span class="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium <?php echo strtolower($roleLabel) === 'admin' ? 'bg-red-100 dark:bg-red-900 text-red-700 dark:text-red-300' : 'bg-blue-100 dark:bg-blue-900 text-blue-700 dark:text-blue-300'; ?>">
                                    <?php echo htmlspecialchars(ucfirst($roleLabel), ENT_QUOTES, 'UTF-8'); ?>
                                </span>
                                <span class="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium <?php echo $statusLabel === 'active' ? 'bg-green-100 dark:bg-green-900 text-green-700 dark:text-green-300' : 'bg-amber-100 dark:bg-amber-900 text-amber-700 dark:text-amber-300'; ?>">
                                    <?php echo htmlspecialchars(ucfirst($statusLabel), ENT_QUOTES, 'UTF-8'); ?>
                                </span>
                                <span class="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-zinc-100 dark:bg-zinc-700 text-zinc-700 dark:text-zinc-300">
                                    Joined <?php echo htmlspecialchars(date('M Y', strtotime((string) ($user['created_at'] ?? date('Y-m-d H:i:s')))), ENT_QUOTES, 'UTF-8'); ?>
                                </span>
                            </div>
                        </div>
                    </div>
                </section>

                <section class="profile-glass-card rounded-xl p-6">
                    <div class="mb-6">
                        <h3 class="text-lg font-semibold text-gray-900 dark:text-gray-100">Profile Information</h3>
                        <p class="text-sm text-gray-500 dark:text-gray-400 mt-1">Update your personal information</p>
                    </div>

                    <form id="profileForm" class="space-y-6">
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                            <div>
                                <label for="username" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Username</label>
                                <input type="text" id="username" value="<?php echo htmlspecialchars((string) ($user['username'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>" disabled
                                    class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-gray-50 dark:bg-gray-700 text-gray-500 dark:text-gray-400 cursor-not-allowed">
                                <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">Username cannot be changed</p>
                            </div>

                            <div>
                                <label for="email" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Email Address</label>
                                <input type="email" id="email" name="email" required value="<?php echo htmlspecialchars((string) ($user['email'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>"
                                    class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 transition"
                                    placeholder="Enter your email">
                            </div>

                            <div>
                                <label for="fullname" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Full Name</label>
                                <input type="text" id="fullname" name="fullname"
                                    value="<?php echo htmlspecialchars((string) ($user['fullname'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>"
                                    class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 transition"
                                    placeholder="Enter your full name">
                            </div>

                            <div>
                                <label for="phone" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Phone Number</label>
                                <input type="tel" id="phone" name="phone_number"
                                    value="<?php echo htmlspecialchars((string) ($user['phone_number'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>"
                                    class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 transition"
                                    placeholder="Enter your phone number">
                            </div>

                            <div>
                                <label for="role" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Role</label>
                                <input type="text" id="role"
                                    value="<?php echo htmlspecialchars(ucfirst($roleLabel), ENT_QUOTES, 'UTF-8'); ?>"
                                    disabled
                                    class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-gray-50 dark:bg-gray-700 text-gray-500 dark:text-gray-400 cursor-not-allowed">
                            </div>
                        </div>

                        <div class="flex justify-end">
                            <button type="submit" id="saveProfileBtn" class="px-6 py-2.5 bg-[#000080] dark:bg-blue-500 text-white text-sm font-medium rounded-lg hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors">
                                Save Profile
                            </button>
                        </div>
                    </form>
                </section>
            </div>

            <aside class="space-y-6">
                <section class="profile-glass-card rounded-xl p-6">
                    <h3 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-4">Account Overview</h3>
                    <dl class="space-y-3 text-sm">

                        <div class="flex items-center justify-between">
                            <dt class="text-gray-500 dark:text-gray-400">Status</dt>
                            <dd class="text-gray-900 dark:text-gray-100 font-medium"><?php echo htmlspecialchars(ucfirst($statusLabel), ENT_QUOTES, 'UTF-8'); ?></dd>
                        </div>
                        <div class="flex items-center justify-between">
                            <dt class="text-gray-500 dark:text-gray-400">Member Since</dt>
                            <dd class="text-gray-900 dark:text-gray-100 font-medium"><?php echo htmlspecialchars(date('M d, Y', strtotime((string) ($user['created_at'] ?? date('Y-m-d H:i:s')))), ENT_QUOTES, 'UTF-8'); ?></dd>
                        </div>

                    </dl>
                </section>

                <section class="profile-glass-card rounded-xl p-6">
                    <h3 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-1">Password History</h3>
                    <p class="text-sm text-gray-500 dark:text-gray-400 mb-4">Dummy summary + recent login IP history</p>
                    <div class="grid grid-cols-2 gap-3 mb-4">
                        <div class="rounded-lg border border-gray-200 dark:border-gray-700 px-3 py-2">
                            <p class="text-xs text-gray-500 dark:text-gray-400">Changed</p>
                            <p class="text-lg font-semibold text-gray-900 dark:text-gray-100"><?php echo (int) $dummyPasswordChangeCount; ?> times</p>
                        </div>
                        <div class="rounded-lg border border-gray-200 dark:border-gray-700 px-3 py-2">
                            <p class="text-xs text-gray-500 dark:text-gray-400">Last Change</p>
                            <p class="text-lg font-semibold text-gray-900 dark:text-gray-100"><?php echo htmlspecialchars($dummyLastPasswordChange, ENT_QUOTES, 'UTF-8'); ?></p>
                        </div>
                    </div>

                    <h4 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-2">Login IP History</h4>
                    <p class="text-xs text-gray-500 dark:text-gray-400 mb-3">
                        Your current IP:
                        <span class="font-mono text-gray-800 dark:text-gray-200 break-all"><?php echo htmlspecialchars(formatClientIpDisplay($currentClientIp), ENT_QUOTES, 'UTF-8'); ?></span>
                    </p>
                    <?php if ($loginIpHistory === []): ?>
                        <p class="text-sm text-gray-500 dark:text-gray-400">No login history available.</p>
                    <?php else: ?>
                        <div class="max-h-64 overflow-y-auto overflow-x-auto rounded-lg border border-gray-200 dark:border-gray-700">
                            <table class="w-full min-w-[320px] text-sm">
                                <thead class="bg-gray-50 dark:bg-gray-700/60">
                                    <tr>
                                        <th class="px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-300 uppercase">IP</th>
                                        <th class="px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-300 uppercase">Status</th>
                                        <th class="px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-300 uppercase">Time</th>
                                    </tr>
                                </thead>
                                <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                    <?php foreach ($loginIpHistory as $item): ?>
                                        <?php $s = strtolower((string) ($item['status'] ?? '')); ?>
                                        <tr>
                                            <td class="px-3 py-2 font-mono text-xs text-gray-900 dark:text-gray-100 break-all whitespace-normal"><?php echo htmlspecialchars(formatClientIpDisplay((string) ($item['ip_address'] ?? '')), ENT_QUOTES, 'UTF-8'); ?></td>
                                            <td class="px-3 py-2 whitespace-nowrap">
                                                <span class="inline-flex px-2 py-0.5 rounded-full text-xs font-medium <?php echo $s === 'success' ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : 'bg-red-500/15 text-red-700 dark:text-red-300'; ?>">
                                                    <?php echo htmlspecialchars($s !== '' ? ucfirst($s) : 'Unknown', ENT_QUOTES, 'UTF-8'); ?>
                                                </span>
                                            </td>
                                            <td class="px-3 py-2 text-gray-600 dark:text-gray-300 whitespace-nowrap text-xs"><?php echo formatAppDateTime($item['created_at'] ?? null); ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </section>
            </aside>
        </div>
    </div>
</main>

<div id="profilePictureModal" class="modal-hidden fixed inset-0 overflow-y-auto" aria-labelledby="profile-picture-modal-title" role="dialog" aria-modal="true" style="z-index: 1000;">
    <div class="flex min-h-full items-center justify-center p-4">
        <div id="profilePictureModalOverlay" class="modal-overlay fixed inset-0 bg-black/20 dark:bg-black/40 backdrop-blur-sm" aria-hidden="true" style="z-index: 999;"></div>
        <div id="profilePictureModalPanel" class="modal-panel relative w-full max-w-xl bg-white dark:bg-gray-800 rounded-2xl shadow-2xl border border-gray-100 dark:border-gray-700 overflow-hidden flex flex-col" style="z-index: 1000;">
            <div class="px-6 py-4 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
                <h3 class="text-xl font-semibold text-gray-900 dark:text-gray-100" id="profile-picture-modal-title">Update Profile Picture</h3>
                <button type="button" id="closeProfilePictureModalBtn" class="text-gray-400 hover:text-gray-500 dark:hover:text-gray-300 transition-colors">
                    <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path>
                    </svg>
                </button>
            </div>
            <div class="p-6">
                <div class="grid grid-cols-2 gap-3 mb-5">
                    <button type="button" id="profilePicTabUpload" class="profile-pic-tab px-3 py-2 rounded-lg text-sm font-medium bg-[#000080] dark:bg-blue-500 text-white">Upload image</button>
                    <button type="button" id="profilePicTabMemoji" class="profile-pic-tab px-3 py-2 rounded-lg text-sm font-medium bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300">Select memoji</button>
                </div>

                <div id="profilePicUploadPane">
                    <label for="profile_pic_input" class="flex flex-col items-center justify-center w-full h-36 border-2 border-dashed border-gray-300 dark:border-gray-600 rounded-xl bg-gray-50 dark:bg-gray-800/50 hover:border-blue-500 dark:hover:border-blue-400 hover:bg-gray-100 dark:hover:bg-gray-800 transition-all duration-200 cursor-pointer group">
                        <div class="flex flex-col items-center justify-center pt-5 pb-6">
                            <svg class="w-10 h-10 mb-3 text-gray-400 dark:text-gray-500 group-hover:text-blue-500 dark:group-hover:text-blue-400 transition-colors" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12"></path>
                            </svg>
                            <p class="mb-2 text-sm text-gray-500 dark:text-gray-400"><span class="font-semibold text-blue-600 dark:text-blue-400">Click to upload</span></p>
                            <p class="text-xs text-gray-500 dark:text-gray-400">JPG, PNG, WEBP, GIF (MAX 5MB)</p>
                        </div>
                        <input type="file" id="profile_pic_input" accept="image/*" class="hidden">
                    </label>
                    <p id="selectedUploadFileName" class="mt-2 text-xs text-gray-500 dark:text-gray-400"></p>
                </div>

                <div id="profilePicMemojiPane" class="hidden">
                    <?php if ($memojiFiles === []): ?>
                        <p class="text-sm text-amber-500">No memoji images found in `assets/memoji`.</p>
                    <?php else: ?>
                        <input type="hidden" id="modalMemojiFile" value="<?php echo htmlspecialchars($selectedMemoji, ENT_QUOTES, 'UTF-8'); ?>">
                        <div class="grid grid-cols-6 sm:grid-cols-8 gap-2 max-h-56 overflow-y-auto pr-1">
                            <?php foreach ($memojiFiles as $mf): ?>
                                <?php $memojiUrl = rtrim(APP_URL, '/') . '/assets/memoji/' . rawurlencode($mf); ?>
                                <button type="button"
                                    class="modal-memoji-option relative w-12 h-12 rounded-full overflow-hidden border border-gray-300 dark:border-gray-600 hover:border-blue-400 transition <?php echo $selectedMemoji === $mf ? 'ring-2 ring-blue-500' : ''; ?>"
                                    data-memoji-file="<?php echo htmlspecialchars($mf, ENT_QUOTES, 'UTF-8'); ?>"
                                    data-memoji-url="<?php echo htmlspecialchars($memojiUrl, ENT_QUOTES, 'UTF-8'); ?>">
                                    <img src="<?php echo htmlspecialchars($memojiUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="" class="w-full h-full object-cover">
                                </button>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
            <div class="px-6 py-4 border-t border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800">
                <div class="flex items-center justify-end gap-3">
                    <button type="button" id="cancelProfilePictureModalBtn" class="px-6 py-2.5 text-sm font-medium text-gray-700 dark:text-gray-300 bg-gray-100 dark:bg-gray-700 hover:bg-gray-200 dark:hover:bg-gray-600 rounded-lg transition-colors">Cancel</button>
                    <button type="button" id="saveProfilePictureBtn" class="px-6 py-2.5 text-sm font-medium text-white bg-[#000080] dark:bg-blue-500 hover:bg-[#0000a0] dark:hover:bg-blue-600 rounded-lg transition-colors shadow-sm hover:shadow-md">Save Picture</button>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
    function showToast(message, type = "info") {
        if (typeof window.showToast === "function") {
            window.showToast(message, type);
            return;
        }
        alert(message);
    }

    (function profilePictureModalInit() {
        const modal = document.getElementById("profilePictureModal");
        const overlay = document.getElementById("profilePictureModalOverlay");
        const panel = document.getElementById("profilePictureModalPanel");
        const openBtn = document.getElementById("openProfilePictureModalBtn");
        const closeBtn = document.getElementById("closeProfilePictureModalBtn");
        const cancelBtn = document.getElementById("cancelProfilePictureModalBtn");
        const saveBtn = document.getElementById("saveProfilePictureBtn");
        const tabUpload = document.getElementById("profilePicTabUpload");
        const tabMemoji = document.getElementById("profilePicTabMemoji");
        const paneUpload = document.getElementById("profilePicUploadPane");
        const paneMemoji = document.getElementById("profilePicMemojiPane");
        const uploadInput = document.getElementById("profile_pic_input");
        const uploadLabel = document.getElementById("selectedUploadFileName");
        const memojiOptions = document.querySelectorAll(".modal-memoji-option");
        const modalMemojiFile = document.getElementById("modalMemojiFile");
        const avatarImg = document.getElementById("profileMemojiPreview");
        const avatarFallback = document.getElementById("profileMemojiFallback");

        if (!modal || !openBtn || !saveBtn) return;

        let mode = "upload";
        let selectedUploadFile = null;
        let selectedMemojiFile = modalMemojiFile ? modalMemojiFile.value : "";
        let selectedMemojiUrl = "";

        function activateTab(nextMode) {
            mode = nextMode;
            const uploadMode = mode === "upload";
            paneUpload?.classList.toggle("hidden", !uploadMode);
            paneMemoji?.classList.toggle("hidden", uploadMode);
            tabUpload?.classList.toggle("bg-[#000080]", uploadMode);
            tabUpload?.classList.toggle("dark:bg-blue-500", uploadMode);
            tabUpload?.classList.toggle("text-white", uploadMode);
            tabUpload?.classList.toggle("bg-gray-100", !uploadMode);
            tabUpload?.classList.toggle("dark:bg-gray-700", !uploadMode);
            tabUpload?.classList.toggle("text-gray-700", !uploadMode);
            tabUpload?.classList.toggle("dark:text-gray-300", !uploadMode);

            tabMemoji?.classList.toggle("bg-[#000080]", !uploadMode);
            tabMemoji?.classList.toggle("dark:bg-blue-500", !uploadMode);
            tabMemoji?.classList.toggle("text-white", !uploadMode);
            tabMemoji?.classList.toggle("bg-gray-100", uploadMode);
            tabMemoji?.classList.toggle("dark:bg-gray-700", uploadMode);
            tabMemoji?.classList.toggle("text-gray-700", uploadMode);
            tabMemoji?.classList.toggle("dark:text-gray-300", uploadMode);
        }

        function openModal() {
            modal.classList.remove("modal-hidden");
            overlay?.classList.remove("closing");
            panel?.classList.remove("closing");
            overlay?.classList.add("modal-overlay");
            panel?.classList.add("modal-panel");
        }

        function closeModal() {
            overlay?.classList.add("closing");
            panel?.classList.add("closing");
            setTimeout(() => {
                modal.classList.add("modal-hidden");
                overlay?.classList.remove("closing", "modal-overlay");
                panel?.classList.remove("closing", "modal-panel");
            }, 250);
        }

        openBtn.addEventListener("click", openModal);
        closeBtn?.addEventListener("click", closeModal);
        cancelBtn?.addEventListener("click", closeModal);
        overlay?.addEventListener("click", closeModal);
        tabUpload?.addEventListener("click", () => activateTab("upload"));
        tabMemoji?.addEventListener("click", () => activateTab("memoji"));

        uploadInput?.addEventListener("change", () => {
            const file = uploadInput.files && uploadInput.files[0] ? uploadInput.files[0] : null;
            if (!file) {
                selectedUploadFile = null;
                if (uploadLabel) uploadLabel.textContent = "";
                return;
            }
            if (!file.type.match(/^image\//)) {
                showToast("Please choose an image file.", "error");
                uploadInput.value = "";
                selectedUploadFile = null;
                if (uploadLabel) uploadLabel.textContent = "";
                return;
            }
            if (file.size > (5 * 1024 * 1024)) {
                showToast("Image size must be less than 5MB.", "error");
                uploadInput.value = "";
                selectedUploadFile = null;
                if (uploadLabel) uploadLabel.textContent = "";
                return;
            }
            selectedUploadFile = file;
            if (uploadLabel) uploadLabel.textContent = "Selected: " + file.name;
        });

        memojiOptions.forEach((btn) => {
            btn.addEventListener("click", function () {
                selectedMemojiFile = this.getAttribute("data-memoji-file") || "";
                selectedMemojiUrl = this.getAttribute("data-memoji-url") || "";
                modalMemojiFile && (modalMemojiFile.value = selectedMemojiFile);
                memojiOptions.forEach((x) => x.classList.remove("ring-2", "ring-blue-500"));
                this.classList.add("ring-2", "ring-blue-500");
            });
        });

        saveBtn.addEventListener("click", async () => {
            const originalText = saveBtn.textContent;
            saveBtn.disabled = true;
            saveBtn.textContent = "Saving...";
            try {
                const fd = new FormData();
                if (mode === "upload" && selectedUploadFile) {
                    fd.append("profile_pic", selectedUploadFile);
                } else if (mode === "memoji" && selectedMemojiFile) {
                    fd.append("memoji_file", selectedMemojiFile);
                } else {
                    showToast("Choose an image upload or memoji first.", "error");
                    return;
                }

                const response = await fetch('<?php echo APP_URL; ?>/network/api/profile/update-picture.php', {
                    method: "POST",
                    body: fd
                });
                const data = await response.json().catch(() => ({}));
                if (response.ok && data.status === "success") {
                    const newUrl = (data.profile_pic_url || selectedMemojiUrl || "");
                    if (avatarImg && newUrl) {
                        avatarImg.src = newUrl + (newUrl.includes("?") ? "&" : "?") + "t=" + Date.now();
                        avatarImg.classList.remove("hidden");
                        avatarFallback?.classList.add("hidden");
                    }
                    showToast(data.message || "Profile picture updated successfully.", "success");
                    if (typeof window.refreshUserProfilePictures === "function") {
                        window.refreshUserProfilePictures();
                    }
                    closeModal();
                } else {
                    showToast(data.message || "Failed to update profile picture.", "error");
                }
            } catch (err) {
                showToast("Could not update profile picture.", "error");
            } finally {
                saveBtn.disabled = false;
                saveBtn.textContent = originalText;
            }
        });

        activateTab("upload");
    })();

    document.getElementById("profileForm").addEventListener("submit", async (event) => {
        event.preventDefault();
        const submitBtn = document.getElementById("saveProfileBtn");
        const originalText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = "Saving...";

        try {
            const response = await fetch('<?php echo APP_URL; ?>/network/api/profile/update.php', {
                method: "POST",
                body: new FormData(event.target),
            });
            const data = await response.json();
            showToast(data.message || "Profile update finished", data.status === "success" ? "success" : "error");
            if (data.status === "success" && typeof window.refreshUserProfilePictures === "function") {
                window.refreshUserProfilePictures();
            }
        } catch (error) {
            showToast("Unable to update profile", "error");
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = originalText;
        }
    });

</script>

<style>
    /* Match dashboard glass card design */
    #mainContent .profile-glass-card {
        background: linear-gradient(
            165deg,
            rgba(255, 255, 255, 0.035) 0%,
            rgba(255, 255, 255, 0.005) 100%
        );
        backdrop-filter: blur(14px) saturate(1.2);
        -webkit-backdrop-filter: blur(14px) saturate(1.2);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow:
            0 12px 40px rgba(0, 0, 0, 0.2),
            inset 0 1px 0 rgba(255, 255, 255, 0.03);
    }
    #mainContent .profile-glass-card input,
    #mainContent .profile-glass-card table,
    #mainContent .profile-glass-card .border-gray-200 {
        border-color: rgba(255, 255, 255, 0.14) !important;
    }
    #mainContent .profile-glass-card .bg-gray-50 {
        background-color: rgba(255, 255, 255, 0.03) !important;
    }
    body.dark-mode #mainContent .profile-glass-card .bg-gray-50,
    body.dark-mode #mainContent .profile-glass-card .dark\:bg-gray-700,
    body.dark-mode #mainContent .profile-glass-card .dark\:bg-gray-800 {
        background-color: rgba(255, 255, 255, 0.03) !important;
    }

    .modal-hidden {
        display: none !important;
    }
    @keyframes modalFadeIn {
        from { opacity: 0; }
        to { opacity: 1; }
    }
    @keyframes modalFadeOut {
        from { opacity: 1; }
        to { opacity: 0; }
    }
    @keyframes modalSlideIn {
        from { opacity: 0; transform: scale(0.96) translateY(-6px); }
        to { opacity: 1; transform: scale(1) translateY(0); }
    }
    @keyframes modalSlideOut {
        from { opacity: 1; transform: scale(1) translateY(0); }
        to { opacity: 0; transform: scale(0.96) translateY(-6px); }
    }
    .modal-overlay { animation: modalFadeIn 0.2s ease-out; }
    .modal-overlay.closing { animation: modalFadeOut 0.2s ease-in; }
    .modal-panel { animation: modalSlideIn 0.25s ease-out; }
    .modal-panel.closing { animation: modalSlideOut 0.22s ease-in; }
</style>

<?php include __DIR__ . '/../footer/footer.php'; ?>

