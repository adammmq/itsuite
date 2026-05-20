<?php
/**
 * Sidebar Component
 * 
 * Sidebar navigation template with Tailwind CSS.
 */

// Fetch company settings - always fetch fresh data for sidebar
require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/password_reset_requests_table.php';

$passwordResetRequestCount = 0;
try {
    $db = Database::getInstance()->getConnection();
    if (function_exists('isCurrentUserAdmin') && isCurrentUserAdmin()) {
        try {
            ensurePasswordResetRequestsTable($db);
            $passwordResetRequestCount = (int) $db->query(
                'SELECT COUNT(*) FROM password_reset_requests WHERE resolved_at IS NULL'
            )->fetchColumn();
        } catch (Throwable $e) {
            $passwordResetRequestCount = 0;
        }
    }
} catch (Throwable $e) {
    $passwordResetRequestCount = 0;
}
?>
<aside class="fixed left-0 top-0 bottom-0 h-auto w-full lg:w-64 bg-transparent flex flex-col z-40 transform -translate-x-full will-change-transform" style="padding-top: 4.5rem;" id="sidebar">
    <!-- Navigation Menu -->
    <nav class="flex-1 min-h-0 overflow-y-auto pb-2 pt-0">
        <ul class="space-y-1 px-3">
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=home" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6"/></svg>
                    <span class="font-medium">Home</span>
                </a>
            </li>
            <?php if (isCurrentUserAdmin()): ?>
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=vault-password" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
                    <span class="font-medium">Vault Password</span>
                </a>
            </li>
            <?php endif; ?>
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=file-manager" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 13h8M8 17h5"/></svg>
                    <span class="font-medium">File Manager</span>
                </a>
            </li>
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=attendance" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                    <span class="font-medium">Attendance</span>
                </a>
            </li>
            <?php if (isCurrentUserAdmin()): ?>
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=security-monitor" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                    <span class="font-medium">Security Monitor</span>
                </a>
            </li>
            <?php endif; ?>
            <?php if (isCurrentUserAdmin()): ?>
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=reporting" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z"/></svg>
                    <span class="font-medium">Reporting</span>
                </a>
            </li>
            <?php endif; ?>
            <?php if (isCurrentUserAdmin()): ?>
            <li>
                <a href="<?php echo APP_INDEX; ?>?page=users" class="nav-link flex items-center space-x-3 px-4 py-3 rounded-xl text-zinc-200">
                    <svg class="w-5 h-5 shrink-0 text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z"/></svg>
                    <span class="font-medium flex-1 min-w-0">Users</span>
                    <span id="usersNavBadge" class="shrink-0 min-w-[1.35rem] text-center text-[11px] font-bold rounded-full bg-amber-500 text-zinc-950 px-1.5 py-0.5 leading-none <?php echo $passwordResetRequestCount > 0 ? '' : 'hidden'; ?>" aria-live="polite"><?php echo (int) $passwordResetRequestCount; ?></span>
                </a>
            </li>
            <?php endif; ?>
        </ul>
    </nav>
    
    <?php if (isCurrentUserAdmin()): ?>
    <!-- Storage Indicator -->
    <div class="p-4">
        <div class="rounded-xl p-3 mb-2 border border-white/10 bg-white/[0.05] backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
            <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-medium uppercase tracking-wide text-zinc-500">Storage used</span>
                <svg class="w-4 h-4 text-zinc-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4m0 5c0 2.21-3.582 4-8 4s-8-1.79-8-4"/>
                </svg>
            </div>
            <div id="sidebarStorageSize" class="text-sm font-semibold text-zinc-100 mb-2">
                <svg class="inline-block w-3 h-3 animate-spin text-zinc-500" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
                <span class="ml-1 text-xs text-zinc-400">Loading...</span>
            </div>
            <!-- Multi-color progress bar -->
            <div class="w-full bg-white/10 rounded-full h-2 flex mb-2 relative" id="sidebarStorageBar" style="overflow: hidden;">
                <div id="sidebarStorageBarImage" class="bg-yellow-500 dark:bg-yellow-400 h-2 transition-all duration-300 relative group cursor-pointer rounded-l-full" style="width: 0%">
                    <div class="absolute bottom-full left-1/2 transform -translate-x-1/2 mb-2 px-2 py-1 bg-gray-900 dark:bg-gray-800 text-white text-xs rounded shadow-lg opacity-0 group-hover:opacity-100 pointer-events-none whitespace-nowrap transition-opacity z-50">
                        <span id="sidebarTooltipImage">Images: 0 B</span>
                        <div class="absolute top-full left-1/2 transform -translate-x-1/2 -mt-1">
                            <div class="border-4 border-transparent border-t-gray-900 dark:border-t-gray-800"></div>
                        </div>
                    </div>
                </div>
                <div id="sidebarStorageBarDocument" class="bg-blue-600 dark:bg-blue-600 h-2 transition-all duration-300 relative group cursor-pointer rounded-r-full" style="width: 0%">
                    <div class="absolute bottom-full left-1/2 transform -translate-x-1/2 mb-2 px-2 py-1 bg-gray-900 dark:bg-gray-800 text-white text-xs rounded shadow-lg opacity-0 group-hover:opacity-100 pointer-events-none whitespace-nowrap transition-opacity z-50">
                        <span id="sidebarTooltipDocument">Documents: 0 B</span>
                        <div class="absolute top-full left-1/2 transform -translate-x-1/2 -mt-1">
                            <div class="border-4 border-transparent border-t-gray-900 dark:border-t-gray-800"></div>
                        </div>
                    </div>
                </div>
            </div>
            <!-- Color Legend -->
            <div class="flex items-center gap-3 text-xs">
                <div class="flex items-center gap-1.5 group cursor-pointer relative">
                    <div class="w-2 h-2 rounded-full bg-yellow-500 dark:bg-yellow-400"></div>
                    <span class="text-zinc-400">Images</span>
                    <div class="absolute bottom-full left-0 mb-2 px-2 py-1 bg-gray-900 dark:bg-gray-800 text-white text-xs rounded shadow-lg opacity-0 group-hover:opacity-100 pointer-events-none whitespace-nowrap transition-opacity z-10">
                        <span id="sidebarLegendTooltipImage">Images: 0 B</span>
                    </div>
                </div>
                <div class="flex items-center gap-1.5 group cursor-pointer relative">
                    <div class="w-2 h-2 rounded-full bg-blue-600 dark:bg-blue-600"></div>
                    <span class="text-zinc-400">Docs</span>
                    <div class="absolute bottom-full left-0 mb-2 px-2 py-1 bg-gray-900 dark:bg-gray-800 text-white text-xs rounded shadow-lg opacity-0 group-hover:opacity-100 pointer-events-none whitespace-nowrap transition-opacity z-10">
                        <span id="sidebarLegendTooltipDocument">Documents: 0 B</span>
                    </div>
                </div>
            </div>
        </div>
    </div>
    <?php endif; ?>
    
    <!-- Account Section (Bottom) -->
    <div class="p-4" id="sidebarAccountSection">
        <!-- Account Info -->
        <div class="flex items-center space-x-3 px-3 py-2 mb-3">
            <div class="h-10 w-10 rounded-full bg-gradient-to-br from-purple-600 to-violet-700 flex items-center justify-center flex-shrink-0 relative overflow-hidden" id="sidebarUserAvatar">
                <img id="sidebarUserProfilePic" src="" alt="Profile" class="hidden absolute inset-0 w-full h-full rounded-full object-cover" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';">
                <span id="sidebarUserInitial" class="text-white text-sm font-medium z-10">
                    <?php echo isset($_SESSION['username']) ? strtoupper(substr($_SESSION['username'], 0, 1)) : 'U'; ?>
                </span>
            </div>
            <div class="flex-1 min-w-0">
                <p class="text-sm font-medium text-gray-900 truncate">
                    <?php echo isset($_SESSION['username']) ? htmlspecialchars($_SESSION['username']) : 'User'; ?>
                </p>
                <p class="text-xs text-gray-500 truncate">
                    <?php echo isset($_SESSION['email']) ? htmlspecialchars($_SESSION['email']) : 'user@example.com'; ?>
                </p>
            </div>
        </div>
        
        <!-- Logout Button -->
        <a href="#" onclick="window.showLogoutConfirmation(); return false;" class="itsuite-gradient-btn flex items-center justify-center space-x-2 w-full px-4 py-2 rounded-xl shadow-lg shadow-purple-500/25 font-medium transition-all hover:brightness-110">
            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"></path>
            </svg>
            <span>Logout</span>
        </a>
    </div>
</aside>

<style>
    /* Sidebar — black + purple */
    #sidebar {
        box-shadow: none !important;
        background: transparent !important;
        border: none !important;
        outline: none !important;
    }
    body.dark-mode #sidebar {
        background: transparent !important;
        border: none !important;
        border-right: none !important;
        box-shadow: none !important;
        outline: none !important;
    }
    body.dark-mode #sidebar .text-gray-900 {
        color: #fafafa !important;
    }
    body.dark-mode #sidebar .text-sm {
        color: #d4d4d8 !important;
    }
    body.dark-mode #sidebar .text-gray-700 {
        color: #d4d4d8 !important;
    }
    body.dark-mode #sidebar .text-gray-500 {
        color: #a1a1aa !important;
    }
    body.dark-mode #sidebar .hover\:bg-gray-50:hover {
        background-color: rgba(88, 28, 135, 0.25) !important;
    }
    /* Sidebar menu buttons: neutral by default, highlight only on hover */
    #sidebar nav .nav-link {
        position: relative;
        overflow: hidden;
        border: none !important;
        outline: none !important;
        background: transparent !important;
        box-shadow: none !important;
        backdrop-filter: none;
        -webkit-backdrop-filter: none;
        transition: background 0.22s ease, box-shadow 0.28s ease, color 0.22s ease, filter 0.22s ease;
    }
    body.dark-mode #sidebar nav .nav-link {
        color: rgba(244, 244, 245, 0.92) !important;
    }
    #sidebar nav .nav-link:hover,
    body.dark-mode #sidebar nav .nav-link:hover {
        background: linear-gradient(
            145deg,
            rgba(124, 58, 237, 0.38) 0%,
            rgba(45, 30, 72, 0.44) 50%,
            rgba(20, 16, 36, 0.5) 100%
        ) !important;
        color: #faf5ff !important;
        box-shadow:
            inset 0 1px 0 rgba(255, 255, 255, 0.08),
            0 4px 18px rgba(0, 0, 0, 0.22);
    }
    body.dark-mode #sidebar .bg-white {
        background-color: #12121a !important;
    }
    /* Active route — vivid violet → fuchsia → pink gradient (glass) */
    #sidebar nav .nav-link.bg-blue-600,
    body.dark-mode #sidebar nav .nav-link.bg-blue-600 {
        border: none !important;
        background: linear-gradient(
            115deg,
            rgba(124, 58, 237, 0.88) 0%,
            rgba(192, 38, 211, 0.78) 48%,
            rgba(219, 39, 119, 0.72) 100%
        ) !important;
        backdrop-filter: blur(18px) saturate(1.45);
        -webkit-backdrop-filter: blur(18px) saturate(1.45);
        box-shadow:
            inset 0 1px 0 rgba(255, 255, 255, 0.14),
            inset 0 0 28px rgba(250, 232, 255, 0.22),
            0 4px 20px rgba(124, 58, 237, 0.35),
            0 4px 16px rgba(0, 0, 0, 0.22);
        color: #fff !important;
    }
    body.dark-mode #sidebar nav .nav-link.bg-blue-600:hover,
    #sidebar nav .nav-link.bg-blue-600:hover {
        background: linear-gradient(
            115deg,
            rgba(139, 92, 246, 0.92) 0%,
            rgba(217, 70, 239, 0.85) 48%,
            rgba(244, 63, 94, 0.78) 100%
        ) !important;
        filter: brightness(1.04);
        color: #fff !important;
        box-shadow:
            inset 0 1px 0 rgba(255, 255, 255, 0.16),
            inset 0 0 36px rgba(253, 244, 255, 0.28),
            0 6px 24px rgba(192, 38, 211, 0.38),
            0 4px 18px rgba(0, 0, 0, 0.24);
    }
    @supports not ((-webkit-backdrop-filter: blur(1px)) or (backdrop-filter: blur(1px))) {
        #sidebar nav .nav-link {
            background: transparent !important;
        }
        #sidebar .nav-link.bg-blue-600,
        body.dark-mode #sidebar .nav-link.bg-blue-600 {
            background: linear-gradient(115deg, #7c3aed 0%, #c026d3 50%, #e11d48 100%) !important;
        }
    }
    
    /* Custom Scrollbar Styling */
    #sidebar nav::-webkit-scrollbar {
        width: 8px;
    }
    
    #sidebar nav::-webkit-scrollbar-track {
        background: #18181b;
        border-radius: 4px;
    }
    
    #sidebar nav::-webkit-scrollbar-thumb {
        background: #6d28d9;
        border-radius: 4px;
    }
    
    #sidebar nav::-webkit-scrollbar-thumb:hover {
        background: #1d4ed8;
    }
    
    /* Dark mode scrollbar */
    body.dark-mode #sidebar nav::-webkit-scrollbar-track {
        background: #374151;
    }
    
    body.dark-mode #sidebar nav::-webkit-scrollbar-thumb {
        background: #3b82f6;
    }
    
    body.dark-mode #sidebar nav::-webkit-scrollbar-thumb:hover {
        background: #2563eb;
    }
    
    /* Firefox scrollbar */
    #sidebar nav {
        scrollbar-width: thin;
        scrollbar-color: #2563eb #f3f4f6;
    }
    
    body.dark-mode #sidebar nav {
        scrollbar-color: #3b82f6 #374151;
    }
</style>

<script>
    // Load storage size for sidebar indicator
    async function loadSidebarStorageSize() {
        const storageSizeEl = document.getElementById('sidebarStorageSize');
        if (!storageSizeEl) return;
        
        const storageLimitGB = 120; // Total storage limit in GB
        const storageLimitBytes = storageLimitGB * 1024 * 1024 * 1024;
        
        try {
            const response = await fetch('<?php echo APP_URL; ?>/network/api/storage/get-storage-size.php');
            const contentType = response.headers.get('content-type') || '';
            if (!response.ok || !contentType.includes('application/json')) {
                storageSizeEl.innerHTML = '<span class="text-gray-500 text-xs">N/A</span>';
                return;
            }
            const data = await response.json();
            
            if (data.success || data.status === 'success') {
                storageSizeEl.innerHTML = `<span class="text-blue-600 dark:text-blue-400">${data.size}</span>`;
                
                // Calculate percentages for each file type
                const totalSize = data.size_bytes || 0;
                const imagePercent = totalSize > 0 ? (data.images.size_bytes / totalSize) * 100 : 0;
                const documentPercent = totalSize > 0 ? (data.documents.size_bytes / totalSize) * 100 : 0;
                
                // Update progress bar segments
                const imageBar = document.getElementById('sidebarStorageBarImage');
                const documentBar = document.getElementById('sidebarStorageBarDocument');
                
                if (imageBar) {
                    imageBar.style.width = `${imagePercent}%`;
                    const imageTooltip = document.getElementById('sidebarTooltipImage');
                    const imageLegendTooltip = document.getElementById('sidebarLegendTooltipImage');
                    if (imageTooltip) imageTooltip.textContent = `Images: ${data.images.size}`;
                    if (imageLegendTooltip) imageLegendTooltip.textContent = `Images: ${data.images.size}`;
                }
                if (documentBar) {
                    documentBar.style.width = `${documentPercent}%`;
                    const documentTooltip = document.getElementById('sidebarTooltipDocument');
                    const documentLegendTooltip = document.getElementById('sidebarLegendTooltipDocument');
                    if (documentTooltip) documentTooltip.textContent = `Documents: ${data.documents.size}`;
                    if (documentLegendTooltip) documentLegendTooltip.textContent = `Documents: ${data.documents.size}`;
                }
            } else {
                storageSizeEl.innerHTML = '<span class="text-gray-500 text-xs">N/A</span>';
            }
        } catch (error) {
            console.error('Error loading storage size:', error);
            storageSizeEl.innerHTML = '<span class="text-gray-500 text-xs">N/A</span>';
        }
    }
    
    document.addEventListener('DOMContentLoaded', function() {
        /** Cheap layout pass: kill backdrop-filter + hint will-change while rail moves */
        function markSidebarLayoutAnimating() {
            var root = document.documentElement;
            root.classList.add('sidebar-layout-animating');
            if (markSidebarLayoutAnimating._t) {
                clearTimeout(markSidebarLayoutAnimating._t);
            }
            markSidebarLayoutAnimating._t = setTimeout(function() {
                root.classList.remove('sidebar-layout-animating');
                markSidebarLayoutAnimating._t = null;
            }, 290);
        }

        const sidebar = document.getElementById('sidebar');
        const sidebarToggle = document.getElementById('sidebarToggle');
        const menuOpenIcon = document.getElementById('menuOpenIcon');
        const menuCloseIcon = document.getElementById('menuCloseIcon');
        const bodyElement = document.getElementById('bodyElement');
        const header = document.querySelector('header');
        
        const isOverlay = window.innerWidth < 1024; // mobile + ipad/tablet treated as overlay
        const sidebarAccountSection = document.getElementById('sidebarAccountSection');

        // Check if sidebar should be open by default (from localStorage)
        // On overlay widths we always start closed on every page load.
        const sidebarOpen = !isOverlay && localStorage.getItem('sidebarOpen') === 'true';
        if (isOverlay) {
            localStorage.setItem('sidebarOpen', 'false');
        }
        
        const mainHeader = document.getElementById('mainHeader');

        // Keep sidebar height aligned with header/footer shell.
        function syncSidebarOffsets() {
            if (!sidebar) return;
            const headerEl = document.getElementById('mainHeader');
            const footerEl = document.getElementById('mainFooter');
            const footerHeight = footerEl ? footerEl.offsetHeight : 0;
            sidebar.style.top = '0px';
            sidebar.style.bottom = `${footerHeight}px`;
        }

        syncSidebarOffsets();
        window.addEventListener('resize', syncSidebarOffsets);
        
        // Initialize sidebar state (#mainContent margin is CSS-driven from sidebar + media queries)
        if (sidebarOpen) {
            sidebar.classList.remove('-translate-x-full');
            sidebar.classList.add('translate-x-0');
            menuOpenIcon.classList.add('hidden');
            menuCloseIcon.classList.remove('hidden');
            if (header) {
                header.classList.add('sidebar-open');
            }
            if (mainHeader) {
                mainHeader.classList.add('sidebar-open');
            }
        } else {
            sidebar.classList.add('-translate-x-full');
            sidebar.classList.remove('translate-x-0');
            menuOpenIcon.classList.remove('hidden');
            menuCloseIcon.classList.add('hidden');
            if (header) {
                header.classList.remove('sidebar-open');
            }
            if (mainHeader) {
                mainHeader.classList.remove('sidebar-open');
            }

            if (sidebarAccountSection) {
                sidebarAccountSection.classList.remove('hidden');
            }
        }
        
        // Toggle sidebar
        if (sidebarToggle) {
            sidebarToggle.addEventListener('click', function() {
                const isOpen = !sidebar.classList.contains('-translate-x-full');
                markSidebarLayoutAnimating();

                if (isOpen) {
                    // Close sidebar
                    sidebar.classList.add('-translate-x-full');
                    sidebar.classList.remove('translate-x-0');
                    menuOpenIcon.classList.remove('hidden');
                    menuCloseIcon.classList.add('hidden');
                    if (header) {
                        header.classList.remove('sidebar-open');
                    }
                    if (mainHeader) {
                        mainHeader.classList.remove('sidebar-open');
                    }
                    localStorage.setItem('sidebarOpen', 'false');

                    if (sidebarAccountSection) {
                        sidebarAccountSection.classList.remove('hidden');
                    }
                } else {
                    // Open sidebar
                    sidebar.classList.remove('-translate-x-full');
                    sidebar.classList.add('translate-x-0');
                    menuOpenIcon.classList.add('hidden');
                    menuCloseIcon.classList.remove('hidden');
                    if (header) {
                        header.classList.add('sidebar-open');
                    }
                    if (mainHeader) {
                        mainHeader.classList.add('sidebar-open');
                    }
                    localStorage.setItem('sidebarOpen', 'true');

            // Keep account/logout visible on overlay for mobile/tablet.
                }
            });
        }
        
        // Close sidebar when clicking outside (on mobile)
        document.addEventListener('click', function(event) {
            if (window.innerWidth < 1024) {
                const isClickInside = sidebar.contains(event.target) || sidebarToggle.contains(event.target);
                if (!isClickInside && !sidebar.classList.contains('-translate-x-full')) {
                    markSidebarLayoutAnimating();
                    sidebar.classList.add('-translate-x-full');
                    sidebar.classList.remove('translate-x-0');
                    menuOpenIcon.classList.remove('hidden');
                    menuCloseIcon.classList.add('hidden');
                    if (header) {
                        header.classList.remove('sidebar-open');
                    }
                    if (mainHeader) {
                        mainHeader.classList.remove('sidebar-open');
                    }
                    localStorage.setItem('sidebarOpen', 'false');

                    if (sidebarAccountSection) {
                        sidebarAccountSection.classList.remove('hidden');
                    }
                }
            }
        });
        
        // Highlight active navigation item
        const currentPage = window.location.search.split('page=')[1] || 'home';
        const navLinks = document.querySelectorAll('.nav-link');
        
        navLinks.forEach(link => {
            const href = link.getAttribute('href');
            if (href && (href.includes('page=' + currentPage) || (currentPage === 'home' && href.includes('?page=home')))) {
                // Check if it's a submenu item (inside a nested ul)
                const isSubmenuItem = link.closest('ul li ul') !== null;
                
                if (isSubmenuItem) {
                    // Submenu items: blue-600 background with white text
                    link.classList.add('bg-blue-600', 'text-white');
                    link.classList.remove('text-gray-600', 'dark:text-gray-400', 'hover:bg-gray-50', 'dark:hover:bg-gray-700', 'hover:text-blue-600');
                } else {
                    // Main menu items: blue-600 background with white text (same as submenu)
                    link.classList.add('bg-blue-600', 'text-white');
                    link.classList.remove('text-gray-700', 'text-gray-600', 'dark:text-gray-400', 'hover:bg-gray-50', 'dark:hover:bg-gray-700', 'hover:text-blue-600');
                }
                
                // Expand product submenu if on product or category page
                if (currentPage === 'product' || currentPage === 'category' || currentPage === 'inventory') {
                    const submenu = document.getElementById('productSubmenu');
                    const icon = document.getElementById('productSubmenuIcon');
                    if (submenu && icon) {
                        submenu.classList.remove('hidden');
                        icon.classList.add('rotate-180');
                    }
                }
                
                // Expand finance submenu and relevant sub-submenus based on current page
                const financePages = ['expenses', 'expense-category', 'claims', 'claim-category', 'payroll-list', 'generate-payroll', 'payslip', 'payroll-settings', 'asset-list', 'asset-category'];
                if (financePages.includes(currentPage)) {
                    const financeSubmenu = document.getElementById('financeSubmenu');
                    const financeIcon = document.getElementById('financeSubmenuIcon');
                    if (financeSubmenu && financeIcon) {
                        financeSubmenu.classList.remove('hidden');
                        financeIcon.classList.add('rotate-180');
                    }
                    
                    // Expand expenses submenu if on expenses pages
                if (currentPage === 'expenses' || currentPage === 'expense-category') {
                        const expensesSubmenu = document.getElementById('expensesSubmenu');
                        const expensesIcon = document.getElementById('expensesSubmenuIcon');
                        if (expensesSubmenu && expensesIcon) {
                            expensesSubmenu.classList.remove('hidden');
                            expensesIcon.classList.add('rotate-180');
                        }
                    }
                    
                    // Expand claims submenu if on claims pages
                    if (currentPage === 'claims' || currentPage === 'claim-category') {
                        const claimsSubmenu = document.getElementById('claimsSubmenu');
                        const claimsIcon = document.getElementById('claimsSubmenuIcon');
                        if (claimsSubmenu && claimsIcon) {
                            claimsSubmenu.classList.remove('hidden');
                            claimsIcon.classList.add('rotate-180');
                    }
                }
                
                    // Expand payroll submenu if on payroll pages
                    if (['payroll-list', 'generate-payroll', 'payslip', 'payroll-settings'].includes(currentPage)) {
                        const payrollSubmenu = document.getElementById('payrollSubmenu');
                        const payrollIcon = document.getElementById('payrollSubmenuIcon');
                        if (payrollSubmenu && payrollIcon) {
                            payrollSubmenu.classList.remove('hidden');
                            payrollIcon.classList.add('rotate-180');
                        }
                    }
                    
                    // Expand assets submenu if on assets pages
                    if (currentPage === 'asset-list' || currentPage === 'asset-category') {
                        const assetsSubmenu = document.getElementById('assetsSubmenu');
                        const assetsIcon = document.getElementById('assetsSubmenuIcon');
                        if (assetsSubmenu && assetsIcon) {
                            assetsSubmenu.classList.remove('hidden');
                            assetsIcon.classList.add('rotate-180');
                        }
                    }
                }
                // Expand users submenu if on users page
                if (currentPage === 'users') {
                    const submenu = document.getElementById('usersSubmenu');
                    const icon = document.getElementById('usersSubmenuIcon');
                    if (submenu && icon) {
                        submenu.classList.remove('hidden');
                        icon.classList.add('rotate-180');
                    }
                }
            }
        });
        
        <?php if (isCurrentUserAdmin()): ?>
        // Load storage size indicator
        loadSidebarStorageSize();
        <?php endif; ?>
    });
    
    // Toggle Product Submenu
    window.toggleProductSubmenu = function() {
        const submenu = document.getElementById('productSubmenu');
        const icon = document.getElementById('productSubmenuIcon');
        if (submenu && icon) {
            submenu.classList.toggle('hidden');
            icon.classList.toggle('rotate-180');
        }
    };
    
    // Toggle Expenses Submenu
    window.toggleExpensesSubmenu = function() {
        const submenu = document.getElementById('expensesSubmenu');
        const icon = document.getElementById('expensesSubmenuIcon');
        if (submenu && icon) {
            submenu.classList.toggle('hidden');
            icon.classList.toggle('rotate-180');
        }
    };
    
    // Toggle Users Submenu
    window.toggleUsersSubmenu = function() {
        const submenu = document.getElementById('usersSubmenu');
        const icon = document.getElementById('usersSubmenuIcon');
        if (submenu && icon) {
            submenu.classList.toggle('hidden');
            icon.classList.toggle('rotate-180');
        }
    };
    
    // Logout Confirmation Functions (Global scope)
    window.showLogoutConfirmation = function() {
        const modal = document.getElementById('logoutModal');
        const overlay = document.getElementById('logoutModalOverlay');
        const panel = document.getElementById('logoutModalPanel');
        
        if (modal) {
            modal.classList.remove('modal-hidden');
            overlay.classList.remove('closing');
            panel.classList.remove('closing');
            overlay.classList.add('modal-overlay');
            panel.classList.add('modal-panel');
        }
    };

    window.closeLogoutModal = function() {
        const modal = document.getElementById('logoutModal');
        const overlay = document.getElementById('logoutModalOverlay');
        const panel = document.getElementById('logoutModalPanel');
        
        if (modal) {
            overlay.classList.add('closing');
            panel.classList.add('closing');
            
            setTimeout(() => {
                modal.classList.add('modal-hidden');
                overlay.classList.remove('closing', 'modal-overlay');
                panel.classList.remove('closing', 'modal-panel');
            }, 300);
        }
    };

    window.confirmLogout = async function() {
        try {
            await fetch('<?php echo APP_URL; ?>/network/api/auth/logout.php', { method: 'POST', credentials: 'same-origin' });
        } catch (e) { /* ignore */ }
        window.location.href = <?php echo json_encode(APP_INDEX . '?page=login'); ?>;
    };

    // Close modal when clicking outside
    document.addEventListener('click', function(event) {
        const modal = document.getElementById('logoutModal');
        if (modal && event.target === modal) {
            closeLogoutModal();
        }
    });
</script>

<!-- Logout Confirmation Modal -->
<div id="logoutModal" class="modal-hidden fixed inset-0 z-50 overflow-y-auto" aria-labelledby="logout-modal-title" role="dialog" aria-modal="true">
    <div class="flex min-h-full items-center justify-center p-4">
        <!-- Modal Background Overlay -->
        <div id="logoutModalOverlay" class="modal-overlay fixed inset-0 bg-black/20 dark:bg-black/40 backdrop-blur-sm" onclick="closeLogoutModal()" aria-hidden="true"></div>

        <!-- Modal Panel -->
        <div id="logoutModalPanel" class="modal-panel relative w-full max-w-sm bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
            <div class="p-8 text-center">
                <div class="mb-6">
                    <div class="inline-flex items-center justify-center w-16 h-16 rounded-full bg-purple-500/15 ring-1 ring-purple-500/25 mb-4">
                        <svg class="w-8 h-8 text-purple-300" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M5.636 5.636a9 9 0 1012.728 0M12 3v9" />
                        </svg>
                    </div>
                    <h3 class="text-xl font-semibold text-zinc-100 mb-2" id="logout-modal-title">
                        Logout?
                    </h3>
                    <p class="text-sm text-zinc-400" style="font-family: 'Manrope', sans-serif;">
                        You'll need to sign in again to continue
                    </p>
                </div>
                
                <div class="flex gap-3">
                    <button 
                        type="button" 
                        onclick="closeLogoutModal()" 
                        class="flex-1 px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg transition-colors border border-zinc-700">
                        Cancel
                    </button>
                    <button 
                        type="button" 
                        onclick="confirmLogout()" 
                        class="itsuite-gradient-btn flex-1 px-4 py-2.5 text-sm font-medium rounded-lg shadow-lg shadow-purple-500/25 transition-all">
                        Logout
                    </button>
                </div>
            </div>
        </div>
    </div>
</div>

<style>
    /* Modal Animations */
    @keyframes modalFadeIn {
        from {
            opacity: 0;
        }
        to {
            opacity: 1;
        }
    }

    @keyframes modalFadeOut {
        from {
            opacity: 1;
        }
        to {
            opacity: 0;
        }
    }

    @keyframes modalSlideIn {
        from {
            opacity: 0;
            transform: scale(0.95) translateY(-10px);
        }
        to {
            opacity: 1;
            transform: scale(1) translateY(0);
        }
    }

    @keyframes modalSlideOut {
        from {
            opacity: 1;
            transform: scale(1) translateY(0);
        }
        to {
            opacity: 0;
            transform: scale(0.95) translateY(-10px);
        }
    }

    /* Modal overlay animation */
    .modal-overlay {
        animation: modalFadeIn 0.2s ease-out;
    }

    .modal-overlay.closing {
        animation: modalFadeOut 0.2s ease-in;
    }

    /* Modal panel animation */
    .modal-panel {
        animation: modalSlideIn 0.3s ease-out;
    }

    .modal-panel.closing {
        animation: modalSlideOut 0.3s ease-in;
    }

    /* Ensure modals are hidden by default */
    .modal-hidden {
        display: none !important;
    }
    
    /* Dark mode styles for modal */
    body.dark-mode .dark\:bg-gray-800 {
        background-color: #1f2937 !important;
    }
    body.dark-mode .dark\:bg-gray-700 {
        background-color: #374151 !important;
    }
    body.dark-mode .dark\:text-gray-100 {
        color: #f9fafb !important;
    }
    body.dark-mode .dark\:text-gray-300 {
        color: #d1d5db !important;
    }
    body.dark-mode .dark\:text-gray-400 {
        color: #9ca3af !important;
    }
    body.dark-mode .dark\:border-gray-700 {
        border-color: #374151 !important;
    }
    body.dark-mode .dark\:hover\:bg-gray-600:hover {
        background-color: #4b5563 !important;
    }
</style>
