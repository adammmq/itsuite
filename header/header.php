<?php
/**
 * Header Component
 * 
 * Main header template for the application.
 */

require_once __DIR__ . '/../php/includes/functions.php';

if (!defined('APP_INDEX')) {
    require_once __DIR__ . '/../config/config.php';
}

// Logging function for header data
function logHeaderData($message, $data = []) {
    $logFile = __DIR__ . '/../error_log/error_log.txt';
    $logDir = dirname($logFile);
    if (!is_dir($logDir)) {
        @mkdir($logDir, 0777, true);
    }
    $timestamp = date('Y-m-d H:i:s');
    $logEntry = "[{$timestamp}] [HEADER] {$message}";
    if (!empty($data)) {
        $logEntry .= " | Data: " . json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    }
    $logEntry .= PHP_EOL;
    @file_put_contents($logFile, $logEntry, FILE_APPEND);
}

// Get current page information
$currentPage = isset($_GET['page']) ? $_GET['page'] : (basename($_SERVER['PHP_SELF']));
$currentUrl = $_SERVER['REQUEST_URI'] ?? '';
$requestMethod = $_SERVER['REQUEST_METHOD'] ?? 'GET';

// Fetch company settings if not already loaded OR if required fields are missing
// Note: config.php may have set $companySettings but only with email/app_pass fields
// We need at least one of: company_name, system_name, or company_favicon
$hasRequiredFields = isset($companySettings) && 
                     is_array($companySettings) &&
                     (isset($companySettings['company_name']) || 
                      isset($companySettings['system_name']) || 
                      isset($companySettings['company_favicon']));
$needsFetch = !$hasRequiredFields;

if ($needsFetch) {
    require_once __DIR__ . '/../config/config.php';
    require_once __DIR__ . '/../config/database.php';
    
    try {
        $db = Database::getInstance()->getConnection();
        $stmt = $db->query("SELECT company_name, system_name, company_favicon, company_logo FROM company WHERE id = 1 LIMIT 1");
        $headerCompanySettings = $stmt->fetch(PDO::FETCH_ASSOC);
        
        // Merge with existing companySettings if it exists (from config.php)
        if (isset($companySettings) && is_array($companySettings)) {
            $companySettings = array_merge($companySettings, $headerCompanySettings ?: []);
        } else {
            $companySettings = $headerCompanySettings;
        }
        
        // Log database fetch result
        logHeaderData("Database query executed", [
            'page' => $currentPage,
            'url' => $currentUrl,
            'method' => $requestMethod,
            'company_settings_found' => !empty($headerCompanySettings),
            'company_name' => $headerCompanySettings['company_name'] ?? null,
            'system_name' => $headerCompanySettings['system_name'] ?? null,
            'company_favicon' => $headerCompanySettings['company_favicon'] ?? null,
            'was_already_set' => isset($companySettings) && is_array($companySettings),
            'merged_data' => $companySettings
        ]);
    } catch (PDOException $e) {
        if (!isset($companySettings) || !is_array($companySettings)) {
            $companySettings = null;
        }
        logHeaderData("Database query failed", [
            'page' => $currentPage,
            'url' => $currentUrl,
            'method' => $requestMethod,
            'error' => $e->getMessage()
        ]);
    }
} else {
    logHeaderData("Company settings already loaded with required fields", [
        'page' => $currentPage,
        'url' => $currentUrl,
        'method' => $requestMethod,
        'company_name' => $companySettings['company_name'] ?? null,
        'system_name' => $companySettings['system_name'] ?? null,
        'company_favicon' => $companySettings['company_favicon'] ?? null
    ]);
}

if (!is_array($companySettings)) {
    $companySettings = [];
}

// Get system name (use company_name first, then system_name, fallback to APP_NAME)
$systemName = !empty($companySettings['company_name']) 
    ? htmlspecialchars($companySettings['company_name']) 
    : (!empty($companySettings['system_name']) 
        ? htmlspecialchars($companySettings['system_name']) 
        : APP_NAME);

// Log system name resolution
logHeaderData("System name resolved", [
    'page' => $currentPage,
    'url' => $currentUrl,
    'system_name_used' => $systemName,
    'source' => !empty($companySettings['company_name']) ? 'company_name' : 
                (!empty($companySettings['system_name']) ? 'system_name' : 'APP_NAME'),
    'company_name_value' => $companySettings['company_name'] ?? null,
    'system_name_value' => $companySettings['system_name'] ?? null,
    'app_name_fallback' => APP_NAME
]);

// Get favicon URL (default: same security icon as main/index.php)
$securityFavicon = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='12' fill='%2304060d'/%3E%3Cpath d='M32 8l18 8v12c0 14-8 24-18 28-10-4-18-14-18-28V16l18-8z' fill='%233454ff'/%3E%3Crect x='24' y='29' width='16' height='14' rx='2' fill='white'/%3E%3Cpath d='M27 29v-3a5 5 0 0 1 10 0v3' fill='none' stroke='white' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E";
$faviconUrl = $securityFavicon;
$faviconSource = 'default';
if (!empty($companySettings['company_favicon']) && trim($companySettings['company_favicon']) !== '') {
    $faviconPath = trim($companySettings['company_favicon']);
    if (strpos($faviconPath, 'assets/uploads/storage/') === 0 || strpos($faviconPath, 'assets/') === 0) {
        $faviconUrl = strpos($faviconPath, 'http') === 0 ? $faviconPath : APP_URL . '/' . $faviconPath;
        $faviconSource = 'database_full_path';
    } elseif (!preg_match('/^https?:\/\//', $faviconPath)) {
        $faviconUrl = APP_URL . '/assets/uploads/storage/favicon/' . $faviconPath;
        $faviconSource = 'database_filename';
    } else {
        $faviconUrl = $faviconPath;
        $faviconSource = 'database_external_url';
    }
}

// Log favicon resolution
logHeaderData("Favicon resolved", [
    'page' => $currentPage,
    'url' => $currentUrl,
    'favicon_url' => $faviconUrl,
    'favicon_source' => $faviconSource,
    'company_favicon_raw' => $companySettings['company_favicon'] ?? null,
    'favicon_path_processed' => isset($faviconPath) ? $faviconPath : null
]);

// Log final header data being used
logHeaderData("Header data summary", [
    'page' => $currentPage,
    'url' => $currentUrl,
    'method' => $requestMethod,
    'page_title' => isset($pageTitle) ? $pageTitle : 'not_set',
    'final_title' => isset($pageTitle) ? $pageTitle . ' - ' . $systemName : $systemName,
    'final_system_name' => $systemName,
    'final_favicon_url' => $faviconUrl,
    'session_user_id' => isset($_SESSION['user_id']) ? $_SESSION['user_id'] : null,
    'session_username' => isset($_SESSION['username']) ? $_SESSION['username'] : null
]);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <title><?php echo isset($pageTitle) ? htmlspecialchars((string) $pageTitle, ENT_QUOTES, 'UTF-8') . ' - ' : ''; ?><?php echo htmlspecialchars($systemName, ENT_QUOTES, 'UTF-8'); ?></title>
    <link rel="icon" type="image/svg+xml" href="<?php echo $faviconUrl; ?>">
    <script>
        (function () {
            var state = window.__itsuiteNetworkGuard = window.__itsuiteNetworkGuard || {
                failures: [],
                active: false,
                currentReason: "",
                initialized: false
            };

            function addFailure(reason, detail) {
                if (!reason) {
                    reason = "network";
                }
                state.failures.push({
                    reason: reason,
                    detail: detail || "",
                    at: Date.now()
                });
                state.currentReason = reason;
                if (typeof state.showFallback === "function") {
                    state.showFallback(reason, detail || "");
                }
            }

            function getResourceReason(url) {
                var normalized = String(url || "").toLowerCase();
                if (normalized.indexOf("cdn.tailwindcss.com") !== -1) {
                    return "tailwind";
                }
                return "asset";
            }

            window.addEventListener("error", function (event) {
                var target = event && event.target;
                if (!target || (target.tagName !== "SCRIPT" && target.tagName !== "LINK")) {
                    return;
                }
                var src = target.src || target.href || "";
                var isCritical = target.hasAttribute("data-network-critical");
                if (!isCritical && !/cdn\.tailwindcss\.com/i.test(src)) {
                    return;
                }
                addFailure(getResourceReason(src), src);
            }, true);

            window.addEventListener("offline", function () {
                addFailure("offline", "No internet connection.");
            });

            window.addEventListener("online", function () {
                if (state.active) {
                    window.location.reload();
                }
            });

            state.showFallback = function (reason, detail) {
                var body = document.body;
                if (!body) {
                    document.addEventListener("DOMContentLoaded", function () {
                        state.showFallback(reason, detail);
                    }, { once: true });
                    return;
                }

                if (!document.getElementById("networkFallbackStyle")) {
                    var styleEl = document.createElement("style");
                    styleEl.id = "networkFallbackStyle";
                    styleEl.textContent = ""
                        + ".network-fallback-overlay{position:fixed;inset:0;z-index:2147483647;display:none;align-items:center;justify-content:center;padding:24px;background:radial-gradient(ellipse 90% 70% at 50% 0%, rgba(124,58,237,0.35), transparent 55%), linear-gradient(165deg,#0c0618 0%,#030304 50%,#08050f 100%);color:#f4f4f5;font-family:Manrope,Arial,sans-serif;}"
                        + ".network-fallback-overlay.is-open{display:flex;}"
                        + ".network-fallback-card{width:min(560px,100%);background:rgba(24,24,31,0.88);border:1px solid rgba(168,85,247,0.35);border-radius:16px;padding:24px;box-shadow:0 22px 50px rgba(0,0,0,0.45);backdrop-filter:blur(8px);}"
                        + ".network-fallback-badge{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(168,85,247,0.2);border:1px solid rgba(216,180,254,0.45);font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#e9d5ff;margin-bottom:12px;}"
                        + ".network-fallback-title{font-size:26px;line-height:1.2;margin:0 0 10px;font-weight:700;color:#faf5ff;}"
                        + ".network-fallback-desc{font-size:14px;line-height:1.6;color:#d4d4d8;margin:0 0 10px;}"
                        + ".network-fallback-detail{font-size:12px;line-height:1.4;color:#a1a1aa;word-break:break-word;max-height:80px;overflow:auto;}"
                        + ".network-fallback-actions{display:flex;gap:10px;margin-top:18px;}"
                        + ".network-fallback-btn{border:0;border-radius:10px;padding:10px 14px;font-size:13px;font-weight:600;cursor:pointer;}"
                        + ".network-fallback-btn.primary{background:#4c1d95;color:#fff;}"
                        + ".network-fallback-btn.secondary{background:rgba(63,63,70,0.9);color:#f4f4f5;}"
                        + "body.network-fallback-open{overflow:hidden !important;}";
                    document.head.appendChild(styleEl);
                }

                var overlay = document.getElementById("networkFallbackOverlay");
                if (!overlay) {
                    overlay = document.createElement("div");
                    overlay.id = "networkFallbackOverlay";
                    overlay.className = "network-fallback-overlay";
                    overlay.innerHTML = ""
                        + "<div class='network-fallback-card'>"
                        + "<div class='network-fallback-badge'>Connection issue</div>"
                        + "<h2 class='network-fallback-title' id='networkFallbackTitle'>Network problem detected</h2>"
                        + "<p class='network-fallback-desc' id='networkFallbackDesc'>This page needs internet and required assets to load.</p>"
                        + "<p class='network-fallback-detail' id='networkFallbackDetail'></p>"
                        + "<div class='network-fallback-actions'>"
                        + "<button type='button' class='network-fallback-btn primary' id='networkFallbackReload'>Reload now</button>"
                        + "<button type='button' class='network-fallback-btn secondary' id='networkFallbackDismiss'>Keep waiting</button>"
                        + "</div>"
                        + "</div>";
                    body.appendChild(overlay);
                    var reloadBtn = document.getElementById("networkFallbackReload");
                    var dismissBtn = document.getElementById("networkFallbackDismiss");
                    if (reloadBtn) {
                        reloadBtn.addEventListener("click", function () {
                            window.location.reload();
                        });
                    }
                    if (dismissBtn) {
                        dismissBtn.addEventListener("click", function () {
                            overlay.classList.remove("is-open");
                            document.body.classList.remove("network-fallback-open");
                            state.active = false;
                        });
                    }
                }

                var titleEl = document.getElementById("networkFallbackTitle");
                var descEl = document.getElementById("networkFallbackDesc");
                var detailEl = document.getElementById("networkFallbackDetail");
                if (titleEl && descEl) {
                    if (reason === "offline") {
                        titleEl.textContent = "No internet connection";
                        descEl.textContent = "Your device appears offline. This page will auto reload once network is back.";
                    } else if (reason === "tailwind") {
                        titleEl.textContent = "Critical UI resource failed";
                        descEl.textContent = "Tailwind CDN was not loaded. Please check internet/network and try again.";
                    } else if (reason === "asset") {
                        titleEl.textContent = "Required asset not found";
                        descEl.textContent = "One or more required CSS/JS assets failed to load.";
                    } else {
                        titleEl.textContent = "Network is slow or unavailable";
                        descEl.textContent = "The app cannot load required data or resources right now.";
                    }
                }
                if (detailEl) {
                    detailEl.textContent = detail || "";
                }

                overlay.classList.add("is-open");
                document.body.classList.add("network-fallback-open");
                state.active = true;
            };

            function runHealthCheck() {
                if (document.hidden) {
                    return;
                }
                var controller = new AbortController();
                var timeoutId = setTimeout(function () {
                    controller.abort();
                }, 7000);
                fetch(<?php echo json_encode(APP_URL . '/theme/dark/theme.css?nf_ping=1', JSON_UNESCAPED_SLASHES); ?>, {
                    method: "GET",
                    cache: "no-store",
                    credentials: "same-origin",
                    signal: controller.signal
                }).catch(function () {
                    addFailure("network", "Health check timeout or request failed.");
                }).finally(function () {
                    clearTimeout(timeoutId);
                });
            }

            if (!state.initialized) {
                state.initialized = true;
                document.addEventListener("DOMContentLoaded", function () {
                    if (navigator.onLine === false) {
                        addFailure("offline", "No internet connection.");
                    }
                    runHealthCheck();
                    setInterval(runHealthCheck, 15000);
                });
            }
        })();
    </script>

    <!-- Tailwind CSS (suppress Play CDN production warning in console) -->
    <script>
        (function () {
            var originalWarn = console.warn;
            console.warn = function () {
                try {
                    if (arguments.length > 0 && String(arguments[0] || '').indexOf('cdn.tailwindcss.com should not be used in production') !== -1) {
                        return;
                    }
                } catch (e) { /* ignore */ }
                return originalWarn.apply(console, arguments);
            };
        })();
    </script>
    <script src="https://cdn.tailwindcss.com" data-network-critical></script>
    
    <!-- Manrope Font -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700&display=swap" rel="stylesheet">
    
    <!-- Stylesheets: load after Tailwind script so layout rules apply; Tailwind injects preflight later so table rules use !important in main.css -->
    <link rel="stylesheet" href="<?php echo APP_URL; ?>/css/layouts/main.css" data-network-critical>
    <link rel="stylesheet" href="<?php echo APP_URL; ?>/css/components/toast_helper.css" data-network-critical>
    <link rel="stylesheet" href="<?php echo APP_URL; ?>/css/components/modals.css" data-network-critical>
    
    <!-- Theme - Dark mode only -->
    <?php $_SESSION['theme'] = 'dark'; ?>
    <link rel="stylesheet" href="<?php echo APP_URL; ?>/theme/dark/theme.css" data-network-critical>
    <?php if (!empty($loginHomeTransition)): ?>
    <link rel="stylesheet" href="<?php echo APP_URL; ?>/css/components/login-home-transition.css">
    <style id="login-home-transition-critical">
        /* Block first paint flash: hide shell until JS shows the overlay (sessionStorage set at login). */
        html.login-home-transition-boot::before {
            content: '';
            position: fixed;
            inset: 0;
            z-index: 9999;
            background: linear-gradient(180deg, #030304 0%, #050508 100%);
            pointer-events: none;
        }
        html.login-home-transition-boot #mainHeader,
        html.login-home-transition-boot #sidebar,
        html.login-home-transition-boot #mainContent,
        html.login-home-transition-boot #mainFooter {
            visibility: hidden !important;
        }
    </style>
    <script>
        (function () {
            try {
                if (sessionStorage.getItem('itsuite_login_transition') === '1') {
                    document.documentElement.classList.add('login-home-transition-boot');
                }
            } catch (e) { /* ignore */ }
        })();
    </script>
    <?php endif; ?>
    
    <!-- Apply dark mode immediately -->
    <script>
        (function() {
            localStorage.setItem('theme', 'dark');
            document.documentElement.classList.add('dark-mode');
            if (document.body) {
                document.body.classList.add('dark-mode');
            } else {
                document.addEventListener('DOMContentLoaded', function() {
                    document.body.classList.add('dark-mode');
                });
            }
        })();
    </script>
    
    <style>
        /* Vibrant purple / magenta / blue shell (glassmorphism reference) */
        html {
            overflow-x: hidden;
        }
        body {
            font-family: 'Manrope', sans-serif;
            display: flex;
            flex-direction: column;
            min-height: 100vh;
            background-color: #06040c;
            background-image:
                radial-gradient(ellipse 100% 85% at 50% -25%, rgba(168, 85, 247, 0.5), transparent 55%),
                radial-gradient(ellipse 55% 45% at 85% 5%, rgba(59, 130, 246, 0.28), transparent 50%),
                radial-gradient(ellipse 45% 40% at 5% 25%, rgba(236, 72, 153, 0.22), transparent 50%),
                linear-gradient(165deg, #0c0618 0%, #030304 48%, #100820 100%);
            background-attachment: fixed;
            background-repeat: no-repeat;
        }
        #bodyElement {
            display: flex;
            flex-direction: column;
            min-height: 100vh;
            height: 100dvh;
            max-height: 100dvh;
            overflow: hidden;
        }
        /* Dark mode styles — black + purple */
        body.dark-mode {
            color: #fafafa;
        }
        body.dark-mode header {
            background: transparent !important;
            border-bottom: none !important;
            box-shadow: none !important;
        }
        body.dark-mode .text-gray-900 {
            color: #f9fafb !important;
        }
        body.dark-mode .text-gray-700 {
            color: #d1d5db !important;
        }
        body.dark-mode .bg-white {
            background-color: #1f2937 !important;
        }
        body.dark-mode .border-gray-200 {
            border-color: #374151 !important;
        }
        body.dark-mode .hover\:bg-gray-50:hover {
            background-color: #374151 !important;
        }
        body.dark-mode .hover\:bg-gray-100:hover {
            background-color: #374151 !important;
        }
        body.dark-mode .bg-gray-100 {
            background-color: #374151 !important;
        }
        body.dark-mode .bg-gray-200 {
            background-color: #4b5563 !important;
        }
        body.dark-mode .border-gray-300 {
            border-color: #4b5563 !important;
        }
        body.dark-mode .bg-gray-700 {
            background-color: #4b5563 !important;
        }
        body.dark-mode .bg-gray-800 {
            background-color: #1f2937 !important;
        }
        body.dark-mode .border-gray-600 {
            border-color: #4b5563 !important;
        }
        body.dark-mode .border-gray-700 {
            border-color: #4b5563 !important;
        }
        body.dark-mode .text-gray-300 {
            color: #d1d5db !important;
        }
        body.dark-mode .text-gray-400 {
            color: #9ca3af !important;
        }
        body.dark-mode .text-gray-100 {
            color: #f3f4f6 !important;
        }
        body.dark-mode .hover\:bg-gray-700:hover {
            background-color: #4b5563 !important;
        }
        body.dark-mode .hover\:bg-gray-600:hover {
            background-color: #4b5563 !important;
        }
        body.dark-mode .text-red-400 {
            color: #f87171 !important;
        }
        body.dark-mode .hover\:bg-red-900\/20:hover {
            background-color: rgba(127, 29, 29, 0.2) !important;
        }
        /* Sidebar toggle styles */
        header {
            z-index: 60;
            flex-shrink: 0;
        }
        /* Sidebar rail — desktop only; overlay widths keep header + main full width (no jank). */
        @media (min-width: 1024px) {
            header.sidebar-open {
                z-index: 60;
                margin-left: calc(16rem + 0.75rem);
                width: calc(100% - 16rem - 0.75rem);
            }
            /* Slide main on the GPU: fixed margin + translateX (avoids margin reflow + backdrop repaint). */
            header.sidebar-open ~ #sidebar ~ #mainContent,
            #sidebar:not(.-translate-x-full) ~ #mainContent {
                margin-left: 1rem;
                transform: translate3d(calc(16rem + 0.75rem - 1rem), 0, 0);
                /* Shrink panel so it stays inside the viewport (transform does not reduce layout width). */
                width: calc(100vw - 2rem - 16rem - 0.75rem);
                max-width: calc(100vw - 2rem - 16rem - 0.75rem);
            }
        }
        @media (max-width: 1023px) {
            header.sidebar-open {
                margin-left: 0 !important;
                width: 100% !important;
            }
            header.sidebar-open ~ #sidebar ~ #mainContent,
            #sidebar:not(.-translate-x-full) ~ #mainContent {
                margin-left: 0;
                transform: translate3d(0, 0, 0);
            }
        }
        #sidebar {
            z-index: 50;
            transition: transform 280ms cubic-bezier(0.25, 0.9, 0.25, 1);
        }
        /* During rail animation: backdrop-filter is extremely expensive while geometry changes */
        html.sidebar-layout-animating #sidebar {
            will-change: transform;
        }
        html.sidebar-layout-animating #mainHeader {
            will-change: margin-left, width;
        }
        html.sidebar-layout-animating #mainContent {
            backdrop-filter: none !important;
            -webkit-backdrop-filter: none !important;
        }
        @media (min-width: 1024px) {
            html.sidebar-layout-animating #mainContent {
                will-change: transform;
            }
        }
        @media (max-width: 1023px) {
            html.sidebar-layout-animating #mainContent {
                will-change: margin-left;
            }
        }
        /* Main panel — frosted glass card over the gradient */
        #mainContent {
            flex: 1 1 auto;
            min-height: 0;
            margin-left: 1rem;
            margin-right: 1rem;
            width: calc(100vw - 2rem);
            max-width: calc(100vw - 2rem);
            box-sizing: border-box;
            transform: translate3d(0, 0, 0);
            transition: transform 280ms cubic-bezier(0.25, 0.9, 0.25, 1),
                margin-left 280ms cubic-bezier(0.25, 0.9, 0.25, 1),
                margin-top 280ms cubic-bezier(0.25, 0.9, 0.25, 1),
                width 280ms cubic-bezier(0.25, 0.9, 0.25, 1),
                max-width 280ms cubic-bezier(0.25, 0.9, 0.25, 1);
            background: linear-gradient(
                165deg,
                rgba(255, 255, 255, 0.09) 0%,
                rgba(18, 16, 32, 0.55) 45%,
                rgba(8, 6, 16, 0.82) 100%
            );
            backdrop-filter: blur(22px) saturate(1.35);
            -webkit-backdrop-filter: blur(22px) saturate(1.35);
            border-radius: 1.75rem;
            border: 1px solid rgba(255, 255, 255, 0.08);
            outline: none;
            box-shadow:
                0 32px 64px rgba(0, 0, 0, 0.45),
                inset 0 1px 0 rgba(255, 255, 255, 0.1);
            overflow-x: hidden;
            overflow-y: auto;
        }
        
        #mainFooter {
            flex-shrink: 0;
        }

        /* Ensure main content wrapper respects border-radius */
        #mainContent > div {
            border-radius: inherit;
        }

        /* ----- Data tables: thead corner radius (10px), all !important (overrides Tailwind) ----- */
        #mainContent table,
        table.min-w-full,
        table.w-full {
            border-collapse: separate !important;
            border-spacing: 0 !important;
        }
        #mainContent table thead,
        table.min-w-full thead,
        table.w-full thead {
            background: transparent !important;
            background-color: transparent !important;
        }
        #mainContent table thead tr:first-child th:first-child,
        table.min-w-full thead tr:first-child th:first-child,
        table.w-full thead tr:first-child th:first-child {
            border-top-left-radius: 10px !important;
            border-bottom-left-radius: 10px !important;
            overflow: hidden !important;
        }
        #mainContent table thead tr:first-child th:last-child,
        table.min-w-full thead tr:first-child th:last-child,
        table.w-full thead tr:first-child th:last-child {
            border-top-right-radius: 10px !important;
            border-bottom-right-radius: 10px !important;
            overflow: hidden !important;
        }
        #mainContent table thead tr:first-child th:only-child,
        table.min-w-full thead tr:first-child th:only-child,
        table.w-full thead tr:first-child th:only-child {
            border-radius: 10px !important;
            overflow: hidden !important;
        }
        #mainContent table thead tr:first-child th,
        table.min-w-full thead tr:first-child th,
        table.w-full thead tr:first-child th {
            background-color: rgb(249 250 251) !important;
        }
        body.dark-mode #mainContent table thead tr:first-child th,
        body.dark-mode table.min-w-full thead tr:first-child th,
        body.dark-mode table.w-full thead tr:first-child th {
            background-color: rgb(55 65 81) !important;
        }
        body.dark-mode #mainContent table table thead tr:first-child th,
        body.dark-mode table.min-w-full table.min-w-full thead tr:first-child th,
        body.dark-mode table.w-full table.w-full thead tr:first-child th {
            background-color: rgb(75 85 99) !important;
        }
    </style>
</head>
<body class="dark-mode" id="bodyElement" style="background-color: #030304;">
    <div id="toastStack" class="toast-stack" aria-live="polite" aria-atomic="true"></div>

    <!-- App confirm dialog (replaces window.confirm) -->
    <div id="appConfirmModal" class="modal-hidden fixed inset-0 z-[60] overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="appConfirmTitle">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="appConfirmOverlay" class="modal-overlay fixed inset-0 bg-black/40 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="appConfirmPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="p-6 sm:p-8">
                    <h3 class="text-lg font-semibold text-zinc-100 mb-3" id="appConfirmTitle">Confirm</h3>
                    <p id="appConfirmMessage" class="text-sm text-zinc-400 leading-relaxed whitespace-pre-wrap" style="font-family: 'Manrope', sans-serif;"></p>
                    <div class="flex gap-3 mt-6">
                        <button type="button" id="appConfirmCancel" class="flex-1 px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg transition-colors border border-zinc-700">Cancel</button>
                        <button type="button" id="appConfirmOk" class="itsuite-gradient-btn flex-1 px-4 py-2.5 text-sm font-medium rounded-lg shadow-lg shadow-purple-500/25 transition-all">OK</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Temporary password (replaces window.alert after reset) -->
    <div id="appTempPwModal" class="modal-hidden fixed inset-0 z-[60] overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="appTempPwTitle">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="appTempPwOverlay" class="modal-overlay fixed inset-0 bg-black/40 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="appTempPwPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="p-6 sm:p-8">
                    <h3 class="text-lg font-semibold text-zinc-100 mb-2" id="appTempPwTitle">Temporary password</h3>
                    <p class="text-sm text-zinc-400 mb-4">For <span id="appTempPwUser" class="text-zinc-200 font-medium"></span>. Share it securely. The user was signed out of other sessions.</p>
                    <label for="appTempPwInput" class="sr-only">Temporary password</label>
                    <input type="text" readonly id="appTempPwInput" autocomplete="off"
                        class="w-full font-mono text-sm px-3 py-2.5 rounded-lg border border-zinc-600 bg-zinc-900/80 text-zinc-100 mb-4 select-all" value="">
                    <button type="button" id="appTempPwSendEmail" class="hidden w-full mb-3 px-4 py-2.5 text-sm font-medium rounded-lg border border-purple-500/50 text-purple-200 bg-purple-950/40 hover:bg-purple-900/50 transition-colors">
                        Send reset email to user
                    </button>
                    <div class="flex gap-3">
                        <button type="button" id="appTempPwCopy" class="flex-1 px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg transition-colors border border-zinc-700">Copy</button>
                        <button type="button" id="appTempPwDone" class="itsuite-gradient-btn flex-1 px-4 py-2.5 text-sm font-medium rounded-lg shadow-lg shadow-purple-500/25 transition-all">Done</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Active session conflict warning -->
    <div id="sessionConflictModal" class="modal-hidden fixed inset-0 z-[70] overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="sessionConflictTitle">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="sessionConflictOverlay" class="modal-overlay fixed inset-0 bg-black/55 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="sessionConflictPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="p-6 sm:p-7">
                    <h3 id="sessionConflictTitle" class="text-lg font-semibold text-zinc-100 mb-2">Session warning</h3>
                    <p id="sessionConflictMessage" class="text-sm text-zinc-400 leading-relaxed">
                        Another person tried to login with your account.
                    </p>
                    <div class="flex gap-3 mt-6">
                        <button type="button" id="sessionConflictStayBtn" class="flex-1 px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg transition-colors border border-zinc-700">
                            Stay session
                        </button>
                        <button type="button" id="sessionConflictEndBtn" class="itsuite-gradient-btn flex-1 px-4 py-2.5 text-sm font-medium rounded-lg shadow-lg shadow-purple-500/25 transition-all">
                            End session
                        </button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- First-time login forced password change -->
    <div id="firstLoginPwModal" class="modal-hidden fixed inset-0 z-[80] overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="firstLoginPwTitle">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="firstLoginPwOverlay" class="modal-overlay fixed inset-0 bg-black/55 backdrop-blur-sm" aria-hidden="true"></div>
            <div id="firstLoginPwPanel" class="modal-panel relative w-full max-w-md bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <form id="firstLoginPwForm" class="p-6 sm:p-7">
                    <h3 id="firstLoginPwTitle" class="text-lg font-semibold text-zinc-100 mb-2">Change password required</h3>
                    <p class="text-sm text-zinc-400 mb-4">This is your first login. Please set a secure password to activate your account.</p>
                    <label for="firstLoginNewPassword" class="block text-xs font-semibold text-zinc-200 mb-1.5">New password</label>
                    <input type="password" id="firstLoginNewPassword" name="new_password" required
                        class="block w-full px-3 py-2.5 rounded-lg border border-zinc-600 bg-zinc-900/80 text-zinc-100 mb-3"
                        autocomplete="new-password">
                    <label for="firstLoginConfirmPassword" class="block text-xs font-semibold text-zinc-200 mb-1.5">Confirm password</label>
                    <input type="password" id="firstLoginConfirmPassword" name="confirm_password" required
                        class="block w-full px-3 py-2.5 rounded-lg border border-zinc-600 bg-zinc-900/80 text-zinc-100 mb-2"
                        autocomplete="new-password">
                    
                    <div class="mb-5">
                        <div class="flex items-center justify-between mb-1.5">
                            <span class="text-[11px] text-zinc-400 uppercase tracking-[0.08em]">Password strength</span>
                            <span id="pwStrengthLabel" class="text-[11px] font-semibold text-red-400">Weak</span>
                        </div>
                        <div class="w-full h-2 rounded-full bg-zinc-800/90 border border-zinc-700/80 overflow-hidden">
                            <div id="pwStrengthBar" class="h-full w-0 bg-red-500 transition-all duration-200 ease-out"></div>
                        </div>
                    </div>
                    <button type="submit" id="firstLoginPwSubmit" class="itsuite-gradient-btn w-full px-4 py-2.5 text-sm font-medium rounded-lg shadow-lg shadow-purple-500/25 transition-all">
                        Update password
                    </button>
                </form>
            </div>
        </div>
    </div>

    <script>
    (function () {
        var toastStack = document.getElementById('toastStack');
        if (typeof window.showToast !== 'function') {
            window.showToast = function (message, type) {
                type = type || 'error';
                if (!toastStack) return;
                var toast = document.createElement('div');
                toast.className = 'toast-item toast-' + (type === 'success' ? 'success' : type === 'info' ? 'info' : 'error');
                toast.innerHTML = '<div class="toast-body"></div><button type="button" class="toast-close" aria-label="Close">&times;</button>';
                toast.querySelector('.toast-body').textContent = message;
                var closeBtn = toast.querySelector('.toast-close');
                closeBtn.addEventListener('click', function () { toast.remove(); });
                toastStack.appendChild(toast);
                setTimeout(function () {
                    toast.classList.add('toast-out');
                    setTimeout(function () { toast.remove(); }, 250);
                }, 4200);
            };
        }

        function openModal(modal, overlay, panel) {
            modal.classList.remove('modal-hidden');
            overlay.classList.remove('closing');
            panel.classList.remove('closing');
            overlay.classList.add('modal-overlay');
            panel.classList.add('modal-panel');
        }

        function closeModal(modal, overlay, panel) {
            overlay.classList.add('closing');
            panel.classList.add('closing');
            setTimeout(function () {
                modal.classList.add('modal-hidden');
                overlay.classList.remove('closing', 'modal-overlay');
                panel.classList.remove('closing', 'modal-panel');
            }, 300);
        }

        var __appConfirmResolve = null;
        window.showConfirmDialog = function (options) {
            options = options || {};
            return new Promise(function (resolve) {
                __appConfirmResolve = resolve;
                var titleEl = document.getElementById('appConfirmTitle');
                var msgEl = document.getElementById('appConfirmMessage');
                var btnOk = document.getElementById('appConfirmOk');
                var btnCancel = document.getElementById('appConfirmCancel');
                if (titleEl) titleEl.textContent = options.title || 'Confirm';
                if (msgEl) msgEl.textContent = options.message || '';
                if (btnOk) btnOk.textContent = options.confirmLabel || 'OK';
                if (btnCancel) btnCancel.textContent = options.cancelLabel || 'Cancel';
                var modal = document.getElementById('appConfirmModal');
                var overlay = document.getElementById('appConfirmOverlay');
                var panel = document.getElementById('appConfirmPanel');
                if (!modal || !overlay || !panel) {
                    resolve(false);
                    return;
                }
                openModal(modal, overlay, panel);
            });
        };

        function finishConfirm(result) {
            if (__appConfirmResolve) {
                __appConfirmResolve(result);
                __appConfirmResolve = null;
            }
            var modal = document.getElementById('appConfirmModal');
            var overlay = document.getElementById('appConfirmOverlay');
            var panel = document.getElementById('appConfirmPanel');
            if (modal && overlay && panel) closeModal(modal, overlay, panel);
        }

        document.getElementById('appConfirmOk')?.addEventListener('click', function () { finishConfirm(true); });
        document.getElementById('appConfirmCancel')?.addEventListener('click', function () { finishConfirm(false); });
        document.getElementById('appConfirmOverlay')?.addEventListener('click', function () { finishConfirm(false); });
        document.getElementById('appConfirmPanel')?.addEventListener('click', function (e) { e.stopPropagation(); });

        var __tempPwResolve = null;
        var __tempPwUserId = 0;
        var sendResetEmailUrl = <?php echo json_encode(APP_URL . '/network/api/users/send-reset-password-email.php', JSON_UNESCAPED_SLASHES); ?>;
        var firstLoginMustChangePassword = <?php echo !empty($_SESSION['require_password_change']) ? 'true' : 'false'; ?>;
        var firstLoginCompleteUrl = <?php echo json_encode(APP_URL . '/network/api/auth/complete-first-login.php', JSON_UNESCAPED_SLASHES); ?>;
        var sessionConflictStatusUrl = <?php echo json_encode(APP_URL . '/network/api/auth/session-conflict.php', JSON_UNESCAPED_SLASHES); ?>;
        var sessionConflictResolveUrl = <?php echo json_encode(APP_URL . '/network/api/auth/session-conflict-resolve.php', JSON_UNESCAPED_SLASHES); ?>;
        var endSessionUrl = <?php echo json_encode(APP_URL . '/network/api/auth/end-session.php', JSON_UNESCAPED_SLASHES); ?>;
        var loginPageUrl = <?php echo json_encode(APP_INDEX . '?page=login', JSON_UNESCAPED_SLASHES); ?>;
        var __sessionConflictOpen = false;
        var __sessionConflictBusy = false;

        window.showTemporaryPasswordModal = function (username, password, options) {
            options = options || {};
            return new Promise(function (resolve) {
                __tempPwResolve = resolve;
                __tempPwUserId = options.userId ? parseInt(options.userId, 10) : 0;
                var sendBtn = document.getElementById('appTempPwSendEmail');
                if (sendBtn) {
                    if (__tempPwUserId > 0) {
                        sendBtn.classList.remove('hidden');
                        sendBtn.disabled = false;
                    } else {
                        sendBtn.classList.add('hidden');
                    }
                }
                var u = document.getElementById('appTempPwUser');
                var inp = document.getElementById('appTempPwInput');
                if (u) u.textContent = username || '';
                if (inp) {
                    inp.value = password || '';
                    inp.focus();
                    inp.select();
                }
                var modal = document.getElementById('appTempPwModal');
                var overlay = document.getElementById('appTempPwOverlay');
                var panel = document.getElementById('appTempPwPanel');
                if (!modal || !overlay || !panel) {
                    resolve();
                    return;
                }
                openModal(modal, overlay, panel);
            });
        };

        function finishTempPw() {
            __tempPwUserId = 0;
            var sendBtn = document.getElementById('appTempPwSendEmail');
            if (sendBtn) {
                sendBtn.classList.add('hidden');
            }
            if (__tempPwResolve) {
                __tempPwResolve();
                __tempPwResolve = null;
            }
            var modal = document.getElementById('appTempPwModal');
            var overlay = document.getElementById('appTempPwOverlay');
            var panel = document.getElementById('appTempPwPanel');
            if (modal && overlay && panel) closeModal(modal, overlay, panel);
        }

        document.getElementById('appTempPwDone')?.addEventListener('click', finishTempPw);
        document.getElementById('appTempPwOverlay')?.addEventListener('click', finishTempPw);
        document.getElementById('appTempPwPanel')?.addEventListener('click', function (e) { e.stopPropagation(); });
        document.getElementById('appTempPwCopy')?.addEventListener('click', function () {
            var inp = document.getElementById('appTempPwInput');
            var v = inp ? inp.value : '';
            if (!v) return;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(v).then(function () {
                    if (typeof window.showToast === 'function') window.showToast('Copied to clipboard.', 'success');
                }).catch(function () { if (inp) { inp.select(); } });
            } else if (inp) {
                inp.select();
                try { document.execCommand('copy'); } catch (err) { /* ignore */ }
                if (typeof window.showToast === 'function') window.showToast('Copied.', 'success');
            }
        });

        document.getElementById('appTempPwSendEmail')?.addEventListener('click', async function () {
            if (!__tempPwUserId) return;
            var btn = this;
            btn.disabled = true;
            try {
                var fd = new FormData();
                fd.append('user_id', String(__tempPwUserId));
                var res = await fetch(sendResetEmailUrl, { method: 'POST', body: fd, credentials: 'same-origin' });
                var data = await res.json().catch(function () { return {}; });
                if (res.ok && data.status === 'success') {
                    if (typeof window.showToast === 'function') window.showToast(data.message || 'Email sent.', 'success');
                    if (typeof window.refreshPasswordResetBadge === 'function') window.refreshPasswordResetBadge();
                } else {
                    if (typeof window.showToast === 'function') window.showToast(data.message || 'Could not send email.', 'error');
                }
            } catch (err) {
                if (typeof window.showToast === 'function') window.showToast('Network error.', 'error');
            } finally {
                btn.disabled = false;
            }
        });

        function openFirstLoginPasswordModal() {
            var modal = document.getElementById('firstLoginPwModal');
            var overlay = document.getElementById('firstLoginPwOverlay');
            var panel = document.getElementById('firstLoginPwPanel');
            if (!modal || !overlay || !panel) return;
            openModal(modal, overlay, panel);
            document.getElementById('firstLoginNewPassword')?.focus();
            updateFirstLoginPasswordChecklist();
        }

        function setPwRuleState(elementId, isMet) {
            var el = document.getElementById(elementId);
            if (!el) return;
            el.classList.remove('text-zinc-500', 'text-emerald-400', 'text-red-400');
            if (isMet) {
                el.classList.add('text-emerald-400');
                if (el.textContent && el.textContent.indexOf('✓ ') !== 0) {
                    el.textContent = '✓ ' + el.textContent.replace(/^[-✓✗]\s*/, '');
                }
            } else {
                el.classList.add('text-red-400');
                if (el.textContent && el.textContent.indexOf('✗ ') !== 0) {
                    el.textContent = '✗ ' + el.textContent.replace(/^[-✓✗]\s*/, '');
                }
            }
        }

        function updateFirstLoginPasswordChecklist() {
            var pwInput = document.getElementById('firstLoginNewPassword');
            var cfInput = document.getElementById('firstLoginConfirmPassword');
            var pwValue = pwInput ? pwInput.value : '';
            var cfValue = cfInput ? cfInput.value : '';
            var hasLength = pwValue.length >= 8;
            var hasUpper = /[A-Z]/.test(pwValue);
            var hasLower = /[a-z]/.test(pwValue);
            var hasSymbol = /[^A-Za-z0-9]/.test(pwValue);
            var isMatch = pwValue !== '' && pwValue === cfValue;
            setPwRuleState('pwRuleLength', hasLength);
            setPwRuleState('pwRuleUpper', hasUpper);
            setPwRuleState('pwRuleLower', hasLower);
            setPwRuleState('pwRuleSymbol', hasSymbol);
            setPwRuleState('pwRuleMatch', isMatch);
            var checksMet = 0;
            if (hasLength) checksMet++;
            if (hasUpper) checksMet++;
            if (hasLower) checksMet++;
            if (hasSymbol) checksMet++;
            if (isMatch) checksMet++;
            var percent = Math.round((checksMet / 5) * 100);
            var strengthBar = document.getElementById('pwStrengthBar');
            var strengthLabel = document.getElementById('pwStrengthLabel');
            if (strengthBar) {
                strengthBar.style.width = String(percent) + '%';
                strengthBar.classList.remove('bg-red-500', 'bg-amber-500', 'bg-lime-500', 'bg-emerald-500');
                if (percent < 40) {
                    strengthBar.classList.add('bg-red-500');
                } else if (percent < 70) {
                    strengthBar.classList.add('bg-amber-500');
                } else if (percent < 100) {
                    strengthBar.classList.add('bg-lime-500');
                } else {
                    strengthBar.classList.add('bg-emerald-500');
                }
            }
            if (strengthLabel) {
                strengthLabel.classList.remove('text-red-400', 'text-amber-400', 'text-lime-400', 'text-emerald-400');
                if (percent < 40) {
                    strengthLabel.textContent = 'Weak';
                    strengthLabel.classList.add('text-red-400');
                } else if (percent < 70) {
                    strengthLabel.textContent = 'Fair';
                    strengthLabel.classList.add('text-amber-400');
                } else if (percent < 100) {
                    strengthLabel.textContent = 'Almost';
                    strengthLabel.classList.add('text-lime-400');
                } else {
                    strengthLabel.textContent = 'Ready';
                    strengthLabel.classList.add('text-emerald-400');
                }
            }
            var submitBtn = document.getElementById('firstLoginPwSubmit');
            if (submitBtn) {
                submitBtn.disabled = percent < 100;
                submitBtn.classList.toggle('opacity-60', percent < 100);
                submitBtn.classList.toggle('cursor-not-allowed', percent < 100);
            }
            return percent === 100;
        }

        if (firstLoginMustChangePassword) {
            document.addEventListener('DOMContentLoaded', function () {
                openFirstLoginPasswordModal();
            });
        }

        document.getElementById('firstLoginNewPassword')?.addEventListener('input', updateFirstLoginPasswordChecklist);
        document.getElementById('firstLoginConfirmPassword')?.addEventListener('input', updateFirstLoginPasswordChecklist);

        document.getElementById('firstLoginPwForm')?.addEventListener('submit', async function (e) {
            e.preventDefault();
            var submitBtn = document.getElementById('firstLoginPwSubmit');
            var pw = document.getElementById('firstLoginNewPassword');
            var cf = document.getElementById('firstLoginConfirmPassword');
            var newPassword = pw ? pw.value : '';
            var confirmPassword = cf ? cf.value : '';
            if (!updateFirstLoginPasswordChecklist()) {
                if (typeof window.showToast === 'function') window.showToast('Please complete all password requirements.', 'error');
                return;
            }
            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = 'Updating...';
            }
            try {
                var fd = new FormData();
                fd.append('new_password', newPassword);
                fd.append('confirm_password', confirmPassword);
                var res = await fetch(firstLoginCompleteUrl, { method: 'POST', body: fd, credentials: 'same-origin' });
                var data = await res.json().catch(function () { return {}; });
                if (res.ok && data.status === 'success') {
                    if (typeof window.showToast === 'function') window.showToast(data.message || 'Password updated.', 'success');
                    firstLoginMustChangePassword = false;
                    var modal = document.getElementById('firstLoginPwModal');
                    var overlay = document.getElementById('firstLoginPwOverlay');
                    var panel = document.getElementById('firstLoginPwPanel');
                    if (modal && overlay && panel) {
                        // Close immediately so user can continue on dashboard without forced reload.
                        modal.classList.add('modal-hidden');
                        overlay.classList.remove('closing', 'modal-overlay');
                        panel.classList.remove('closing', 'modal-panel');
                    }
                    if (pw) pw.value = '';
                    if (cf) cf.value = '';
                    updateFirstLoginPasswordChecklist();
                } else {
                    if (typeof window.showToast === 'function') window.showToast(data.message || 'Could not update password.', 'error');
                }
            } catch (err) {
                if (typeof window.showToast === 'function') window.showToast('Network error.', 'error');
            } finally {
                if (submitBtn) {
                    submitBtn.disabled = false;
                    submitBtn.textContent = 'Update password';
                }
            }
        });

        function openSessionConflictModal(conflict) {
            if (__sessionConflictOpen) return;
            var modal = document.getElementById('sessionConflictModal');
            var overlay = document.getElementById('sessionConflictOverlay');
            var panel = document.getElementById('sessionConflictPanel');
            var message = document.getElementById('sessionConflictMessage');
            if (!modal || !overlay || !panel) return;
            var sourceIp = conflict && typeof conflict.source_ip === 'string' ? conflict.source_ip.trim() : '';
            var suffix = sourceIp ? (' (IP: ' + sourceIp + ')') : '';
            if (message) {
                message.textContent = 'Another person tried to login with your account' + suffix + '. Choose to end this session or keep it active.';
            }
            __sessionConflictOpen = true;
            openModal(modal, overlay, panel);
        }

        function closeSessionConflictModal() {
            var modal = document.getElementById('sessionConflictModal');
            var overlay = document.getElementById('sessionConflictOverlay');
            var panel = document.getElementById('sessionConflictPanel');
            if (modal && overlay && panel) {
                closeModal(modal, overlay, panel);
            }
            __sessionConflictOpen = false;
        }

        async function resolveSessionConflict(action) {
            if (__sessionConflictBusy) return;
            __sessionConflictBusy = true;
            try {
                if (action === 'stay') {
                    var fd = new FormData();
                    fd.append('action', 'stay');
                    var stayRes = await fetch(sessionConflictResolveUrl, { method: 'POST', body: fd, credentials: 'same-origin' });
                    var stayData = await stayRes.json().catch(function () { return {}; });
                    if (stayRes.ok && stayData.status === 'success') {
                        if (typeof window.showToast === 'function') window.showToast('Session kept active.', 'success');
                        closeSessionConflictModal();
                    } else if (typeof window.showToast === 'function') {
                        window.showToast(stayData.message || 'Could not keep session.', 'error');
                    }
                } else if (action === 'end') {
                    await fetch(endSessionUrl, { method: 'POST', credentials: 'same-origin' });
                    window.location.href = loginPageUrl;
                }
            } catch (e) {
                if (typeof window.showToast === 'function') window.showToast('Network error.', 'error');
            } finally {
                __sessionConflictBusy = false;
            }
        }

        document.getElementById('sessionConflictStayBtn')?.addEventListener('click', function () {
            resolveSessionConflict('stay');
        });
        document.getElementById('sessionConflictEndBtn')?.addEventListener('click', function () {
            resolveSessionConflict('end');
        });

        async function checkSessionConflict() {
            try {
                var res = await fetch(sessionConflictStatusUrl, { method: 'GET', credentials: 'same-origin' });
                var data = await res.json().catch(function () { return {}; });
                if (!res.ok || data.status === 'error') {
                    if (data && data.authenticated === false) {
                        window.location.href = loginPageUrl;
                    }
                    return;
                }
                if (data && data.authenticated === true && data.pending) {
                    openSessionConflictModal(data.conflict || null);
                }
            } catch (e) { /* ignore */ }
        }
        document.addEventListener('DOMContentLoaded', function () {
            checkSessionConflict();
            setInterval(checkSessionConflict, 9000);
        });

        <?php if (function_exists('isCurrentUserAdmin') && isCurrentUserAdmin()): ?>
        window.refreshPasswordResetBadge = async function () {
            try {
                var url = <?php echo json_encode(APP_URL . '/network/api/users/password-reset-requests-count.php', JSON_UNESCAPED_SLASHES); ?>;
                var res = await fetch(url, { method: 'GET', credentials: 'same-origin' });
                var data = await res.json().catch(function () { return {}; });
                var n = parseInt(data.count, 10) || 0;
                var el = document.getElementById('usersNavBadge');
                if (el) {
                    el.textContent = String(n);
                    if (n < 1) {
                        el.classList.add('hidden');
                    } else {
                        el.classList.remove('hidden');
                    }
                }
            } catch (e) { /* ignore */ }
        };
        document.addEventListener('DOMContentLoaded', function () {
            if (typeof window.refreshPasswordResetBadge === 'function') {
                window.refreshPasswordResetBadge();
                setInterval(function () { window.refreshPasswordResetBadge(); }, 90000);
            }
        });
        <?php endif; ?>
    })();
    </script>

    <header class="sticky top-0 z-50 w-full bg-black transition-[margin-left,width] duration-[280ms] ease-[cubic-bezier(0.25,0.9,0.25,1)]" id="mainHeader">
        <div class="w-full px-4 sm:px-6 lg:px-8">
            <div class="flex items-center justify-between h-16">
                <!-- Left Side: Sidebar Toggle -->
                <button id="sidebarToggle" class="p-2 rounded-lg text-zinc-300 hover:bg-purple-950/50 focus:outline-none focus:ring-2 focus:ring-purple-500 transition-colors">
                    <svg id="menuOpenIcon" class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 6h16M4 12h16M4 18h16"></path>
                    </svg>
                    <svg id="menuCloseIcon" class="w-6 h-6 hidden" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path>
                    </svg>
                </button>
                
                <!-- Right Side: Theme Toggle & User Menu -->
                <div class="flex items-center space-x-4">
                    <!-- User Menu (Desktop: large screens) -->
                    <div class="hidden lg:block relative" id="userMenuContainer">
                        <button id="userMenuButton" class="flex items-center space-x-2 px-3 py-2 rounded-lg hover:bg-purple-950/40 transition-colors focus:outline-none focus:ring-2 focus:ring-purple-500">
                            <div class="h-8 w-8 rounded-full bg-gradient-to-br from-purple-600 to-violet-700 flex items-center justify-center relative overflow-hidden" id="headerUserAvatar">
                                <img id="headerUserProfilePic" src="" alt="Profile" class="hidden absolute inset-0 w-full h-full rounded-full object-cover" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';">
                                <span id="headerUserInitial" class="text-white text-sm font-medium z-10">
                                    <?php echo isset($_SESSION['username']) ? strtoupper(substr($_SESSION['username'], 0, 1)) : 'U'; ?>
                                </span>
                            </div>
                            <span class="text-sm font-medium text-zinc-200">
                                <?php echo isset($_SESSION['username']) ? htmlspecialchars($_SESSION['username']) : 'User'; ?>
                            </span>
                            <svg class="w-4 h-4 text-zinc-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"></path>
                            </svg>
                        </button>
                        
                        <!-- Dropdown Menu -->
                        <div id="userMenuDropdown" class="absolute right-0 mt-2 w-48 bg-zinc-950 border border-purple-900/40 rounded-lg shadow-xl py-1 z-50 hidden">
                            <a href="<?php echo APP_INDEX; ?>?page=profile" class="flex items-center space-x-2 px-4 py-2 text-sm text-zinc-200 hover:bg-purple-950/50">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"></path>
                                </svg>
                                <span>Profile</span>
                            </a>
                            <?php if (isCurrentUserAdmin()): ?>
                            <a href="<?php echo APP_INDEX; ?>?page=settings" class="flex items-center space-x-2 px-4 py-2 text-sm text-zinc-200 hover:bg-purple-950/50">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"></path>
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"></path>
                                </svg>
                                <span>Settings</span>
                            </a>
                            <?php endif; ?>
                            <div class="my-1 h-px bg-purple-900/40"></div>
                            <a href="#" onclick="showLogoutConfirmation(); return false;" class="flex items-center space-x-2 px-4 py-2 text-sm text-zinc-200 hover:bg-purple-950/50 hover:text-purple-300">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"></path>
                                </svg>
                                <span>Logout</span>
                            </a>
                        </div>
                    </div>
                    
                    <!-- Mobile & tablet: open account menu with profile image (not hamburger) -->
                    <button type="button" id="mobileMenuButton" class="lg:hidden p-0.5 rounded-full text-zinc-200 hover:ring-2 hover:ring-purple-500/50 focus:outline-none focus:ring-2 focus:ring-purple-500 transition-shadow" aria-label="Account menu" aria-expanded="false" aria-controls="mobileMenu">
                        <div class="h-10 w-10 rounded-full bg-gradient-to-br from-purple-600 to-violet-700 flex items-center justify-center relative overflow-hidden ring-2 ring-transparent" id="mobileTriggerUserAvatar">
                            <img id="mobileTriggerUserProfilePic" src="" alt="" class="hidden absolute inset-0 w-full h-full rounded-full object-cover" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';">
                            <span id="mobileTriggerUserInitial" class="text-white text-sm font-medium z-10">
                                <?php echo isset($_SESSION['username']) ? strtoupper(substr($_SESSION['username'], 0, 1)) : 'U'; ?>
                            </span>
                        </div>
                    </button>
                </div>
            </div>
        </div>
        
        <!-- Mobile / tablet flyout menu -->
        <div id="mobileMenu" class="hidden lg:hidden bg-zinc-950">
            <div class="px-4 py-3 space-y-1">
                <!-- User Info -->
                <div class="flex items-center space-x-3 px-3 py-2 mb-3">
                    <div class="h-10 w-10 rounded-full bg-gradient-to-br from-purple-600 to-violet-700 flex items-center justify-center relative overflow-hidden" id="mobileHeaderUserAvatar">
                        <img id="mobileHeaderUserProfilePic" src="" alt="Profile" class="hidden absolute inset-0 w-full h-full rounded-full object-cover" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';">
                        <span id="mobileHeaderUserInitial" class="text-white text-sm font-medium z-10">
                            <?php echo isset($_SESSION['username']) ? strtoupper(substr($_SESSION['username'], 0, 1)) : 'U'; ?>
                        </span>
                    </div>
                    <div>
                        <p class="text-sm font-medium text-zinc-100">
                            <?php echo isset($_SESSION['username']) ? htmlspecialchars($_SESSION['username']) : 'User'; ?>
                        </p>
                        <?php if (!empty($_SESSION['email'])): ?>
                            <p class="text-xs text-zinc-500">
                                <?php echo htmlspecialchars($_SESSION['email']); ?>
                            </p>
                        <?php endif; ?>
                    </div>
                </div>
                
                <div class="my-2 h-px bg-purple-900/40"></div>
                
                <!-- User Menu Links -->
                <a href="<?php echo APP_INDEX; ?>?page=profile" class="flex items-center space-x-2 px-3 py-2 text-base font-medium text-zinc-200 hover:bg-purple-950/50 hover:text-purple-300 rounded-lg transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"></path>
                    </svg>
                    <span>Profile</span>
                </a>
                <?php if (isCurrentUserAdmin()): ?>
                <a href="<?php echo APP_INDEX; ?>?page=settings" class="flex items-center space-x-2 px-3 py-2 text-base font-medium text-zinc-200 hover:bg-purple-950/50 hover:text-purple-300 rounded-lg transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"></path>
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"></path>
                    </svg>
                    <span>Settings</span>
                </a>
                <?php endif; ?>
                <a href="#" onclick="showLogoutConfirmation(); return false;" class="flex items-center space-x-2 px-3 py-2 text-base font-medium text-zinc-200 hover:bg-purple-950/50 hover:text-purple-300 rounded-lg transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"></path>
                    </svg>
                    <span>Logout</span>
                </a>
            </div>
        </div>
    </header>
    
    <!-- Header Scripts -->
    <script>
        document.addEventListener('DOMContentLoaded', function() {
            const bodyElement = document.getElementById('bodyElement');
            
            // Always apply dark mode
            bodyElement.classList.add('dark-mode');
            localStorage.setItem('theme', 'dark');
            
            // Mobile / tablet account menu (trigger = profile image)
            const mobileMenuButton = document.getElementById('mobileMenuButton');
            const mobileMenu = document.getElementById('mobileMenu');
            const mobileTriggerAvatar = document.getElementById('mobileTriggerUserAvatar');
            
            if (mobileMenuButton && mobileMenu) {
                mobileMenuButton.addEventListener('click', function(e) {
                    e.stopPropagation();
                    mobileMenu.classList.toggle('hidden');
                    const isOpen = !mobileMenu.classList.contains('hidden');
                    mobileMenuButton.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
                    if (mobileTriggerAvatar) {
                        mobileTriggerAvatar.classList.toggle('ring-purple-500', isOpen);
                    }
                });
                
                document.addEventListener('click', function(event) {
                    const isClickInside = mobileMenu.contains(event.target) || mobileMenuButton.contains(event.target);
                    if (!isClickInside && !mobileMenu.classList.contains('hidden')) {
                        mobileMenu.classList.add('hidden');
                        mobileMenuButton.setAttribute('aria-expanded', 'false');
                        if (mobileTriggerAvatar) {
                            mobileTriggerAvatar.classList.remove('ring-purple-500');
                        }
                    }
                });
            }
            
            // User Menu Dropdown Toggle (Desktop)
            const userMenuButton = document.getElementById('userMenuButton');
            const userMenuDropdown = document.getElementById('userMenuDropdown');
            
            if (userMenuButton && userMenuDropdown) {
                userMenuButton.addEventListener('click', function(e) {
                    e.stopPropagation();
                    userMenuDropdown.classList.toggle('hidden');
                });
                
                // Close dropdown when clicking outside
                document.addEventListener('click', function(event) {
                    const isClickInside = userMenuDropdown.contains(event.target) || userMenuButton.contains(event.target);
                    if (!isClickInside && !userMenuDropdown.classList.contains('hidden')) {
                        userMenuDropdown.classList.add('hidden');
                    }
                });
            }
        });
        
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

        (function setupInactivityAutoLogout() {
            // Total session idle timeout: 4m50s until warning + 10s countdown = 5m.
            const INACTIVITY_TIMEOUT_MS = 290000;
            const WARNING_TIMEOUT_MS = 10000;
            const ACTIVITY_EVENTS = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart', 'click'];

            let inactivityTimer = null;
            let warningAutoLogoutTimer = null;
            let warningCountdownInterval = null;
            let warningDeadlineTs = 0;
            let autoLogoutInProgress = false;
            let isWarningModalVisible = false;

            const clearInactivityTimer = () => {
                if (inactivityTimer !== null) {
                    clearTimeout(inactivityTimer);
                    inactivityTimer = null;
                }
            };

            const clearWarningTimers = () => {
                if (warningAutoLogoutTimer !== null) {
                    clearTimeout(warningAutoLogoutTimer);
                    warningAutoLogoutTimer = null;
                }
                if (warningCountdownInterval !== null) {
                    clearInterval(warningCountdownInterval);
                    warningCountdownInterval = null;
                }
            };

            const updateCountdownLabel = () => {
                const countdownEl = document.getElementById('inactivityCountdownSeconds');
                if (!countdownEl) return;
                const remainingMs = Math.max(0, warningDeadlineTs - Date.now());
                const secondsLeft = Math.ceil(remainingMs / 1000);
                countdownEl.textContent = String(secondsLeft);
            };

            const triggerAutoLogout = async () => {
                if (autoLogoutInProgress) return;
                autoLogoutInProgress = true;
                clearInactivityTimer();
                clearWarningTimers();

                try {
                    await fetch('<?php echo APP_URL; ?>/network/api/auth/logout.php', {
                        method: 'POST',
                        credentials: 'same-origin'
                    });
                } catch (e) {
                    // Ignore network errors and continue to enforce logout redirect.
                }

                window.location.href = <?php echo json_encode(APP_INDEX . '?page=login'); ?>;
            };

            const hideInactivityModal = () => {
                const modal = document.getElementById('inactivityLogoutModal');
                if (!modal) return;
                modal.classList.add('modal-hidden');
                isWarningModalVisible = false;
            };

            window.showInactivityLogoutModal = function() {
                if (autoLogoutInProgress) return;

                const modal = document.getElementById('inactivityLogoutModal');
                const overlay = document.getElementById('inactivityLogoutModalOverlay');
                const panel = document.getElementById('inactivityLogoutModalPanel');

                if (!modal || !overlay || !panel) {
                    triggerAutoLogout();
                    return;
                }

                isWarningModalVisible = true;
                modal.classList.remove('modal-hidden');
                overlay.classList.remove('closing');
                panel.classList.remove('closing');
                overlay.classList.add('modal-overlay');
                panel.classList.add('modal-panel');

                clearWarningTimers();
                warningDeadlineTs = Date.now() + WARNING_TIMEOUT_MS;
                updateCountdownLabel();

                warningCountdownInterval = setInterval(updateCountdownLabel, 100);
                warningAutoLogoutTimer = setTimeout(() => {
                    triggerAutoLogout();
                }, WARNING_TIMEOUT_MS);
            };

            window.stayLoggedInAfterInactivity = function() {
                if (autoLogoutInProgress) return;
                clearWarningTimers();
                hideInactivityModal();
                resetInactivityTimer();
            };

            window.goToLoginAfterInactivity = function() {
                triggerAutoLogout();
            };

            const performInactivityWarning = () => {
                if (autoLogoutInProgress || isWarningModalVisible) return;
                clearInactivityTimer();
                window.showInactivityLogoutModal();
            };

            const resetInactivityTimer = () => {
                if (autoLogoutInProgress || isWarningModalVisible) return;
                clearInactivityTimer();
                inactivityTimer = setTimeout(performInactivityWarning, INACTIVITY_TIMEOUT_MS);
            };

            ACTIVITY_EVENTS.forEach((eventName) => {
                window.addEventListener(eventName, resetInactivityTimer, { passive: true });
            });

            document.addEventListener('visibilitychange', () => {
                if (!document.hidden && !isWarningModalVisible) {
                    resetInactivityTimer();
                }
            });

            resetInactivityTimer();
        })();

        // Close modal when clicking outside
        document.addEventListener('click', function(event) {
            const modal = document.getElementById('logoutModal');
            if (modal && event.target === modal) {
                window.closeLogoutModal();
            }
        });
        
        // Function to refresh user profile pictures in header and sidebar
        window.refreshUserProfilePictures = async function() {
            try {
                const response = await fetch('<?php echo APP_URL; ?>/network/api/users/current.php');
                const contentType = response.headers.get('content-type');
                
                if (!contentType || !contentType.includes('application/json')) {
                    return;
                }
                
                const data = await response.json();
                
                if (data.status === 'success' && data.user) {
                    const user = data.user;
                    const appUrl = <?php echo json_encode(rtrim(APP_URL, '/')); ?>;
                    const rawProfilePic = (typeof user.profile_pic === 'string') ? user.profile_pic.trim() : '';
                    let profilePicUrl = (typeof user.profile_pic_url === 'string' && user.profile_pic_url.trim() !== '')
                        ? user.profile_pic_url.trim()
                        : null;
                    if (!profilePicUrl && rawProfilePic) {
                        if (/^https?:\/\//i.test(rawProfilePic)) {
                            profilePicUrl = rawProfilePic;
                        } else if (/^\/?assets\//i.test(rawProfilePic)) {
                            profilePicUrl = appUrl + '/' + rawProfilePic.replace(/^\/+/, '');
                            // Compatibility: DB may store assets/memoji/1.png while file is assets/memoji/memoji-1.svg
                            const memojiLegacyMatch = rawProfilePic.match(/^\/?assets\/memoji\/(\d+)\.(png|jpg|jpeg|webp|svg)$/i);
                            if (memojiLegacyMatch) {
                                profilePicUrl = appUrl + '/assets/memoji/memoji-' + memojiLegacyMatch[1] + '.svg';
                            }
                            // Compatibility: DB may store assets/profile/<file> while actual uploads are in profile-user.
                            const profileLegacyMatch = rawProfilePic.match(/^\/?assets\/profile\/(.+)$/i);
                            if (profileLegacyMatch) {
                                profilePicUrl = appUrl + '/assets/uploads/storage/profile-user/' + profileLegacyMatch[1].replace(/^\/+/, '');
                            }
                        } else {
                            profilePicUrl = appUrl + '/assets/uploads/storage/profile-user/' + rawProfilePic;
                        }
                    }
                    
                    // Update header desktop avatar
                    const headerPic = document.getElementById('headerUserProfilePic');
                    const headerInitial = document.getElementById('headerUserInitial');
                    if (headerPic && headerInitial) {
                        if (profilePicUrl) {
                            headerPic.src = profilePicUrl + '?t=' + Date.now(); // Cache bust
                            headerPic.classList.remove('hidden');
                            headerPic.style.display = 'block';
                            headerInitial.style.display = 'none';
                        } else {
                            headerPic.classList.add('hidden');
                            headerPic.style.display = 'none';
                            headerInitial.style.display = 'flex';
                        }
                    }
                    
                    // Update mobile flyout avatar
                    const mobilePic = document.getElementById('mobileHeaderUserProfilePic');
                    const mobileInitial = document.getElementById('mobileHeaderUserInitial');
                    if (mobilePic && mobileInitial) {
                        if (profilePicUrl) {
                            mobilePic.src = profilePicUrl + '?t=' + Date.now(); // Cache bust
                            mobilePic.classList.remove('hidden');
                            mobilePic.style.display = 'block';
                            mobileInitial.style.display = 'none';
                        } else {
                            mobilePic.classList.add('hidden');
                            mobilePic.style.display = 'none';
                            mobileInitial.style.display = 'flex';
                        }
                    }
                    
                    // Mobile/tablet header trigger (same image as menu icon replacement)
                    const triggerPic = document.getElementById('mobileTriggerUserProfilePic');
                    const triggerInitial = document.getElementById('mobileTriggerUserInitial');
                    if (triggerPic && triggerInitial) {
                        if (profilePicUrl) {
                            triggerPic.src = profilePicUrl + '?t=' + Date.now();
                            triggerPic.classList.remove('hidden');
                            triggerPic.style.display = 'block';
                            triggerInitial.style.display = 'none';
                        } else {
                            triggerPic.classList.add('hidden');
                            triggerPic.style.display = 'none';
                            triggerInitial.style.display = 'flex';
                        }
                    }
                    
                    // Update sidebar avatar
                    const sidebarPic = document.getElementById('sidebarUserProfilePic');
                    const sidebarInitial = document.getElementById('sidebarUserInitial');
                    if (sidebarPic && sidebarInitial) {
                        if (profilePicUrl) {
                            sidebarPic.src = profilePicUrl + '?t=' + Date.now(); // Cache bust
                            sidebarPic.classList.remove('hidden');
                            sidebarPic.style.display = 'block';
                            sidebarInitial.style.display = 'none';
                        } else {
                            sidebarPic.classList.add('hidden');
                            sidebarPic.style.display = 'none';
                            sidebarInitial.style.display = 'flex';
                        }
                    }
                }
            } catch (error) {
                console.error('Error refreshing profile pictures:', error);
            }
        };
        
        // Load profile pictures on page load
        window.refreshUserProfilePictures();
    </script>
    
    <!-- Logout Confirmation Modal -->
    <div id="logoutModal" class="modal-hidden fixed inset-0 overflow-y-auto" aria-labelledby="logout-modal-title" role="dialog" aria-modal="true" style="z-index: 99999 !important;">
        <div class="flex min-h-full items-center justify-center p-4">
            <!-- Modal Background Overlay -->
            <div id="logoutModalOverlay" class="modal-overlay fixed inset-0 bg-black/20 dark:bg-black/40 backdrop-blur-sm" onclick="closeLogoutModal()" aria-hidden="true" style="z-index: 99998 !important;"></div>

            <!-- Modal Panel -->
            <div id="logoutModalPanel" class="modal-panel relative bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="z-index: 99999 !important; width: 50vh !important; background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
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

    <div id="inactivityLogoutModal" class="modal-hidden fixed inset-0 overflow-y-auto" aria-labelledby="inactivity-logout-modal-title" role="dialog" aria-modal="true" style="z-index: 99999 !important;">
        <div class="flex min-h-full items-center justify-center p-4">
            <div id="inactivityLogoutModalOverlay" class="modal-overlay fixed inset-0 bg-black/45 backdrop-blur-sm" aria-hidden="true" style="z-index: 99998 !important;"></div>

            <div id="inactivityLogoutModalPanel" class="modal-panel relative bg-zinc-950 rounded-2xl shadow-2xl border border-purple-900/50 overflow-hidden" style="z-index: 99999 !important; width: 50vh !important; background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <div class="p-8 text-center">
                    <div class="mb-6">
                        <div class="inactivity-countdown-badge mx-auto mb-6" aria-live="polite">
                            <span id="inactivityCountdownSeconds" class="inactivity-countdown-value">10</span>
                            <span class="inactivity-countdown-unit">s</span>
                        </div>
                        <h3 class="text-xl font-semibold text-zinc-100 mb-2" id="inactivity-logout-modal-title">
                            Your session is about to expire
                        </h3>
                        <p class="text-sm text-zinc-400 mb-5" style="font-family: 'Manrope', sans-serif;">
                            You'll be logged out in 10 seconds.<br>
                            Do you want to stay signed in?
                        </p>
                    </div>
                    <div class="flex gap-3">
                        <button
                            type="button"
                            onclick="stayLoggedInAfterInactivity()"
                            class="flex-1 px-4 py-2.5 text-sm font-medium text-zinc-200 bg-zinc-800 hover:bg-zinc-700 rounded-lg transition-colors border border-zinc-700">
                            Stay signed in
                        </button>
                        <button
                            type="button"
                            onclick="goToLoginAfterInactivity()"
                            class="itsuite-gradient-btn flex-1 px-4 py-2.5 text-sm font-medium rounded-lg shadow-lg shadow-purple-500/25 transition-all">
                            Logout now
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

        .inactivity-countdown-badge {
            width: 92px;
            height: 92px;
            border-radius: 9999px;
            background: radial-gradient(circle at 30% 20%, rgba(244, 114, 182, 0.22), rgba(168, 85, 247, 0.14) 45%, rgba(39, 39, 42, 0.9) 100%);
            border: 1px solid rgba(244, 114, 182, 0.35);
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 2px;
            box-shadow:
                inset 0 0 24px rgba(217, 70, 239, 0.16),
                0 0 30px rgba(168, 85, 247, 0.2);
        }
        .inactivity-countdown-value {
            font-size: 2rem;
            font-weight: 700;
            color: #f9a8d4;
            line-height: 1;
        }
        .inactivity-countdown-unit {
            font-size: 0.95rem;
            font-weight: 700;
            color: #fbcfe8;
            margin-top: 8px;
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