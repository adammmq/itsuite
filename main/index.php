<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../php/includes/single_session.php';

if (isset($_SESSION['is_authenticated']) && $_SESSION['is_authenticated'] === true && !itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
}

$isAuthenticated = isset($_SESSION['is_authenticated']) && $_SESSION['is_authenticated'] === true;
$username = $isAuthenticated ? (string) ($_SESSION['username'] ?? '') : '';
$brandLogoUrl = APP_URL . '/assets/email/it-suite-logo.png';
$isTestLoginPage = defined('ITSUITE_TEST_LOGIN_PAGE') && ITSUITE_TEST_LOGIN_PAGE === true;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo $isTestLoginPage ? 'Test Login - IT Suite' : 'IT Suite'; ?></title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='12' fill='%2304060d'/%3E%3Cpath d='M32 8l18 8v12c0 14-8 24-18 28-10-4-18-14-18-28V16l18-8z' fill='%233454ff'/%3E%3Crect x='24' y='29' width='16' height='14' rx='2' fill='white'/%3E%3Cpath d='M27 29v-3a5 5 0 0 1 10 0v3' fill='none' stroke='white' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E">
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
    <link rel="stylesheet" href="<?php echo htmlspecialchars(APP_URL . '/theme/dark/theme.css', ENT_QUOTES, 'UTF-8'); ?>" data-network-critical>
    <link rel="stylesheet" href="<?php echo htmlspecialchars(APP_URL . '/css/components/toast_helper.css', ENT_QUOTES, 'UTF-8'); ?>" data-network-critical>
    <link rel="stylesheet" href="<?php echo htmlspecialchars(APP_URL . '/css/components/loading_helper.css', ENT_QUOTES, 'UTF-8'); ?>" data-network-critical>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        /* Match app shell (header.php) + dashboard glass */
        html,
        body.login-page {
            height: 100dvh;
            overflow: hidden;
        }
        body.login-page {
            font-family: "Manrope", system-ui, sans-serif;
            min-height: 100dvh;
            color: #fafafa;
            background-color: #06040c;
            background-image: none !important;
            /* background-image:
                radial-gradient(ellipse 100% 85% at 50% -25%, rgba(168, 85, 247, 0.5), transparent 55%),
                radial-gradient(ellipse 55% 45% at 85% 5%, rgba(59, 130, 246, 0.28), transparent 50%),
                radial-gradient(ellipse 45% 40% at 5% 25%, rgba(236, 72, 153, 0.22), transparent 50%),
                linear-gradient(165deg, #0c0618 0%, #030304 48%, #100820 100%);
            background-attachment: fixed;
            background-repeat: no-repeat; */
        }
        body.login-page::before,
        body.login-page::after {
            display: none !important;
            content: none !important;
        }
        /* Critical layout to prevent first-paint scroll before Tailwind styles apply */
        #loginRoot {
            min-height: 100dvh;
            display: flex;
            flex-direction: column;
            overflow: hidden;
        }
        #loginLeft {
            width: 100%;
            min-height: 100dvh;
            padding: 1.5rem 0.75rem;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 0;
        }
        #loginRight {
            display: none;
        }
        @media (min-width: 1024px) {
            #loginRoot {
                flex-direction: row;
            }
            #loginLeft {
                width: 42%;
                padding: 2rem 1.5rem;
            }
            #loginRight {
                display: flex;
                flex: 1 1 auto;
                min-height: 100dvh;
                align-items: center;
                justify-content: center;
                padding: 2rem 1.5rem;
            }
        }
        .login-glass-shell {
            background: linear-gradient(
                165deg,
                rgba(255, 255, 255, 0.09) 0%,
                rgba(18, 16, 32, 0.55) 45%,
                rgba(8, 6, 16, 0.82) 100%
            );
            backdrop-filter: blur(22px) saturate(1.35);
            -webkit-backdrop-filter: blur(22px) saturate(1.35);
            border-radius: 1.25rem;
            border: 1px solid rgba(255, 255, 255, 0.1);
            box-shadow:
                0 24px 48px rgba(0, 0, 0, 0.4),
                inset 0 1px 0 rgba(255, 255, 255, 0.1);
        }
        .login-title-gradient {
            background: linear-gradient(115deg, #faf5ff 0%, #e9d5ff 35%, #f0abfc 70%, #fb923c 100%);
            -webkit-background-clip: text;
            background-clip: text;
            color: transparent;
        }
        .login-input {
            width: 100%;
            border-radius: 0.65rem;
            border: 1px solid rgba(255, 255, 255, 0.1);
            background: rgba(255, 255, 255, 0.05);
            color: #f4f4f5;
            padding: 0.55rem 0.85rem;
            font-size: 0.9rem;
            transition:
                border-color 0.22s ease,
                box-shadow 0.22s ease,
                background-color 0.22s ease,
                transform 0.22s ease;
        }
        .login-input::placeholder {
            color: rgba(161, 161, 170, 0.85);
            transition: color 0.22s ease;
        }
        .login-input:hover {
            border-color: rgba(255, 255, 255, 0.2);
            background: rgba(255, 255, 255, 0.065);
        }
        .login-input:focus {
            outline: none;
            border-color: rgba(192, 132, 252, 0.45);
            background: rgba(255, 255, 255, 0.085);
            box-shadow: 0 0 0 3px rgba(168, 85, 247, 0.22);
            transform: translateY(-1px);
        }
        .login-input:focus::placeholder {
            color: rgba(212, 212, 216, 0.9);
        }
        .hero-text-shadow {
            text-shadow: 0 4px 24px rgba(0, 0, 0, 0.35);
        }
        .login-hero-panel {
            position: relative;
            overflow: hidden;
        }
        .login-hero-panel::before {
            content: "";
            position: absolute;
            inset: -20%;
            background:
                radial-gradient(circle at 70% 30%, rgba(168, 85, 247, 0.2), transparent 45%),
                radial-gradient(circle at 20% 70%, rgba(59, 130, 246, 0.15), transparent 40%);
            pointer-events: none;
        }
        .login-hero-panel::after {
            content: "";
            position: absolute;
            inset: -10% -15%;
            background: repeating-linear-gradient(
                125deg,
                rgba(255, 255, 255, 0.06) 0px,
                rgba(255, 255, 255, 0.06) 1px,
                transparent 1px,
                transparent 28px
            );
            clip-path: polygon(55% 0%, 100% 0%, 100% 100%, 30% 100%);
            opacity: 0.45;
            pointer-events: none;
        }
        .text-fade-in {
            opacity: 0;
            transform: translateY(10px);
            animation: textFadeIn 520ms ease forwards;
        }
        .text-delay-1 { animation-delay: 120ms; }
        .text-delay-2 { animation-delay: 210ms; }
        .text-delay-3 { animation-delay: 300ms; }
        .text-delay-4 { animation-delay: 390ms; }
        @keyframes textFadeIn {
            from {
                opacity: 0;
                transform: translateY(10px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        .btn-animated {
            transition: transform 180ms ease, box-shadow 220ms ease, filter 180ms ease;
        }
        .btn-animated:hover {
            transform: translateY(-1px);
            filter: brightness(1.06);
            box-shadow: 0 0 28px rgba(168, 85, 247, 0.35);
        }
        .btn-animated:active {
            transform: translateY(0);
            box-shadow: 0 8px 24px rgba(88, 28, 135, 0.35);
        }
        .btn-gradient {
            background: var(--gradient-button);
            box-shadow: 0 8px 32px rgba(124, 58, 237, 0.35);
        }
    </style>
</head>
<body class="login-page min-h-[100dvh] text-white page-enter">
    <main id="loginRoot" class="min-h-[100dvh] flex flex-col lg:flex-row">
        <section id="loginLeft" class="w-full min-h-[100dvh] lg:w-[42%] xl:w-[38%] px-3 py-6 sm:px-5 sm:py-8 lg:px-6 xl:px-8 mb-8 lg:mb-0 flex items-center justify-center">
            <div class="login-glass-shell w-full max-w-[22rem] sm:max-w-sm mx-auto px-5 py-6 sm:px-6 sm:py-7">
                

                <div class="mb-5">
                    <div class="text-fade-in text-delay-1 text-xs tracking-[0.15em] uppercase text-purple-300/90 mb-1.5">Welcome</div>
                    <h1 class="text-fade-in text-delay-2 text-3xl sm:text-4xl md:text-[2.6rem] font-bold tracking-tight login-title-gradient" style="line-height: 1.2;"><?php echo $isTestLoginPage ? 'Test Login' : 'Sign in'; ?></h1>
                    <p class="text-fade-in text-delay-3 mt-2 text-xs sm:text-sm text-zinc-400">Use your workspace credentials to continue.</p>
                </div>

                <div id="alert" class="hidden mb-4 rounded-xl px-4 py-3 text-sm border"></div>

                <?php if ($isAuthenticated): ?>
                    <div class="space-y-3">
                        <div class="rounded-lg bg-emerald-500/15 border border-emerald-400/25 px-3 py-2.5 text-sm text-emerald-100/95">
                            Logged in as <strong><?php echo htmlspecialchars($username, ENT_QUOTES, 'UTF-8'); ?></strong>
                        </div>
                        <button
                            id="logoutBtn"
                            type="button"
                            class="btn-animated btn-gradient text-fade-in text-delay-4 w-full text-white font-semibold py-2.5 rounded-lg text-sm transition"
                        >
                            Logout
                        </button>
                    </div>
                <?php else: ?>
                    <form id="loginForm" class="space-y-4" autocomplete="off">
                        <?php if ($isTestLoginPage): ?>
                            <input type="hidden" name="test_login_mode" value="1">
                        <?php endif; ?>
                        <div>
                            <label for="username" class="text-fade-in text-delay-3 block text-xs font-semibold text-zinc-200 mb-1.5">Email or username</label>
                            <input
                                id="username"
                                name="username"
                                type="text"
                                required
                                autocomplete="off"
                                autocapitalize="off"
                                autocorrect="off"
                                spellcheck="false"
                                class="login-input"
                                placeholder="Enter email or username"
                            >
                        </div>
                        <div>
                            <label for="password" class="text-fade-in text-delay-4 block text-xs font-semibold text-zinc-200 mb-1.5">Password</label>
                            <div class="relative">
                                <input
                                    id="password"
                                    name="password"
                                    type="password"
                                    required
                                    autocomplete="new-password"
                                    autocapitalize="off"
                                    autocorrect="off"
                                    spellcheck="false"
                                    class="login-input pr-12"
                                    placeholder="Enter password"
                                >
                                <button
                                    id="togglePassword"
                                    type="button"
                                    class="absolute inset-y-0 right-0 px-4 text-zinc-500 hover:text-zinc-200 transition"
                                    aria-label="Press and hold to show password"
                                >
                                    <svg id="passwordEye" xmlns="http://www.w3.org/2000/svg" class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8">
                                        <path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S3.732 16.057 2.458 12Z" />
                                        <path stroke-linecap="round" stroke-linejoin="round" d="M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z" />
                                    </svg>
                                </button>
                            </div>
                        </div>
                        <div>
                            <button type="button" id="forgotPasswordLink" class="text-fade-in text-delay-4 text-xs text-zinc-500 hover:text-purple-300 uppercase tracking-[0.12em] transition">Forgot password?</button>
                        </div>
                        <button
                            id="submitBtn"
                            type="submit"
                            class="btn-animated btn-gradient text-fade-in text-delay-4 w-full text-white font-semibold py-3.5 rounded-xl tracking-[0.12em] uppercase transition"
                        >
                            Sign in
                        </button>
                    </form>
                <?php endif; ?>
            </div>
        </section>

        <?php if (!$isAuthenticated): ?>
        <div id="forgotPasswordModal" class="fixed inset-0 z-[200] hidden items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="forgotPasswordTitle">
            <div class="absolute inset-0 bg-black/65 backdrop-blur-sm" id="forgotPasswordBackdrop" aria-hidden="true"></div>
            <div class="relative z-10 w-full max-w-sm login-glass-shell px-5 py-6 sm:px-6 sm:py-7 border border-white/10">
                <h2 id="forgotPasswordTitle" class="text-lg font-semibold text-zinc-100 mb-2">Forgot password?</h2>
                <p class="text-sm text-zinc-400 mb-4 leading-relaxed">Enter your email or username. An administrator will be notified to help reset your password.</p>
                <label for="forgotIdentifier" class="block text-xs font-semibold text-zinc-200 mb-1.5">Email or username</label>
                <input type="text" id="forgotIdentifier" name="forgot_identifier" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false"
                    class="login-input mb-4" placeholder="Same as sign in">
                <div class="flex gap-3">
                    <button type="button" id="forgotCancel" class="flex-1 px-4 py-2.5 rounded-lg text-sm font-medium text-zinc-200 bg-zinc-800/90 hover:bg-zinc-700 border border-zinc-600/80 transition-colors">Cancel</button>
                    <button type="button" id="forgotSubmit" class="flex-1 btn-animated btn-gradient text-white font-semibold py-2.5 rounded-lg text-sm">Notify admin</button>
                </div>
            </div>
        </div>
        <?php endif; ?>

        <section id="loginRight" class="hidden lg:flex flex-1 min-h-[280px] lg:min-h-[100dvh] login-hero-panel items-center justify-center px-6 py-8 xl:px-12 reveal-up reveal-delay-1">
            <div class="relative z-10 max-w-md text-center xl:text-left xl:mx-0 mx-auto hero-text-shadow">
                <blockquote class="text-fade-in text-delay-2 m-0 border-l-2 border-purple-500/50 pl-4 xl:pl-5">
                    <p class="text-zinc-100 text-base sm:text-lg md:text-xl font-medium leading-snug">
                        Technology should empower your team — not slow it down.
                    </p>
                </blockquote>
                <p class="text-fade-in text-delay-3 mt-6 text-xs sm:text-sm font-semibold tracking-[0.22em] text-zinc-300 uppercase">
                    Smart<span class="text-zinc-600">.</span> Secure<span class="text-zinc-600">.</span> Seamless<span class="text-zinc-500">.</span>
                </p>
            </div>
        </section>
    </main>
    <div id="toastStack" class="toast-stack" aria-live="polite" aria-atomic="true"></div>

    <script>
        window.addEventListener("DOMContentLoaded", () => {
            document.body.classList.add("page-ready");
        });

        const alertBox = document.getElementById("alert");
        const toastStack = document.getElementById("toastStack");

        function showToast(message, type = "error") {
            if (!toastStack) return;
            const toast = document.createElement("div");
            toast.className = `toast-item toast-${type}`;
            toast.innerHTML = `
                <div class="toast-body">${message}</div>
                <button type="button" class="toast-close" aria-label="Close">&times;</button>
            `;
            const closeBtn = toast.querySelector(".toast-close");
            closeBtn.addEventListener("click", () => toast.remove());
            toastStack.appendChild(toast);
            setTimeout(() => {
                toast.classList.add("toast-out");
                setTimeout(() => toast.remove(), 250);
            }, 3200);
        }

        function showAlert(message, type) {
            alertBox.classList.remove("hidden", "bg-red-500/20", "border-red-300/40", "text-red-100", "bg-emerald-500/20", "border-emerald-300/40", "text-emerald-100");
            alertBox.textContent = message;
            showToast(message, type === "success" ? "success" : "error");

            if (type === "success") {
                alertBox.classList.add("bg-emerald-500/20", "border", "border-emerald-300/40", "text-emerald-100");
            } else {
                alertBox.classList.add("bg-red-500/20", "border", "border-red-300/40", "text-red-100");
            }
        }

        const togglePasswordBtn = document.getElementById("togglePassword");
        const passwordInput = document.getElementById("password");
        const passwordEye = document.getElementById("passwordEye");
        const usernameInput = document.getElementById("username");

        function blockSensitiveInputActions(event) {
            event.preventDefault();
        }

        const blockedSensitiveEvents = <?php echo $isTestLoginPage
            ? '["copy", "cut", "drop"]'
            : '["paste", "copy", "cut", "drop"]'; ?>;

        [usernameInput, passwordInput].forEach((field) => {
            if (!field) return;
            blockedSensitiveEvents.forEach((eventName) => {
                field.addEventListener(eventName, blockSensitiveInputActions);
            });
        });

        if (togglePasswordBtn && passwordInput && passwordEye) {
            const eyeOpen = `<path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S3.732 16.057 2.458 12Z" /><path stroke-linecap="round" stroke-linejoin="round" d="M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z" />`;
            const eyeClosed = `<path stroke-linecap="round" stroke-linejoin="round" d="m3 3 18 18" /><path stroke-linecap="round" stroke-linejoin="round" d="M10.58 10.58a2 2 0 0 0 2.83 2.83" /><path stroke-linecap="round" stroke-linejoin="round" d="M9.88 5.09A10.94 10.94 0 0 1 12 5c4.477 0 8.268 2.943 9.542 7a11.84 11.84 0 0 1-2.255 3.592M6.228 6.228C4.483 7.382 3.182 9.173 2.458 12c1.274 4.057 5.064 7 9.542 7a9.82 9.82 0 0 0 4.182-.91" />`;

            const showPasswordWhileHolding = () => {
                passwordInput.type = "text";
                togglePasswordBtn.setAttribute("aria-label", "Release to hide password");
                passwordEye.innerHTML = eyeClosed;
            };

            const hidePasswordOnRelease = () => {
                passwordInput.type = "password";
                togglePasswordBtn.setAttribute("aria-label", "Press and hold to show password");
                passwordEye.innerHTML = eyeOpen;
            };

            togglePasswordBtn.addEventListener("mousedown", showPasswordWhileHolding);
            togglePasswordBtn.addEventListener("touchstart", showPasswordWhileHolding, { passive: true });
            togglePasswordBtn.addEventListener("mouseup", hidePasswordOnRelease);
            togglePasswordBtn.addEventListener("mouseleave", hidePasswordOnRelease);
            togglePasswordBtn.addEventListener("touchend", hidePasswordOnRelease);
            togglePasswordBtn.addEventListener("touchcancel", hidePasswordOnRelease);
            togglePasswordBtn.addEventListener("blur", hidePasswordOnRelease);
        }

        function setButtonLoading(button, loading, loadingText, defaultText) {
            if (!button) return;
            if (loading) {
                button.dataset.defaultText = defaultText;
                button.classList.add("btn-loading");
                button.disabled = true;
                button.textContent = loadingText;
            } else {
                button.classList.remove("btn-loading");
                button.disabled = false;
                button.textContent = button.dataset.defaultText || defaultText;
            }
        }

        const forgotPasswordModal = document.getElementById("forgotPasswordModal");
        const forgotPasswordUrl = <?php echo json_encode(APP_URL . '/network/api/auth/forgot-password-request.php', JSON_UNESCAPED_SLASHES); ?>;

        function openForgotModal() {
            if (!forgotPasswordModal) return;
            forgotPasswordModal.classList.remove("hidden");
            forgotPasswordModal.classList.add("flex");
            document.getElementById("forgotIdentifier")?.focus();
        }

        function closeForgotModal() {
            if (!forgotPasswordModal) return;
            forgotPasswordModal.classList.add("hidden");
            forgotPasswordModal.classList.remove("flex");
        }

        document.getElementById("forgotPasswordLink")?.addEventListener("click", () => openForgotModal());
        document.getElementById("forgotPasswordBackdrop")?.addEventListener("click", () => closeForgotModal());
        document.getElementById("forgotCancel")?.addEventListener("click", () => closeForgotModal());
        document.getElementById("forgotSubmit")?.addEventListener("click", async () => {
            const input = document.getElementById("forgotIdentifier");
            const identifier = (input && input.value) ? input.value.trim() : "";
            if (!identifier) {
                showToast("Enter your email or username.", "error");
                return;
            }
            const btn = document.getElementById("forgotSubmit");
            const prev = btn ? btn.textContent : "";
            if (btn) {
                btn.disabled = true;
                btn.textContent = "Sending…";
            }
            try {
                const fd = new FormData();
                fd.append("identifier", identifier);
                const response = await fetch(forgotPasswordUrl, { method: "POST", body: fd, credentials: "same-origin" });
                const result = await response.json().catch(() => ({}));
                showToast(result.message || "If an account matches, an administrator has been notified.", "success");
                closeForgotModal();
                if (input) input.value = "";
            } catch (err) {
                showToast("Could not send request. Try again later.", "error");
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = prev || "Notify admin";
                }
            }
        });

        const loginForm = document.getElementById("loginForm");
        if (loginForm) {
            loginForm.addEventListener("submit", async (event) => {
                event.preventDefault();

                const submitBtn = document.getElementById("submitBtn");
                setButtonLoading(submitBtn, true, "Signing In...", "Sign In");

                try {
                    const formData = new FormData(loginForm);
                    const response = await fetch(<?php echo json_encode(APP_URL . '/network/api/auth/login.php'); ?>, {
                        method: "POST",
                        body: formData,
                        credentials: "same-origin"
                    });
                    const result = await response.json();

                    if (response.ok && result.status === "success") {
                        showAlert("Login successful. Redirecting...", "success");
                        try {
                            sessionStorage.setItem("itsuite_login_transition", "1");
                        } catch (e) { /* ignore */ }
                        setTimeout(() => {
                            window.location.href = <?php echo json_encode(APP_INDEX . '?page=home'); ?>;
                        }, 420);
                        return;
                    }

                    if (response.status === 429) {
                        showAlert(result.message || "Your IP is blocked due to too many login attempts.", "error");
                        return;
                    }

                    showAlert(result.message || "Login failed", "error");
                } catch (error) {
                    showToast("Login failed. Please try again.", "error");
                } finally {
                    setButtonLoading(submitBtn, false, "Signing In...", "Sign In");
                }
            });
        }

        const logoutBtn = document.getElementById("logoutBtn");
        if (logoutBtn) {
            logoutBtn.addEventListener("click", async () => {
                setButtonLoading(logoutBtn, true, "Logging Out...", "Logout");

                try {
                    const response = await fetch(<?php echo json_encode(APP_URL . '/network/api/auth/logout.php'); ?>, {
                        method: "POST",
                        credentials: "same-origin"
                    });
                    const result = await response.json();

                    if (response.ok && result.status === "success") {
                        window.location.reload();
                        return;
                    }

                    showAlert(result.message || "Logout failed", "error");
                } catch (error) {
                    showAlert("Unable to reach logout API", "error");
                } finally {
                    setButtonLoading(logoutBtn, false, "Logging Out...", "Logout");
                }
            });
        }
    </script>
</body>
</html>
