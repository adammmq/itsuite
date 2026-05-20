<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';

$homeUrl = APP_INDEX . '?page=home';
$loginUrl = APP_INDEX . '?page=login';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>No Network | <?php echo htmlspecialchars(APP_NAME, ENT_QUOTES, 'UTF-8'); ?></title>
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
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        body {
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            font-family: "Manrope", system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
            color: #f4f4f5;
            background:
                radial-gradient(ellipse 90% 70% at 50% 0%, rgba(124, 58, 237, 0.45), transparent 55%),
                linear-gradient(165deg, #0c0618 0%, #030304 50%, #08050f 100%);
            padding: 1.5rem;
            overflow: hidden;
        }
        .network-card {
            width: min(540px, 100%);
            border-radius: 1rem;
            border: 1px solid rgba(168, 85, 247, 0.35);
            background: rgba(24, 24, 31, 0.88);
            box-shadow: 0 24px 56px rgba(0, 0, 0, 0.45);
            backdrop-filter: blur(12px) saturate(1.15);
            -webkit-backdrop-filter: blur(12px) saturate(1.15);
            padding: 1.5rem;
        }
        .status-dot {
            width: 10px;
            height: 10px;
            border-radius: 999px;
            background: #f97316;
            box-shadow: 0 0 16px rgba(249, 115, 22, 0.75);
            display: inline-block;
            margin-right: 0.55rem;
        }
        .network-status.online .status-dot {
            background: #10b981;
            box-shadow: 0 0 16px rgba(16, 185, 129, 0.75);
        }
    </style>
</head>
<body>
    <section class="network-card">
        <div class="inline-flex items-center text-xs uppercase tracking-[0.12em] text-purple-200/90 bg-purple-500/20 border border-purple-300/35 rounded-full px-3 py-1 mb-4">
            Connection Error
        </div>
        <h1 class="text-3xl font-bold mb-3 text-purple-50">No internet connection</h1>
        <p class="text-sm text-zinc-300 leading-relaxed mb-5">
            Your network seems offline or very slow. This page will automatically reload once internet is back.
        </p>

        <div id="networkStatusBox" class="network-status rounded-lg border border-white/15 bg-white/5 px-4 py-3 text-sm text-zinc-200 mb-5">
            <span class="status-dot"></span>
            <span id="networkStatusText">Waiting for network...</span>
        </div>

        <div class="flex flex-wrap gap-3">
            <button id="reloadNowBtn" type="button" class="px-4 py-2.5 rounded-lg bg-[#000080] hover:bg-[#0000a0] text-white text-sm font-semibold transition-colors">
                Reload now
            </button>
            <a href="<?php echo htmlspecialchars($homeUrl, ENT_QUOTES, 'UTF-8'); ?>" class="px-4 py-2.5 rounded-lg bg-zinc-700 hover:bg-zinc-600 text-white text-sm font-semibold transition-colors">
                Go home
            </a>
            <a href="<?php echo htmlspecialchars($loginUrl, ENT_QUOTES, 'UTF-8'); ?>" class="px-4 py-2.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-white text-sm font-semibold transition-colors">
                Go login
            </a>
        </div>
    </section>

    <script>
        (function () {
            var statusBox = document.getElementById("networkStatusBox");
            var statusText = document.getElementById("networkStatusText");
            var reloadBtn = document.getElementById("reloadNowBtn");
            var heartbeatUrl = <?php echo json_encode(APP_URL . '/theme/dark/theme.css?network_probe=1', JSON_UNESCAPED_SLASHES); ?>;
            var checking = false;

            function setStatus(isOnline, message) {
                if (!statusBox || !statusText) return;
                statusBox.classList.toggle("online", isOnline);
                statusText.textContent = message;
            }

            async function probeNetwork() {
                if (checking) return;
                checking = true;
                try {
                    var controller = new AbortController();
                    var timeoutId = setTimeout(function () {
                        controller.abort();
                    }, 5000);
                    var res = await fetch(heartbeatUrl, {
                        method: "GET",
                        cache: "no-store",
                        credentials: "same-origin",
                        signal: controller.signal
                    });
                    clearTimeout(timeoutId);
                    if (res.ok) {
                        setStatus(true, "Network back online. Reloading...");
                        setTimeout(function () {
                            window.location.reload();
                        }, 350);
                        return;
                    }
                    setStatus(false, "Still offline or network unstable.");
                } catch (err) {
                    setStatus(false, "Still offline or network unstable.");
                } finally {
                    checking = false;
                }
            }

            reloadBtn?.addEventListener("click", function () {
                window.location.reload();
            });

            window.addEventListener("online", function () {
                setStatus(true, "Internet detected. Reloading...");
                setTimeout(function () {
                    window.location.reload();
                }, 350);
            });

            window.addEventListener("offline", function () {
                setStatus(false, "No internet connection.");
            });

            if (navigator.onLine) {
                setStatus(true, "Internet detected. Checking reachability...");
            } else {
                setStatus(false, "No internet connection.");
            }

            setInterval(probeNetwork, 4000);
            probeNetwork();
        })();
    </script>
</body>
</html>
