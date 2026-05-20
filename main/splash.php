<?php
declare(strict_types=1);

$scriptDir = str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/'));
$scriptDir = rtrim($scriptDir, '/');
$baseDir = preg_replace('#/main$#', '', $scriptDir) ?: '';
$loginUrl = $baseDir . '/main/index.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IT Suite</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='12' fill='%2304060d'/%3E%3Cpath d='M32 8l18 8v12c0 14-8 24-18 28-10-4-18-14-18-28V16l18-8z' fill='%233454ff'/%3E%3Crect x='24' y='29' width='16' height='14' rx='2' fill='white'/%3E%3Cpath d='M27 29v-3a5 5 0 0 1 10 0v3' fill='none' stroke='white' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E">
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
        @keyframes fadeOut {
            from { opacity: 1; }
            to { opacity: 0; }
        }
        @keyframes slideIn {
            from { opacity: 0; transform: translateY(16px); }
            to { opacity: 1; transform: translateY(0); }
        }
        @keyframes speedLines {
            0% { transform: translateX(-100%); }
            100% { transform: translateX(100%); }
        }
        body {
            background: #030304;
            background-image: radial-gradient(ellipse 100% 80% at 50% 0%, rgba(124, 58, 237, 0.4), transparent 50%),
                linear-gradient(165deg, #0c0618 0%, #030304 45%, #050308 100%);
        }
        .fade-out { animation: fadeOut 0.5s ease-out forwards; }
        .slide-in { animation: slideIn 0.7s ease-out forwards; }
        .speed-line { animation: speedLines 2s linear infinite; }
        .racing-line {
            position: absolute;
            width: 2px;
            background: linear-gradient(to bottom, transparent, rgba(255, 255, 255, 0.3), transparent);
        }
    </style>
</head>
<body class="min-h-screen flex items-center justify-center relative overflow-hidden text-white">
    <div class="racing-line left-1/4 top-0 bottom-0 opacity-30"></div>
    <div class="racing-line left-1/2 top-0 bottom-0 opacity-30"></div>
    <div class="racing-line left-3/4 top-0 bottom-0 opacity-30"></div>

    <div class="absolute inset-0 overflow-hidden">
        <div class="speed-line absolute top-1/4 w-full h-1 bg-gradient-to-r from-transparent via-white to-transparent opacity-35"></div>
        <div class="speed-line absolute top-2/4 w-full h-1 bg-gradient-to-r from-transparent via-white to-transparent opacity-25" style="animation-delay:0.5s;"></div>
        <div class="speed-line absolute top-3/4 w-full h-1 bg-gradient-to-r from-transparent via-white to-transparent opacity-35" style="animation-delay:1s;"></div>
    </div>

    <div class="relative z-10 text-center slide-in">
        <h1 class="text-4xl md:text-5xl font-semibold tracking-wide">IT Suite</h1>
        <p class="mt-2 text-purple-200/80 tracking-[0.2em] text-xs md:text-sm uppercase">Secure · Unified</p>
        <div class="w-28 h-px bg-white/40 mx-auto mt-5 mb-8"></div>

        <div class="text-3xl font-light mb-4" id="loadingPercent">0%</div>
        <div class="w-64 h-1 bg-purple-950/60 rounded-full mx-auto overflow-hidden border border-purple-500/30">
            <div id="progressBar" class="h-full rounded-full transition-all duration-100" style="width:0%; background: linear-gradient(90deg, #6d28d9, #c084fc, #7c3aed);"></div>
        </div>
    </div>

    <script>
        let progress = 0;
        const duration = 2200;
        const interval = 50;
        const increment = (interval / duration) * 100;

        const progressBar = document.getElementById("progressBar");
        const loadingPercent = document.getElementById("loadingPercent");

        const timer = setInterval(() => {
            progress += increment;
            if (progress >= 100) {
                progress = 100;
                clearInterval(timer);
                document.body.classList.add("fade-out");
                setTimeout(() => {
                    window.location.href = <?php echo json_encode($loginUrl); ?>;
                }, 500);
            }
            progressBar.style.width = progress + "%";
            loadingPercent.textContent = Math.round(progress) + "%";
        }, interval);
    </script>
</body>
</html>
