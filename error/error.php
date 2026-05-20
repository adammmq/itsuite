<?php
/**
 * Single HTTP error page (FAA-style layout; IT Suite links via APP_INDEX).
 */
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';

$companySettings = [];
try {
    $db = Database::getInstance()->getConnection();
    $stmt = $db->query("SELECT company_name, system_name, company_logo, company_favicon FROM company WHERE id = 1 LIMIT 1");
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (is_array($row)) {
        $companySettings = $row;
    }
} catch (Throwable $e) {
    $companySettings = [];
}

$systemName = !empty($companySettings['company_name'])
    ? htmlspecialchars((string) $companySettings['company_name'], ENT_QUOTES, 'UTF-8')
    : (!empty($companySettings['system_name'])
        ? htmlspecialchars((string) $companySettings['system_name'], ENT_QUOTES, 'UTF-8')
        : htmlspecialchars(APP_NAME, ENT_QUOTES, 'UTF-8'));

$securityFavicon = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='12' fill='%2304060d'/%3E%3Cpath d='M32 8l18 8v12c0 14-8 24-18 28-10-4-18-14-18-28V16l18-8z' fill='%233454ff'/%3E%3Crect x='24' y='29' width='16' height='14' rx='2' fill='white'/%3E%3Cpath d='M27 29v-3a5 5 0 0 1 10 0v3' fill='none' stroke='white' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E";
$faviconUrl = $securityFavicon;
if (!empty($companySettings['company_favicon'])) {
    $fp = trim((string) $companySettings['company_favicon']);
    if ($fp !== '') {
        if (strpos($fp, 'assets/') === 0) {
            $faviconUrl = strpos($fp, 'http') === 0 ? $fp : APP_URL . '/' . ltrim($fp, '/');
        } elseif (!preg_match('/^https?:\/\//', $fp)) {
            $faviconUrl = APP_URL . '/assets/uploads/storage/favicon/' . $fp;
        } else {
            $faviconUrl = $fp;
        }
    }
}

$logoUrl = APP_URL . '/assets/uploads/storage/logo/logo.png';
if (!empty($companySettings['company_logo'])) {
    $lp = trim((string) $companySettings['company_logo']);
    if ($lp !== '') {
        if (strpos($lp, 'assets/') === 0) {
            $logoUrl = strpos($lp, 'http') === 0 ? $lp : APP_URL . '/' . ltrim($lp, '/');
        } elseif (!preg_match('/^https?:\/\//', $lp)) {
            $logoUrl = APP_URL . '/assets/uploads/storage/logo/' . $lp;
        } else {
            $logoUrl = $lp;
        }
    }
}

$errorCode = isset($_GET['code']) ? (int) $_GET['code'] : 404;
$allowed = [400, 401, 403, 404, 405, 408, 429, 500, 503];
if (!in_array($errorCode, $allowed, true)) {
    $errorCode = 404;
}
http_response_code($errorCode);

$errorMessages = [
    400 => ['title' => 'Bad Request', 'message' => 'The request could not be understood by the server.', 'description' => 'Your browser sent a request that this server could not understand.'],
    401 => ['title' => 'Unauthorized', 'message' => 'You are not authorized to access this resource.', 'description' => 'Please log in with valid credentials to continue.'],
    403 => ['title' => 'Forbidden', 'message' => 'You do not have permission to access this resource.', 'description' => 'Access to this resource is restricted.'],
    404 => ['title' => 'Page Not Found', 'message' => 'The page you are looking for could not be found.', 'description' => 'The page you requested may have been moved, deleted, or does not exist.'],
    405 => ['title' => 'Method Not Allowed', 'message' => 'The request method is not allowed for this resource.', 'description' => 'The HTTP method used is not supported for this endpoint.'],
    408 => ['title' => 'Request Timeout', 'message' => 'The server timed out waiting for the request.', 'description' => 'Please try again.'],
    429 => ['title' => 'Too Many Requests', 'message' => 'You have sent too many requests in a short time.', 'description' => 'Please wait and try again.'],
    500 => ['title' => 'Internal Server Error', 'message' => 'Something went wrong on our end.', 'description' => 'We are experiencing technical difficulties. Please try again later.'],
    503 => ['title' => 'Service Unavailable', 'message' => 'The service is temporarily unavailable.', 'description' => 'We are currently performing maintenance. Please check back soon.'],
];
$error = $errorMessages[$errorCode] ?? $errorMessages[404];

$loginUrl = APP_INDEX . '?page=login';
$homeUrl = APP_INDEX . '?page=home';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo $errorCode; ?> - <?php echo htmlspecialchars($error['title'], ENT_QUOTES, 'UTF-8'); ?> | <?php echo $systemName; ?></title>
    <link rel="icon" type="image/svg+xml" href="<?php echo htmlspecialchars($faviconUrl, ENT_QUOTES, 'UTF-8'); ?>">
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
    <link rel="stylesheet" href="<?php echo htmlspecialchars(APP_URL . '/theme/dark/theme.css', ENT_QUOTES, 'UTF-8'); ?>">
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>body{font-family:'Manrope',sans-serif;}</style>
</head>
<body class="min-h-screen flex items-center justify-center relative overflow-hidden text-white" style="background:#030304;background-image:radial-gradient(ellipse 90% 70% at 50% 0%, rgba(124,58,237,0.45), transparent 55%), linear-gradient(165deg,#0c0618 0%,#030304 50%,#08050f 100%);">
    <div class="relative z-10 w-full max-w-2xl px-6 text-center">
        <h1 class="text-8xl sm:text-9xl font-bold mb-4 bg-gradient-to-b from-white via-purple-100 to-purple-400 bg-clip-text text-transparent" style="filter:drop-shadow(0 0 24px rgba(168,85,247,0.45));"><?php echo $errorCode; ?></h1>
        <h2 class="text-3xl font-bold text-white mb-4"><?php echo htmlspecialchars($error['title'], ENT_QUOTES, 'UTF-8'); ?></h2>
        <p class="text-xl text-gray-300 mb-2"><?php echo htmlspecialchars($error['message'], ENT_QUOTES, 'UTF-8'); ?></p>
        <p class="text-gray-400 mb-8"><?php echo htmlspecialchars($error['description'], ENT_QUOTES, 'UTF-8'); ?></p>
        <div class="flex flex-col sm:flex-row gap-4 justify-center">
            <a href="<?php echo htmlspecialchars($loginUrl, ENT_QUOTES, 'UTF-8'); ?>" class="itsuite-gradient-btn inline-block px-8 py-3 font-bold rounded-lg shadow-lg shadow-purple-900/50">Go Back to Login</a>
            <a href="<?php echo htmlspecialchars($homeUrl, ENT_QUOTES, 'UTF-8'); ?>" class="px-8 py-3 bg-zinc-900 text-white font-bold rounded-lg border border-purple-800/50 hover:bg-zinc-800">Go Home</a>
        </div>
        <div class="mt-12">
            <img src="<?php echo htmlspecialchars($logoUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="" class="w-24 mx-auto opacity-60" onerror="this.src='<?php echo htmlspecialchars($securityFavicon, ENT_QUOTES, 'UTF-8'); ?>'">
        </div>
        <p class="text-sm text-purple-300/70 mt-6 uppercase tracking-widest"><?php echo htmlspecialchars(APP_NAME, ENT_QUOTES, 'UTF-8'); ?></p>
    </div>
</body>
</html>
