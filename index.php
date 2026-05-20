<?php
/**
 * IT Suite — application router (index.php?page=…)
 */
declare(strict_types=1);

require_once __DIR__ . '/config/config.php';
require_once __DIR__ . '/php/includes/autoload.php';
require_once __DIR__ . '/php/includes/functions.php';
require_once __DIR__ . '/php/includes/single_session.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

/**
 * Render centralized error page from /error/error.php
 */
function renderAppError(int $statusCode = 500): void
{
    static $isRendering = false;
    if ($isRendering) {
        http_response_code($statusCode);
        echo 'HTTP Error ' . $statusCode;
        exit;
    }
    $isRendering = true;
    http_response_code($statusCode);
    $_GET['code'] = (string) $statusCode;
    $errorPage = __DIR__ . '/error/error.php';
    if (is_file($errorPage)) {
        require $errorPage;
    } else {
        echo 'HTTP Error ' . $statusCode;
    }
    exit;
}

$page = isset($_GET['page']) ? sanitize((string) $_GET['page']) : 'splash';

if (isset($_SESSION['is_authenticated']) && $_SESSION['is_authenticated'] === true && !itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    if ($page !== 'login') {
        header('Location: ' . APP_INDEX . '?page=login', true, 302);
        exit;
    }
}

// Pages only admins can access
$adminOnlyPages = ['expenses', 'expense-category', 'storage', 'report', 'settings', 'users', 'invite-user', 'vault-password', 'reporting'];
if (isset($_SESSION['user_id']) && in_array($page, $adminOnlyPages, true) && !isCurrentUserAdmin()) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

// Staff whitelist — non-admin users may only visit these pages
$staffAllowedPages = ['splash', 'login', 'test-login', 'error', 'no-network', 'home', 'attendance', 'attandance', 'file-manager', 'profile'];
if (isset($_SESSION['user_id']) && !isCurrentUserAdmin() && !in_array($page, $staffAllowedPages, true)) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

switch ($page) {
    case 'splash':
        $f = __DIR__ . '/main/splash.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'login':
        $f = __DIR__ . '/main/index.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'test-login':
        $f = __DIR__ . '/main/test-login.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'error':
        $code = isset($_GET['code']) ? (int) $_GET['code'] : 404;
        renderAppError($code);
        break;
    case 'home':
        $f = __DIR__ . '/main/dashboard.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'vault-password':
        $f = __DIR__ . '/main/vault-password.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'reporting':
        $f = __DIR__ . '/main/reporting.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'security-monitor':
        $f = __DIR__ . '/main/security-monitor.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'audit-log':
        header('Location: ' . APP_INDEX . '?page=security-monitor&tab=audit', true, 302);
        exit;
    case 'error-log':
        header('Location: ' . APP_INDEX . '?page=security-monitor&tab=errors', true, 302);
        exit;
    case 'attendance':
    case 'attandance':
        $f = __DIR__ . '/main/attendance.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'file-manager':
        $f = __DIR__ . '/main/file-manager.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'no-network':
        $f = __DIR__ . '/main/no-network.php';
        is_file($f) ? include $f : renderAppError(404);
        break;
    case 'product':
    case 'category':
    case 'inventory':
    case 'transaction':
    case 'discount':
    case 'customer':
    case 'report':
    case 'expenses':
    case 'expense-category':
    case 'storage':
    case 'settings':
    case 'profile':
    case 'invite-user':
    case 'users':
    case 'role-permission':
    case 'invoice':
    case 'invoice-public':
    case 'invoice-pdf-test':
        $file = __DIR__ . '/main/' . $page . '.php';
        if (is_file($file)) {
            include $file;
        } else {
            renderAppError(404);
        }
        break;
    default:
        renderAppError(404);
}
