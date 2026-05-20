<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../php/includes/single_session.php';

/**
 * Clear session and cookie (shared by GET redirect and POST JSON).
 */
function itsuite_auth_logout_clear(): void
{
    $userId = isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : 0;
    $sessionToken = isset($_SESSION['single_session_token']) ? (string) $_SESSION['single_session_token'] : null;
    if ($userId > 0) {
        itsuiteSingleSessionClearToken($userId, $sessionToken);
        itsuiteSingleSessionClearConflict($userId);
    }

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
    }

    session_destroy();
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($method === 'GET') {
    require_once __DIR__ . '/../../../config/config.php';
    itsuite_auth_logout_clear();
    header('Location: ' . APP_INDEX . '?page=login', true, 302);
    exit;
}

header('Content-Type: application/json');

if ($method !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'status' => 'error',
        'message' => 'Method not allowed'
    ]);
    exit;
}

itsuite_auth_logout_clear();

echo json_encode([
    'status' => 'success',
    'message' => 'Logged out successfully'
]);
