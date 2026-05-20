<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../php/includes/single_session.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'status' => 'error',
        'message' => 'Method not allowed',
    ]);
    exit;
}

/**
 * End active auth session and clear session cookie.
 */
function itsuiteAuthEndSession(): void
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
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            (bool) $params['secure'],
            (bool) $params['httponly']
        );
    }

    session_destroy();
}

itsuiteAuthEndSession();

echo json_encode([
    'status' => 'success',
    'message' => 'Session ended successfully',
]);
