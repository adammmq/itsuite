<?php
declare(strict_types=1);

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';
require_once __DIR__ . '/../../../php/includes/single_session.php';
require_once __DIR__ . '/../../../php/includes/secure_file_manager.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

function sfmApiRequireAuth(): int
{
    if (!isset($_SESSION['user_id']) || !itsuiteSingleSessionIsCurrentValid()) {
        if (!itsuiteSingleSessionIsCurrentValid()) {
            itsuiteSingleSessionDestroyCurrentSession();
        }
        http_response_code(401);
        jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
    }
    return (int) $_SESSION['user_id'];
}

function sfmApiRequirePost(): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        jsonResponse(['status' => 'error', 'message' => 'Method not allowed'], 405);
    }
}

function sfmApiRequireCsrf(): void
{
    $token = trim((string) ($_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    if (!verifyCSRFToken($token)) {
        http_response_code(403);
        jsonResponse(['status' => 'error', 'message' => 'Invalid security token'], 403);
    }
}
