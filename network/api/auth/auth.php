<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../php/includes/single_session.php';

header('Content-Type: application/json');

$isAuthenticated = isset($_SESSION['is_authenticated']) && $_SESSION['is_authenticated'] === true;
if ($isAuthenticated && !itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    echo json_encode([
        'status' => 'error',
        'authenticated' => false,
        'message' => 'Your account was logged in from another device. Please login again.',
        'user' => null,
    ]);
    exit;
}

echo json_encode([
    'status' => 'success',
    'authenticated' => $isAuthenticated,
    'user' => $isAuthenticated
        ? [
            'username' => (string) ($_SESSION['username'] ?? ''),
            'user_id' => (string) ($_SESSION['user_id'] ?? '')
        ]
        : null
]);
