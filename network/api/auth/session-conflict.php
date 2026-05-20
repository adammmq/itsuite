<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../php/includes/single_session.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed']);
    exit;
}

$isAuthenticated = isset($_SESSION['is_authenticated']) && $_SESSION['is_authenticated'] === true;
if (!$isAuthenticated) {
    echo json_encode(['status' => 'success', 'authenticated' => false, 'pending' => false]);
    exit;
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    echo json_encode([
        'status' => 'error',
        'authenticated' => false,
        'pending' => false,
        'message' => 'Your account was logged in from another device. Please login again.',
    ]);
    exit;
}

$userId = isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : 0;
$conflict = $userId > 0 ? itsuiteSingleSessionReadConflict($userId) : null;

echo json_encode([
    'status' => 'success',
    'authenticated' => true,
    'pending' => is_array($conflict) && !empty($conflict['pending']),
    'conflict' => is_array($conflict) ? $conflict : null,
]);

