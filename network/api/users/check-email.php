<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/config.php';
require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/../../../php/includes/functions.php';
require_once __DIR__ . '/../../../php/includes/single_session.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    jsonResponse(['status' => 'error', 'message' => 'Method not allowed'], 405);
}

if (!isset($_SESSION['user_id']) || !isCurrentUserAdmin()) {
    jsonResponse(['status' => 'error', 'message' => 'Unauthorized'], 401);
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    jsonResponse(['status' => 'error', 'message' => 'Session expired'], 401);
}

$email = isset($_GET['email']) ? trim((string) $_GET['email']) : '';
if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    jsonResponse(['status' => 'success', 'exists' => false, 'valid' => false], 200);
}

try {
    $db = Database::getInstance()->getConnection();
    $stmt = $db->prepare('SELECT user_id FROM users WHERE email = :email LIMIT 1');
    $stmt->execute([':email' => $email]);
    $exists = (bool) $stmt->fetch(PDO::FETCH_ASSOC);
    jsonResponse([
        'status' => 'success',
        'exists' => $exists,
        'valid' => true,
    ], 200);
} catch (Throwable $e) {
    jsonResponse(['status' => 'error', 'message' => 'Failed to check email'], 500);
}

