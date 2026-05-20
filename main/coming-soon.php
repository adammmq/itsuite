<?php
/**
 * Placeholder for sidebar modules not yet implemented.
 */
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/autoload.php';
require_once __DIR__ . '/../php/includes/functions.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

$pageKey = isset($_GET['page']) ? (string) $_GET['page'] : 'home';
$labels = [
    'vault-password' => 'Vault Password',
    'file-manager' => 'File Manager',
    'attendance' => 'Attendance',
    'reporting' => 'Reporting',
];
$pageTitle = $labels[$pageKey] ?? 'Module';

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>
<main class="main-content flex-1" id="mainContent">
    <div class="px-6 pb-8 pt-0">
        <h1 class="text-2xl font-bold mb-2 bg-gradient-to-r from-white via-purple-200 to-purple-400 bg-clip-text text-transparent"><?php echo htmlspecialchars($pageTitle, ENT_QUOTES, 'UTF-8'); ?></h1>
        <p class="text-zinc-400">This module is not available yet.</p>
    </div>
</main>
<?php
include __DIR__ . '/../footer/footer.php';
