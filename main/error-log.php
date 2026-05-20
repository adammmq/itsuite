<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!isCurrentUserAdmin()) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

$pageTitle = 'Error Log';
$entries = [];
$maxRows = 500;
$loadError = '';

try {
    $db = Database::getInstance()->getConnection();
    $stmt = $db->prepare(
        'SELECT id, type, module, data
         FROM error_log
         ORDER BY id DESC
         LIMIT :limit_rows'
    );
    $stmt->bindValue(':limit_rows', $maxRows, PDO::PARAM_INT);
    $stmt->execute();
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];

    foreach ($rows as $row) {
        $type = trim((string) ($row['type'] ?? 'SYSTEM'));
        $module = trim((string) ($row['module'] ?? 'app'));
        $rawData = (string) ($row['data'] ?? '');

        $time = '';
        $message = $rawData;
        $context = '';

        $decoded = json_decode($rawData, true);
        if (is_array($decoded)) {
            $time = trim((string) ($decoded['timestamp'] ?? $decoded['time'] ?? ''));
            $message = trim((string) ($decoded['message'] ?? $decoded['error'] ?? ''));
            if ($message === '') {
                $message = $rawData;
            }

            if (array_key_exists('context', $decoded)) {
                $ctx = $decoded['context'];
                if (is_array($ctx) || is_object($ctx)) {
                    $encodedCtx = json_encode($ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
                    $context = is_string($encodedCtx) ? $encodedCtx : '';
                } else {
                    $context = trim((string) $ctx);
                }
            } else {
                $encodedCtx = json_encode($decoded, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
                $context = is_string($encodedCtx) ? $encodedCtx : '';
            }
        }

        $entries[] = [
            'time' => $time,
            'source' => strtoupper($module !== '' ? $module : $type),
            'message' => $message !== '' ? $message : '-',
            'context' => $context,
        ];
    }

    // Query is DESC to get latest first; reverse for natural old -> new reading.
    if ($entries !== []) {
        $entries = array_reverse($entries);
    }
} catch (Throwable $e) {
    $loadError = $e->getMessage();
    $entries = [];

    if (function_exists('writeAuthErrorLog')) {
        writeAuthErrorLog('Failed to load error_log table in error-log page.', [
            'error' => $e->getMessage(),
        ]);
    } else {
        error_log('error-log.php: ' . $e->getMessage());
    }
}

if (count($entries) > $maxRows) {
    $entries = array_slice($entries, -$maxRows);
}

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <div class="mb-6">
            <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">Error Log</h1>
            <p class="text-gray-600 dark:text-gray-400">System and API error entries from database table <code>error_log</code></p>
        </div>

        <section class="rounded-xl border border-white/10 bg-white/[0.03] backdrop-blur-xl p-4 sm:p-6">
            <?php if ($loadError !== ''): ?>
                <p class="text-sm text-red-400">Failed to load data from table <code>error_log</code>.</p>
                <p class="mt-1 text-xs text-zinc-500"><?php echo htmlspecialchars($loadError, ENT_QUOTES, 'UTF-8'); ?></p>
            <?php elseif ($entries === []): ?>
                <p class="text-sm text-zinc-400">No error entries found in table <code>error_log</code>.</p>
            <?php else: ?>
                <div class="mb-3 text-xs text-zinc-500">
                    Showing latest <?php echo (int) count($entries); ?> entries.
                </div>
                <div class="max-h-[70vh] overflow-auto rounded-lg border border-zinc-700 bg-zinc-950/80">
                    <table class="min-w-full text-xs">
                        <thead class="sticky top-0 bg-zinc-900/95 backdrop-blur border-b border-zinc-700">
                            <tr>
                                <th class="px-3 py-2 text-left font-semibold text-zinc-300 uppercase tracking-wide">Time</th>
                                <th class="px-3 py-2 text-left font-semibold text-zinc-300 uppercase tracking-wide">Source</th>
                                <th class="px-3 py-2 text-left font-semibold text-zinc-300 uppercase tracking-wide">Message</th>
                                <th class="px-3 py-2 text-left font-semibold text-zinc-300 uppercase tracking-wide">Context</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-zinc-800">
                            <?php foreach ($entries as $entry): ?>
                                <tr class="align-top hover:bg-zinc-900/40">
                                    <td class="px-3 py-2 whitespace-nowrap text-zinc-400"><?php echo htmlspecialchars((string) ($entry['time'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 whitespace-nowrap">
                                        <span class="inline-flex px-2 py-0.5 rounded-full bg-zinc-800 text-zinc-200 border border-zinc-700">
                                            <?php echo htmlspecialchars((string) ($entry['source'] ?? 'SYSTEM'), ENT_QUOTES, 'UTF-8'); ?>
                                        </span>
                                    </td>
                                    <td class="px-3 py-2 text-zinc-100"><?php echo htmlspecialchars((string) ($entry['message'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="px-3 py-2 text-zinc-300">
                                        <?php if (!empty($entry['context'])): ?>
                                            <pre class="whitespace-pre-wrap break-words text-[11px] leading-5 m-0 font-mono"><?php echo htmlspecialchars((string) $entry['context'], ENT_QUOTES, 'UTF-8'); ?></pre>
                                        <?php else: ?>
                                            <span class="text-zinc-600">-</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </section>
    </div>
</main>

<?php include __DIR__ . '/../footer/footer.php'; ?>

