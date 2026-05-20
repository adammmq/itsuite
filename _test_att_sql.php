<?php
require __DIR__ . '/config/config.php';
require __DIR__ . '/config/database.php';

// Load only DB helpers from attendance without session redirect
$code = file_get_contents(__DIR__ . '/main/attendance.php');
preg_match('/function attBootstrap.*?^}/ms', $code, $m1);
preg_match('/function attMigrateSchema.*?^}/ms', $code, $m2);
preg_match('/function attTableExists.*?^}/ms', $code, $m3);
eval($m3[0] . "\n" . $m2[0] . "\n" . $m1[0]);

$db = Database::getInstance()->getConnection();
attBootstrap($db);

$w = '1=1 AND al.user_id = ?';
$params = [1];
$cStmt = $db->prepare("SELECT COUNT(*) FROM attendance_logs al WHERE {$w}");
$cStmt->execute($params);
echo 'count=' . $cStmt->fetchColumn() . PHP_EOL;

foreach ($db->query('SHOW COLUMNS FROM attendance_logs')->fetchAll(PDO::FETCH_COLUMN) as $col) {
    if (in_array($col, ['distance_m', 'security_flags', 'source'], true)) {
        echo "has {$col}\n";
    }
}
