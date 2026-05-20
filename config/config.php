<?php
/**
 * IT Suite — main configuration
 */

if (!defined('APP_ROOT')) {
    define('APP_ROOT', dirname(__DIR__));
}

define('ENVIRONMENT', 'development');
define('DEBUG_MODE', true);

define('APP_NAME', 'IT Suite');
define('APP_VERSION', '1.0.0');

// Public base URL (auto-detect from document root) + front controller URL
if (!defined('APP_URL')) {
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? str_replace('\\', '/', $_SERVER['DOCUMENT_ROOT']) : '';
    $appRootReal = realpath(dirname(__DIR__));
    $appRoot = $appRootReal ? str_replace('\\', '/', $appRootReal) : str_replace('\\', '/', dirname(__DIR__));
    if ($docRoot !== '' && strpos($appRoot, $docRoot) === 0) {
        $baseUri = substr($appRoot, strlen($docRoot));
    } else {
        $baseUri = '/itsuite';
    }
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    define('APP_URL', $scheme . '://' . $host . rtrim($baseUri, '/'));
}
if (!defined('APP_INDEX')) {
    define('APP_INDEX', APP_URL . '/index.php');
}

define('DB_HOST', 'localhost');
define('DB_NAME', 'itsuiteqayyum');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_CHARSET', 'utf8mb4');

define('PHP_PATH', APP_ROOT . '/php');
define('ASSETS_PATH', APP_ROOT . '/assets');
define('UPLOADS_PATH', ASSETS_PATH . '/uploads');
define('CONFIG_PATH', APP_ROOT . '/config');

define('SMTP_HOST', 'smtp.gmail.com');
define('SMTP_PORT', 587);
define('SMTP_SECURE', 'tls');
define('SMTP_TRANSACTIONAL_FROM_EMAIL', 'noreply@localhost');

$defaultSmtpUsername = SMTP_TRANSACTIONAL_FROM_EMAIL;
$defaultSmtpPassword = '';
$defaultSmtpFromEmail = SMTP_TRANSACTIONAL_FROM_EMAIL;

$smtpUsername = $defaultSmtpUsername;
$smtpPassword = $defaultSmtpPassword;
$smtpFromEmail = $defaultSmtpFromEmail;

$companySettings = null;

try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ];
    $db = new PDO($dsn, DB_USER, DB_PASS, $options);
    $stmt = $db->query('SELECT company_email, company_app_pass FROM company WHERE id = 1 LIMIT 1');
    $companySettings = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($companySettings) {
        if (!empty($companySettings['company_email']) && trim($companySettings['company_email']) !== '') {
            $smtpUsername = trim($companySettings['company_email']);
        }
        if (!empty($companySettings['company_app_pass']) && trim($companySettings['company_app_pass']) !== '') {
            $smtpPassword = preg_replace('/\s+/', '', trim($companySettings['company_app_pass']));
        }
    }
} catch (PDOException $e) {
    $companySettings = null;
    if (DEBUG_MODE) {
        error_log('Could not fetch SMTP credentials from database: ' . $e->getMessage());
    }
} catch (Exception $e) {
    $companySettings = null;
    if (DEBUG_MODE) {
        error_log('Error fetching SMTP credentials: ' . $e->getMessage());
    }
}

// Optional overrides (e.g. Apache SetEnv, php.ini, or Windows env) when DB has no app password.
$envUser = getenv('IT_SUITE_SMTP_USER');
if (is_string($envUser) && trim($envUser) !== '') {
    $smtpUsername = trim($envUser);
}
$envPass = getenv('IT_SUITE_SMTP_PASSWORD');
if (is_string($envPass) && trim($envPass) !== '') {
    $smtpPassword = preg_replace('/\s+/', '', trim($envPass));
}

// Optional local file (not committed): copy config/smtp.local.example.php to smtp.local.php
$smtpLocalFile = __DIR__ . '/smtp.local.php';
if (is_file($smtpLocalFile)) {
    $local = include $smtpLocalFile;
    if (is_array($local)) {
        if (!empty($local['username'])) {
            $smtpUsername = trim((string) $local['username']);
        }
        if (!empty($local['password'])) {
            $smtpPassword = preg_replace('/\s+/', '', trim((string) $local['password']));
        }
    }
}

$smtpFromEmail = SMTP_TRANSACTIONAL_FROM_EMAIL;
define('SMTP_USERNAME', $smtpUsername);
define('SMTP_PASSWORD', $smtpPassword);
define('SMTP_FROM_EMAIL', $smtpFromEmail);
define('SMTP_FROM_NAME', APP_NAME);

date_default_timezone_set('UTC');

if (ENVIRONMENT === 'development' && DEBUG_MODE) {
    error_reporting(E_ALL);
    ini_set('display_errors', '1');
} else {
    error_reporting(0);
    ini_set('display_errors', '0');
}

if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.cookie_httponly', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.cookie_secure', '0');
}
