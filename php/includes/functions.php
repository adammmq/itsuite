<?php
/**
 * Global Helper Functions
 * 
 * Common utility functions used throughout the application.
 */

/**
 * Sanitize input data
 */
function sanitize($data) {
    if (is_array($data)) {
        return array_map('sanitize', $data);
    }
    return htmlspecialchars(strip_tags(trim($data)), ENT_QUOTES, 'UTF-8');
}

/**
 * Generate CSRF token
 */
function generateCSRFToken() {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Verify CSRF token
 */
function verifyCSRFToken($token) {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

/**
 * Redirect to URL
 */
function redirect($url) {
    header("Location: " . $url);
    exit();
}

/**
 * Return JSON response
 */
function jsonResponse($data, $statusCode = 200) {
    // Clear any output buffers
    while (ob_get_level()) {
        ob_end_clean();
    }
    
    http_response_code($statusCode);
    header('Content-Type: application/json');
    echo json_encode($data);
    exit();
}

/**
 * Insert audit log entry
 * 
 * @param int $userId User ID performing the action
 * @param string $module Module name (login, logout, category, company, customers, product, discount, transaction)
 * @param string $action Action performed
 * @param string $description Description of the action
 * @return bool True on success, false on failure
 */
function insertAuditLog($userId, $module, $action, $description) {
    try {
        require_once __DIR__ . '/../../config/database.php';
        $db = Database::getInstance()->getConnection();
        
        $stmt = $db->prepare("
            INSERT INTO audit_logs (user_id, module, action, description, created_at)
            VALUES (?, ?, ?, ?, NOW())
        ");
        
        $stmt->execute([$userId, $module, $action, $description]);
        return true;
    } catch (PDOException $e) {
        error_log("Failed to insert audit log: " . $e->getMessage());
        return false;
    }
}

/**
 * Load users.role into the session when logged in but role is missing (e.g. before this feature or stale session).
 */
function syncSessionRoleFromDatabase() {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    if (!isset($_SESSION['user_id']) || isset($_SESSION['role'])) {
        return;
    }
    try {
        require_once __DIR__ . '/../../config/database.php';
        $db = Database::getInstance()->getConnection();
        $stmt = $db->prepare("SELECT role FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([(int) $_SESSION['user_id']]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        $_SESSION['role'] = (!empty($row['role'])) ? $row['role'] : 'staff';
    } catch (Throwable $e) {
        $_SESSION['role'] = 'staff';
    }
}

/**
 * Whether the current user has full (Admin) access. Non-admin roles (e.g. staff, user) are restricted in UI and routing.
 */
function isCurrentUserAdmin() {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    syncSessionRoleFromDatabase();
    return strtolower(trim((string)($_SESSION['role'] ?? ''))) === 'admin';
}

/**
 * Format any date/time into app-wide Malaysia 12-hour display.
 *
 * @param mixed $value String/int/DateTime-compatible value.
 * @param string|null $format Optional PHP date format override.
 */
function formatAppDateTime($value, ?string $format = null): string {
    if ($value === null || $value === '') {
        return '-';
    }
    $timestamp = is_numeric($value) ? (int) $value : strtotime((string) $value);
    if ($timestamp === false || $timestamp <= 0) {
        return '-';
    }
    $useFormat = $format ?? (defined('APP_DATETIME_DISPLAY_FORMAT') ? APP_DATETIME_DISPLAY_FORMAT : 'M d, Y h:i A');
    return date($useFormat, $timestamp);
}

/**
 * Format a time value into app-wide 12-hour time.
 *
 * @param mixed $value String/int/DateTime-compatible value.
 */
function formatAppTime($value): string {
    if ($value === null || $value === '') {
        return '-';
    }
    $timestamp = is_numeric($value) ? (int) $value : strtotime((string) $value);
    if ($timestamp === false || $timestamp <= 0) {
        return '-';
    }
    $timeFormat = defined('APP_TIME_DISPLAY_FORMAT') ? APP_TIME_DISPLAY_FORMAT : 'h:i A';
    return date($timeFormat, $timestamp);
}

/**
 * Whether an IP is private, reserved, or loopback (not a routable public client IP).
 */
function isPrivateOrLoopbackIp(string $ip): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return true;
    }
    return filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    ) === false;
}

/**
 * Normalize IP for storage/display (unmap IPv4-mapped IPv6, canonicalize via inet_*).
 */
function normalizeClientIp(string $ip): string
{
    $ip = trim($ip);
    if ($ip === '') {
        return '';
    }

    if (preg_match('/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i', $ip, $m)) {
        $ip = $m[1];
    }

    $packed = @inet_pton($ip);
    if ($packed !== false) {
        $canonical = @inet_ntop($packed);
        if (is_string($canonical) && $canonical !== '') {
            return $canonical;
        }
    }

    return $ip;
}

/**
 * Pick the best client IP from a comma-separated forwarded header value.
 */
function pickIpFromForwardedList(string $raw): string
{
    $parts = array_map('trim', explode(',', $raw));
    $fallback = '';

    foreach ($parts as $part) {
        if ($part === '') {
            continue;
        }
        $candidate = normalizeClientIp($part);
        if (!filter_var($candidate, FILTER_VALIDATE_IP)) {
            continue;
        }
        if ($fallback === '') {
            $fallback = $candidate;
        }
        if (!isPrivateOrLoopbackIp($candidate)) {
            return $candidate;
        }
    }

    return $fallback;
}

/**
 * Resolve the real client IP from proxy headers and REMOTE_ADDR (accurate, full address).
 */
function getClientIpAddress(): string
{
    $headerKeys = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_TRUE_CLIENT_IP',
        'HTTP_X_REAL_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_CLUSTER_CLIENT_IP',
        'HTTP_CLIENT_IP',
        'HTTP_FORWARDED',
    ];

    foreach ($headerKeys as $key) {
        $raw = trim((string) ($_SERVER[$key] ?? ''));
        if ($raw === '') {
            continue;
        }

        if ($key === 'HTTP_X_FORWARDED_FOR' || $key === 'HTTP_FORWARDED') {
            if ($key === 'HTTP_FORWARDED') {
                if (preg_match('/for=([^;,\s]+)/i', $raw, $m)) {
                    $raw = trim($m[1], '"[]');
                } else {
                    continue;
                }
            }
            $picked = pickIpFromForwardedList($raw);
            if ($picked !== '' && filter_var($picked, FILTER_VALIDATE_IP)) {
                return substr($picked, 0, 45);
            }
            continue;
        }

        $candidate = normalizeClientIp($raw);
        if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP)) {
            return substr($candidate, 0, 45);
        }
    }

    $remote = normalizeClientIp(trim((string) ($_SERVER['REMOTE_ADDR'] ?? '')));
    if ($remote !== '' && filter_var($remote, FILTER_VALIDATE_IP)) {
        return substr($remote, 0, 45);
    }

    return '0.0.0.0';
}

/**
 * Format stored IP for UI (full address, human-readable localhost labels).
 */
function formatClientIpDisplay(?string $ip): string
{
    $ip = trim((string) $ip);
    if ($ip === '' || $ip === '0.0.0.0') {
        return '—';
    }

    $ip = normalizeClientIp($ip);

    if ($ip === '::1') {
        return '::1 (localhost)';
    }
    if ($ip === '127.0.0.1') {
        return '127.0.0.1 (localhost)';
    }

    return $ip;
}

/**
 * Invoice-level discount amount for a transaction (matches invoice summary logic).
 *
 * @param array $transaction Row with items[], total_price, discount_id, discount_type, discount_value
 * @return float
 */
/**
 * Format product_inventory quantity for UI; no row / not tracked → "-".
 *
 * @param mixed $quantity Column value from LEFT JOIN (null when no row)
 */
function format_inventory_quantity_display($quantity): string {
    if ($quantity === null || $quantity === '') {
        return '-';
    }
    $q = (float) $quantity;
    $s = rtrim(rtrim(sprintf('%.3f', $q), '0'), '.');
    return $s === '' ? '0' : $s;
}

function transaction_discount_total(array $transaction) {
    $items = $transaction['items'] ?? [];
    $subtotal = 0.0;
    foreach ($items as $it) {
        if (isset($it['subtotal']) && $it['subtotal'] !== '' && $it['subtotal'] !== null) {
            $subtotal += floatval($it['subtotal']);
        } else {
            $subtotal += floatval($it['price'] ?? 0) * intval($it['quantity'] ?? 0);
        }
    }
    $total = floatval($transaction['total_price'] ?? 0);
    $did = array_key_exists('discount_id', $transaction) && $transaction['discount_id'] !== '' && $transaction['discount_id'] !== null
        ? (int) $transaction['discount_id'] : null;

    if ($did !== null && $did > 0) {
        if (($transaction['discount_type'] ?? '') === 'percentage') {
            return $subtotal * (floatval($transaction['discount_value'] ?? 0) / 100);
        }
        return floatval($transaction['discount_value'] ?? 0);
    }
    if ($did === 0) {
        return max(0.0, round($subtotal - $total, 2));
    }
    return 0.0;
}

require_once __DIR__ . '/inventory_helpers.php';
