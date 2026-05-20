<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../../../config/database.php';
require_once __DIR__ . '/logger.php';
require_once __DIR__ . '/../../../php/includes/single_session.php';

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const MAX_FAILED_IP_ATTEMPTS = 10;
const IP_BLOCK_WINDOW_MINUTES = 10;
const IP_BLOCK_DURATION_MINUTES = 30;

header('Content-Type: application/json');

function ensureUserInvitationsTable(PDO $db): void
{
    $db->exec(
        'CREATE TABLE IF NOT EXISTS `user_invitations` (
            `invite_id` int(11) NOT NULL AUTO_INCREMENT,
            `email` varchar(100) DEFAULT NULL,
            `temp_password` text DEFAULT NULL,
            `invite_token` text DEFAULT NULL,
            `expired_at` datetime DEFAULT NULL,
            `used` tinyint(1) DEFAULT 0,
            `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
            PRIMARY KEY (`invite_id`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci'
    );
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'status' => 'error',
        'message' => 'Method not allowed'
    ]);
    exit;
}

$username = isset($_POST['username']) ? trim((string) $_POST['username']) : '';
$password = isset($_POST['password']) ? (string) $_POST['password'] : '';
$isTestLoginMode = isset($_POST['test_login_mode']) && (string) $_POST['test_login_mode'] === '1';

try {
    $db = Database::getInstance()->getConnection();
    ensureUserInvitationsTable($db);
    $clientIp = getClientIpAddress();
    $clientUserAgent = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');

    if (!$isTestLoginMode) {
        $ipBlockState = getIpBlockState(
            $db,
            $clientIp,
            MAX_FAILED_IP_ATTEMPTS,
            IP_BLOCK_WINDOW_MINUTES,
            IP_BLOCK_DURATION_MINUTES
        );
        if ($ipBlockState['is_blocked']) {
            $remainingSeconds = (int) ($ipBlockState['remaining_seconds'] ?? 0);
            $remainingMinutes = (int) ceil($remainingSeconds / 60);
            insertAuthAuditLog(
                $db,
                'IP blocked login',
                "Blocked login from IP {$clientIp}. Remaining block: {$remainingSeconds}s",
                $username,
                null
            );

            http_response_code(429);
            echo json_encode([
                'status' => 'error',
                'message' => $remainingSeconds > 0
                    ? "Too many failed attempts from your IP. Try again in {$remainingMinutes} minute(s)."
                    : 'Your IP is blocked. Please contact IT Support.',
            ]);
            exit;
        }
    }

    // Treat malformed/empty credentials as failed attempts so IP spam is still throttled.
    if ($username === '' || $password === '') {
        logLoginAttempt(
            $db,
            null,
            'failed',
            $clientIp,
            $clientUserAgent,
            $username !== '' ? $username : null
        );

        $ipBlockTriggered = false;
        $ipBlockStateAfterFailure = [
            'remaining_seconds' => 0,
            'failed_count' => 0,
            'max_attempts' => MAX_FAILED_IP_ATTEMPTS,
            'is_blocked' => false,
        ];
        if (!$isTestLoginMode) {
            $ipBlockStateAfterFailure = getIpBlockState(
                $db,
                $clientIp,
                MAX_FAILED_IP_ATTEMPTS,
                IP_BLOCK_WINDOW_MINUTES,
                IP_BLOCK_DURATION_MINUTES
            );
            if ($ipBlockStateAfterFailure['is_blocked']) {
                $ipBlockTriggered = true;
                blockIpAddress(
                    $db,
                    $clientIp,
                    "Auto blocked after {$ipBlockStateAfterFailure['failed_count']} failed login attempts within " . IP_BLOCK_WINDOW_MINUTES . " minute(s).",
                    IP_BLOCK_DURATION_MINUTES
                );
            }
        }

        insertAuthAuditLog(
            $db,
            'Login failed validation',
            "Failed login validation from IP {$clientIp}: missing username or password",
            $username !== '' ? $username : null,
            null
        );

        if ($ipBlockTriggered) {
            $remainingMinutes = (int) ceil(((int) ($ipBlockStateAfterFailure['remaining_seconds'] ?? 0)) / 60);
            http_response_code(429);
            echo json_encode([
                'status' => 'error',
                'message' => $remainingMinutes > 0
                    ? "Too many failed attempts from your IP. Try again in {$remainingMinutes} minute(s)."
                    : 'Your IP is blocked. Please contact IT Support.',
            ]);
            exit;
        }

        http_response_code(400);
        echo json_encode([
            'status' => 'error',
            'message' => 'Email/username and password are required',
        ]);
        exit;
    }

    $stmt = $db->prepare(
        'SELECT user_id, username, email, password_hash, role_id, status, force_password_change
         FROM users
         WHERE username = :login_user OR email = :login_email
         LIMIT 1'
    );
    $stmt->execute([
        ':login_user' => $username,
        ':login_email' => $username,
    ]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    $userId = is_array($user) ? (int) ($user['user_id'] ?? 0) : null;
    $roleId = is_array($user) ? (int) ($user['role_id'] ?? 0) : 0;
    $status = is_array($user) ? strtolower(trim((string) ($user['status'] ?? ''))) : '';
    $storedHash = is_array($user) ? (string) ($user['password_hash'] ?? '') : '';
    $passwordHash = hash('sha256', $password);
    $passwordMatches = is_array($user)
        && $storedHash !== ''
        && hash_equals($storedHash, $passwordHash);
    $forcePasswordChange = is_array($user) ? (int) ($user['force_password_change'] ?? 0) : 0;

    $pendingInvite = null;
    if (is_array($user) && !empty($user['email'])) {
        $invStmt = $db->prepare(
            'SELECT invite_id, email, temp_password, used, expired_at
             FROM user_invitations
             WHERE email = :email
               AND used = 0
               AND (expired_at IS NULL OR expired_at >= NOW())
             ORDER BY invite_id DESC
             LIMIT 1'
        );
        $invStmt->execute([':email' => (string) $user['email']]);
        $pendingInvite = $invStmt->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    // Fallback for first-login invitations: allow plain temporary password from invitation table
    // when hash in users table is out of sync (e.g., copied/migrated data).
    $matchedByInvitationTemp = false;
    if (
        !$passwordMatches
        && is_array($user)
        && $status === 'pending'
        && is_array($pendingInvite)
    ) {
        $inviteTemp = (string) ($pendingInvite['temp_password'] ?? '');
        if ($inviteTemp !== '') {
            $inputPassword = (string) $password;
            $inputPasswordTrim = trim($inputPassword);
            $inviteTempTrim = trim($inviteTemp);
            if (
                hash_equals($inviteTemp, $inputPassword)
                || ($inputPasswordTrim !== '' && hash_equals($inviteTempTrim, $inputPasswordTrim))
            ) {
                $passwordMatches = true;
                $matchedByInvitationTemp = true;
            }
        }
    }
    $allowFirstTimeInviteLogin = is_array($user)
        && $status === 'pending'
        && $passwordMatches
        && ((int) $forcePasswordChange === 1 || is_array($pendingInvite));

    $isValid = is_array($user)
        && ($status === 'active' || $allowFirstTimeInviteLogin)
        && $passwordMatches;

    if (is_array($user) && $status === 'blocked' && !$allowFirstTimeInviteLogin) {
        logLoginAttempt(
            $db,
            null,
            'failed',
            $clientIp,
            $clientUserAgent,
            $username
        );
        insertAuthAuditLog(
            $db,
            'Login blocked',
            "Blocked login attempt for blocked account '{$username}' from IP {$clientIp}",
            $username,
            $userId
        );

        http_response_code(403);
        echo json_encode([
            'status' => 'error',
            'message' => 'This account is blocked. Contact your administrator.',
        ]);
        exit;
    }

    if (is_array($user) && $status === 'pending' && !$passwordMatches) {
        http_response_code(401);
        echo json_encode([
            'status' => 'error',
            'error_type' => 'password_mismatch',
            'message' => 'Wrong password. Please use your temporary password from invitation email.',
        ]);
        exit;
    }

    if (is_array($user) && $status === 'pending' && !$allowFirstTimeInviteLogin) {
        http_response_code(403);
        echo json_encode([
            'status' => 'error',
            'message' => 'This account is pending activation. Please contact admin to resend invitation.',
        ]);
        exit;
    }

    if (is_array($user) && $status === 'suspended') {
        logLoginAttempt(
            $db,
            null,
            'failed',
            $clientIp,
            $clientUserAgent,
            $username
        );
        insertAuthAuditLog(
            $db,
            'Login blocked',
            "Blocked login attempt for suspended account '{$username}' from IP {$clientIp}",
            $username,
            $userId
        );

        http_response_code(403);
        echo json_encode([
            'status' => 'error',
            'message' => 'Account suspended. Please contact IT Support at itsupport@itsuite.com or create ticket at https://itsuite.com/tickets',
        ]);
        exit;
    }

    if ($isValid) {
        $existingToken = itsuiteSingleSessionReadToken($userId ?? 0);
        if ($existingToken !== null && $existingToken !== '') {
            $currentSessionUserId = isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : 0;
            $currentSessionToken = isset($_SESSION['single_session_token']) ? (string) $_SESSION['single_session_token'] : '';
            $sameBrowserSessionLock = $currentSessionUserId === (int) $userId
                && $currentSessionToken !== ''
                && hash_equals($existingToken, $currentSessionToken);

            // Allow re-login from the same browser session that already owns the lock.
            // This avoids false 409 conflicts after client-side inactivity redirect.
            if ($sameBrowserSessionLock) {
                itsuiteSingleSessionClearToken((int) $userId, $currentSessionToken);
                $existingToken = null;
            }
        }

        if ($existingToken !== null && $existingToken !== '') {
            itsuiteSingleSessionMarkConflict((int) $userId, [
                'source_ip' => $clientIp,
                'source_username' => $username,
            ]);

            http_response_code(409);
            echo json_encode([
                'status' => 'error',
                'error_type' => 'session_conflict',
                'message' => 'Account already active on another session. Waiting for active user confirmation.',
            ]);
            exit;
        }

        $singleSessionToken = bin2hex(random_bytes(32));
        if (!itsuiteSingleSessionWriteToken($userId ?? 0, $singleSessionToken)) {
            throw new RuntimeException('Failed to update session lock.');
        }
        itsuiteSingleSessionClearConflict((int) $userId);

        $_SESSION['is_authenticated'] = true;
        $_SESSION['user_id'] = $userId;
        $_SESSION['username'] = (string) ($user['username'] ?? '');
        $_SESSION['email'] = (string) ($user['email'] ?? '');
        $_SESSION['role_id'] = $roleId;
        $_SESSION['role'] = ($roleId === 1) ? 'admin' : 'staff';
        $_SESSION['single_session_token'] = $singleSessionToken;
        $_SESSION['require_password_change'] = ($forcePasswordChange === 1) || $allowFirstTimeInviteLogin;
        if ($allowFirstTimeInviteLogin && is_array($pendingInvite)) {
            $_SESSION['first_login_invite_id'] = (int) ($pendingInvite['invite_id'] ?? 0);
        } else {
            unset($_SESSION['first_login_invite_id']);
        }

        $updateLastLogin = $db->prepare('UPDATE users SET last_login = NOW() WHERE user_id = :user_id');
        $updateLastLogin->execute([':user_id' => $userId]);

        if ($matchedByInvitationTemp) {
            // Keep users.password_hash aligned with the temporary password used at login.
            $syncHashStmt = $db->prepare(
                'UPDATE users SET password_hash = :password_hash, updated_at = NOW() WHERE user_id = :user_id'
            );
            $syncHashStmt->execute([
                ':password_hash' => hash('sha256', trim((string) $password)),
                ':user_id' => $userId,
            ]);
        }

        logLoginAttempt(
            $db,
            null,
            'success',
            $clientIp,
            $clientUserAgent,
            (string) ($user['username'] ?? $username)
        );
        insertAuthAuditLog(
            $db,
            'Login success',
            "Successful login for '{$username}' from IP {$clientIp}",
            $username,
            $userId
        );

        echo json_encode([
            'status' => 'success',
            'message' => 'Login successful',
            'require_password_change' => !empty($_SESSION['require_password_change']),
            'user' => [
                'username' => (string) ($user['username'] ?? ''),
                'user_id' => $userId,
                'role' => $_SESSION['role'],
            ],
        ]);
        exit;
    }

    $suspendedNow = false;
    $remainingPasswordAttempts = null;

    logLoginAttempt(
        $db,
        null,
        'failed',
        $clientIp,
        $clientUserAgent,
        $username
    );

    $ipBlockTriggered = false;
    $ipBlockStateAfterFailure = [
        'remaining_seconds' => 0,
        'failed_count' => 0,
        'max_attempts' => MAX_FAILED_IP_ATTEMPTS,
        'is_blocked' => false,
    ];
    if (!$isTestLoginMode) {
        $ipBlockStateAfterFailure = getIpBlockState(
            $db,
            $clientIp,
            MAX_FAILED_IP_ATTEMPTS,
            IP_BLOCK_WINDOW_MINUTES,
            IP_BLOCK_DURATION_MINUTES
        );
        if ($ipBlockStateAfterFailure['is_blocked']) {
            $ipBlockTriggered = true;
            $remainingSeconds = (int) ($ipBlockStateAfterFailure['remaining_seconds'] ?? 0);
            blockIpAddress(
                $db,
                $clientIp,
                "Auto blocked after {$ipBlockStateAfterFailure['failed_count']} failed login attempts within " . IP_BLOCK_WINDOW_MINUTES . " minute(s).",
                IP_BLOCK_DURATION_MINUTES
            );
            insertAuthAuditLog(
                $db,
                'IP auto blocked',
                "IP {$clientIp} auto-blocked after failed logins ({$ipBlockStateAfterFailure['failed_count']}/{$ipBlockStateAfterFailure['max_attempts']}). Remaining block: {$remainingSeconds}s",
                $username,
                $userId
            );
        }
    }

    insertAuthAuditLog(
        $db,
        'Login failed',
        "Failed login for '{$username}' from IP {$clientIp}",
        $username,
        $userId
    );

    if ($ipBlockTriggered) {
        $remainingMinutes = (int) ceil(((int) ($ipBlockStateAfterFailure['remaining_seconds'] ?? 0)) / 60);
        http_response_code(429);
        echo json_encode([
            'status' => 'error',
            'message' => $remainingMinutes > 0
                ? "Too many failed attempts from your IP. Try again in {$remainingMinutes} minute(s)."
                : 'Your IP is blocked. Please contact IT Support.',
        ]);
        exit;
    }
    if (!$isTestLoginMode && is_array($user) && in_array($status, ['active', 'pending'], true) && !$passwordMatches) {
        $consecutiveFailedAttempts = getConsecutiveFailedLoginAttempts($db, $username);
        $remainingPasswordAttempts = max(0, MAX_FAILED_LOGIN_ATTEMPTS - $consecutiveFailedAttempts);
        if ($consecutiveFailedAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
            $suspendStmt = $db->prepare(
                "UPDATE users
                 SET status = 'suspended', updated_at = NOW()
                 WHERE user_id = :user_id AND status <> 'suspended'"
            );
            $suspendStmt->execute([':user_id' => $userId]);
            $suspendedNow = $suspendStmt->rowCount() > 0;

            if ($suspendedNow) {
                insertAuthAuditLog(
                    $db,
                    'Account suspended',
                    "Account '{$username}' suspended after {$consecutiveFailedAttempts} failed password attempts from IP {$clientIp}",
                    $username,
                    $userId
                );
            }
        }
    }

    if ($suspendedNow) {
        http_response_code(403);
        echo json_encode([
            'status' => 'error',
            'message' => 'Account suspended after too many failed login attempts.',
        ]);
        exit;
    }

    if (!$isTestLoginMode && is_array($user) && in_array($status, ['active', 'pending'], true) && !$passwordMatches) {
        http_response_code(401);
        echo json_encode([
            'status' => 'error',
            'error_type' => 'password_mismatch',
            'attempts_remaining' => $remainingPasswordAttempts,
            'max_attempts' => MAX_FAILED_LOGIN_ATTEMPTS,
            'message' => ($remainingPasswordAttempts !== null && $remainingPasswordAttempts > 0)
                ? "Password incorrect. You have {$remainingPasswordAttempts} attempt(s) left before account suspension."
                : 'Wrong password.',
        ]);
        exit;
    }

    if ($isTestLoginMode && is_array($user) && in_array($status, ['active', 'pending'], true) && !$passwordMatches) {
        http_response_code(401);
        echo json_encode([
            'status' => 'error',
            'error_type' => 'password_mismatch',
            'message' => 'Wrong password.',
        ]);
        exit;
    }

    http_response_code(401);
    echo json_encode([
        'status' => 'error',
        'error_type' => 'user_not_found',
        'message' => 'Username or email not found.',
    ]);
} catch (Throwable $e) {
    if (function_exists('writeAuthErrorLog')) {
        writeAuthErrorLog('Login API error', [
            'error' => $e->getMessage(),
            'username' => $username,
            'ip' => isset($clientIp) ? $clientIp : null,
        ]);
    }
    http_response_code(500);
    echo json_encode([
        'status' => 'error',
        'message' => 'Login failed. Please try again.',
        'error' => defined('DEBUG_MODE') && DEBUG_MODE ? $e->getMessage() : null,
    ]);
}
