<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;

require_once __DIR__ . '/secure_file_manager.php';

/**
 * Send confidential folder passcode to one recipient (per-recipient OTP).
 */
function sfmSendPasscodeEmail(
    string $toEmail,
    string $recipientName,
    string $senderName,
    string $folderName,
    string $plainCode,
    string $expiresAtFormatted
): void {
    require_once __DIR__ . '/autoload.php';

    if (trim(SMTP_PASSWORD) === '' || trim(SMTP_USERNAME) === '') {
        throw new RuntimeException('Outgoing email is not configured.');
    }

    $fmUrl = APP_INDEX . '?page=file-manager';
    $h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');

    $mail = new PHPMailer(true);
    $mail->isSMTP();
    $mail->Host = SMTP_HOST;
    $mail->SMTPAuth = true;
    $mail->Username = SMTP_USERNAME;
    $mail->Password = SMTP_PASSWORD;
    $mail->SMTPSecure = SMTP_SECURE;
    $mail->Port = SMTP_PORT;
    $mail->CharSet = 'UTF-8';
    $mail->SMTPOptions = [
        'ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true],
        'tls' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true],
    ];

    $hostLower = strtolower((string) SMTP_HOST);
    if (str_contains($hostLower, 'gmail')) {
        $mail->setFrom(SMTP_USERNAME, SMTP_FROM_NAME);
    } else {
        $mail->setFrom(SMTP_FROM_EMAIL !== '' ? SMTP_FROM_EMAIL : SMTP_USERNAME, SMTP_FROM_NAME);
    }
    $mail->addAddress($toEmail);
    $mail->isHTML(true);
    $mail->Subject = '[CONFIDENTIAL] ' . $senderName . ' shared a private folder: ' . $folderName;

    $logoPath = APP_ROOT . '/assets/email/it-suite-logo.png';
    $logoHtml = '';
    if (is_file($logoPath) && is_readable($logoPath)) {
        $mail->addEmbeddedImage($logoPath, 'it_suite_logo', 'it-suite-logo.png');
        $logoHtml = '<p style="margin:0 0 20px 0;"><img src="cid:it_suite_logo" alt="' . $h(APP_NAME) . '" width="220" style="max-width:100%;height:auto;display:block;border:0;" /></p>';
    }

    $mail->Body = '<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1f2937;background:#f8fafc;">'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;">'
        . '<tr><td style="padding:28px;">'
        . $logoHtml
        . '<div style="background:#7f1d1d;color:#fecaca;padding:12px 16px;border-radius:8px;margin:0 0 20px 0;font-size:13px;font-weight:600;">'
        . 'CONFIDENTIAL — Authorized recipients only. Do not forward this email or share the access code.'
        . '</motion></motion></div>'
        . '<p style="margin:0 0 12px 0;">Hello ' . $h($recipientName !== '' ? $recipientName : 'there') . ',</p>'
        . '<p style="margin:0 0 16px 0;"><strong>' . $h($senderName) . '</strong> shared a <strong>private folder</strong> with you in ' . $h(APP_NAME) . ' File Manager.</p>'
        . '<p style="margin:0 0 8px 0;"><strong>Folder:</strong> ' . $h($folderName) . '</p>'
        . '<p style="margin:0 0 8px 0;"><strong>Your access code:</strong> <span style="font-size:22px;letter-spacing:4px;font-weight:700;color:#4f46e5;">' . $h($plainCode) . '</span></p>'
        . '<p style="margin:0 0 20px 0;color:#64748b;font-size:13px;">Valid until: ' . $h($expiresAtFormatted) . ' (24 hours from send). After entering the code once, you can download files for 15 minutes without re-entering it.</p>'
        . '<p style="margin:0 0 24px 0;"><a href="' . $h($fmUrl) . '" style="display:inline-block;background:#1e1b4b;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;">Open File Manager</a></p>'
        . '<p style="margin:0;color:#64748b;font-size:13px;">Open the shared folder, select a file, then enter this code when prompted to decrypt and download.</p>'
        . '</td></tr></table></body></html>';

    $mail->AltBody = "CONFIDENTIAL\n\n"
        . "{$senderName} shared private folder \"{$folderName}\" with you.\n\n"
        . "Your access code: {$plainCode}\n"
        . "Valid until: {$expiresAtFormatted}\n\n"
        . "Open File Manager: {$fmUrl}\n";

    $mail->send();
}

/**
 * @param array<int, string> $codesByUserId plaintext codes keyed by user_id
 * @return int number of emails sent
 */
function sfmSendPasscodesToRecipients(PDO $db, int $folderId, int $ownerId, array $codesByUserId): int
{
    $folder = sfmFolderById($db, $folderId);
    if (!$folder || !sfmUserIsFolderOwner($folder, $ownerId) || !sfmFolderIsPrivate($folder)) {
        throw new RuntimeException('Invalid folder.');
    }

    $owner = sfmGetUserEmail($db, $ownerId);
    $senderName = trim((string) ($owner['username'] ?? 'User'));
    $folderName = (string) ($folder['folder_name'] ?? 'Private folder');
    $expiresAt = date('d M Y, g:i A', time() + SFM_OTP_EMAIL_TTL);

    $sent = 0;
    $sentIds = [];
    foreach ($codesByUserId as $uid => $plain) {
        $uid = (int) $uid;
        if ($uid <= 0 || $uid === $ownerId) {
            continue;
        }
        $user = sfmGetUserEmail($db, $uid);
        if (!$user) {
            continue;
        }
        $email = trim((string) ($user['email'] ?? ''));
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            continue;
        }
        sfmSendPasscodeEmail(
            $email,
            (string) ($user['username'] ?? ''),
            $senderName,
            $folderName,
            (string) $plain,
            $expiresAt
        );
        $sentIds[] = $uid;
        $sent++;
    }

    if ($sentIds !== []) {
        sfmMarkCodesSent($db, $folderId, $sentIds);
    }

    if (function_exists('insertAuditLog')) {
        insertAuditLog($ownerId, 'file-manager', 'Send passcodes', 'Sent ' . $sent . ' passcode email(s) for folder #' . $folderId);
    }

    return $sent;
}
