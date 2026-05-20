<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;

/**
 * Send encrypted folder passcode to selected recipients.
 *
 * @param array  $recipients  Array of ['email' => ..., 'username' => ...]
 * @param string $senderName  Display name of the sender
 * @param string $folderName  Name of the shared folder
 * @param string $passcode    Plaintext 6-digit code (shown once, expires in 10 min)
 */
function fmSendFolderPasscodeEmail(array $recipients, string $senderName, string $folderName, string $passcode): void
{
    require_once __DIR__ . '/autoload.php';

    $h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');

    $mail = new PHPMailer(true);
    $mail->isSMTP();
    $mail->Host       = SMTP_HOST;
    $mail->SMTPAuth   = true;
    $mail->Username   = SMTP_USERNAME;
    $mail->Password   = SMTP_PASSWORD;
    $mail->SMTPSecure = SMTP_SECURE;
    $mail->Port       = SMTP_PORT;
    $mail->CharSet    = 'UTF-8';
    $mail->SMTPOptions = [
        'ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true],
        'tls' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true],
    ];

    $hostLower = strtolower(SMTP_HOST);
    if (str_contains($hostLower, 'gmail')) {
        $mail->setFrom(SMTP_USERNAME, SMTP_FROM_NAME);
    } else {
        $fromEmail = SMTP_FROM_EMAIL !== '' ? SMTP_FROM_EMAIL : SMTP_USERNAME;
        $mail->setFrom($fromEmail, SMTP_FROM_NAME);
    }

    foreach ($recipients as $recipient) {
        $email = trim((string) ($recipient['email'] ?? ''));
        $name  = trim((string) ($recipient['username'] ?? ''));
        if ($email !== '') {
            $mail->addAddress($email, $name);
        }
    }

    $mail->isHTML(true);
    $mail->Subject = '[CONFIDENTIAL] ' . APP_NAME . ' — Encrypted folder shared with you';

    $logoPath = APP_ROOT . '/assets/email/it-suite-logo.png';
    $logoHtml = '';
    if (is_file($logoPath) && is_readable($logoPath)) {
        $mail->addEmbeddedImage($logoPath, 'it_suite_logo', 'it-suite-logo.png');
        $logoHtml = '<p style="margin:0 0 20px 0;"><img src="cid:it_suite_logo" alt="' . $h(APP_NAME)
            . '" width="220" style="max-width:100%;height:auto;display:block;border:0;" /></p>';
    }

    $loginUrl = APP_INDEX . '?page=login';

    $mail->Body = '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"></head>'
        . '<body style="margin:0;padding:24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1f2937;background:#f8fafc;">'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:580px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;">'
        . '<tr><td style="background:#7c1e1e;padding:12px 28px;">'
        . '<p style="margin:0;font-size:13px;font-weight:700;color:#fef2f2;letter-spacing:0.08em;">⚠&nbsp; CONFIDENTIAL — DO NOT FORWARD THIS EMAIL</p>'
        . '</td></tr>'
        . '<tr><td style="padding:28px 28px 8px 28px;">'
        . $logoHtml
        . '<p style="margin:0 0 8px 0;font-size:19px;font-weight:700;color:#111827;">Private Folder Shared With You</p>'
        . '<p style="margin:0 0 18px 0;color:#374151;"><strong>' . $h($senderName) . '</strong> has shared an AES-256 encrypted private folder with you via <strong>' . $h(APP_NAME) . '</strong>.</p>'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="margin:0 0 20px 0;border-radius:10px;border:1px solid #e5e7eb;overflow:hidden;">'
        . '<tr><td style="background:#f9fafb;padding:14px 18px;border-bottom:1px solid #e5e7eb;">'
        . '<p style="margin:0;font-size:12px;color:#6b7280;text-transform:uppercase;letter-spacing:0.07em;">Shared Folder</p>'
        . '<p style="margin:5px 0 0;font-size:16px;font-weight:600;color:#111827;">&#128193;&nbsp;' . $h($folderName) . '</p>'
        . '</td></tr>'
        . '<tr><td style="background:#fffbeb;padding:16px 18px;">'
        . '<p style="margin:0;font-size:12px;color:#6b7280;text-transform:uppercase;letter-spacing:0.07em;">One-Time Access Code</p>'
        . '<p style="margin:8px 0 0;font-size:32px;font-weight:700;color:#92400e;letter-spacing:0.35em;font-family:\'Courier New\',monospace;">' . $h($passcode) . '</p>'
        . '<p style="margin:8px 0 0;font-size:12px;color:#b45309;">&#8987;&nbsp; This code expires in <strong>10 minutes</strong>. Do not share it with anyone.</p>'
        . '</td></tr>'
        . '</table>'
        . '<p style="margin:0 0 6px 0;font-weight:600;color:#111827;">How to access the files:</p>'
        . '<ol style="margin:0 0 20px 0;padding-left:20px;color:#374151;">'
        . '<li style="margin-bottom:5px;">Sign in to <strong>' . $h(APP_NAME) . '</strong></li>'
        . '<li style="margin-bottom:5px;">Go to <strong>File Manager &rarr; Shared with Me</strong></li>'
        . '<li style="margin-bottom:5px;">Click the folder <strong>&ldquo;' . $h($folderName) . '&rdquo;</strong></li>'
        . '<li style="margin-bottom:5px;">Select the file(s) you wish to download</li>'
        . '<li>Enter the one-time access code above when prompted</li>'
        . '</ol>'
        . '<p style="margin:0 0 24px 0;"><a href="' . $h($loginUrl) . '" style="display:inline-block;background:#1e1b4b;color:#ffffff;text-decoration:none;padding:12px 24px;border-radius:8px;font-weight:600;font-size:15px;">Open ' . $h(APP_NAME) . '</a></p>'
        . '<p style="margin:0 0 20px 0;font-size:13px;color:#6b7280;border-top:1px solid #e5e7eb;padding-top:16px;">'
        . 'This is a confidential communication intended only for the named recipient. If you believe you received this in error, please notify your IT administrator immediately and delete this email. Do not forward this email or share the access code.'
        . '</p>'
        . '<p style="margin:0;color:#9ca3af;font-size:12px;">' . $h(APP_NAME) . ' Security&nbsp;&mdash; Automated Notification</p>'
        . '</td></tr></table></body></html>';

    $mail->AltBody = "*** CONFIDENTIAL — DO NOT FORWARD ***\n\n"
        . "Private Folder Shared With You\n"
        . str_repeat('-', 40) . "\n\n"
        . "{$senderName} has shared an AES-256 encrypted private folder with you on " . APP_NAME . ".\n\n"
        . "Folder: {$folderName}\n\n"
        . "ONE-TIME ACCESS CODE: {$passcode}\n"
        . "(This code expires in 10 minutes. Do not share it.)\n\n"
        . "How to access the files:\n"
        . "1. Sign in to " . APP_NAME . "\n"
        . "2. Go to File Manager > Shared with Me\n"
        . "3. Click the folder \"{$folderName}\"\n"
        . "4. Select the file(s) you wish to download\n"
        . "5. Enter the access code above when prompted\n\n"
        . "Login: {$loginUrl}\n\n"
        . str_repeat('-', 40) . "\n"
        . "Confidential communication. Do not forward. Do not share the code.\n"
        . APP_NAME . " Security";

    $mail->send();
}
