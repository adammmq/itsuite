<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;

/**
 * Send temporary password to user after admin reset (same transport as invite).
 */
function sendPasswordResetEmail(string $toEmail, string $username, string $plainPassword): void
{
    require_once __DIR__ . '/autoload.php';

    $loginUrl = APP_INDEX . '?page=login';
    $h = static function (string $s): string {
        return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
    };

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
        'ssl' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ],
        'tls' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ],
    ];

    $hostLower = strtolower((string) SMTP_HOST);
    if (strpos($hostLower, 'gmail') !== false) {
        $mail->setFrom(SMTP_USERNAME, SMTP_FROM_NAME);
    } else {
        $fromEmail = SMTP_FROM_EMAIL !== '' ? SMTP_FROM_EMAIL : SMTP_USERNAME;
        $mail->setFrom($fromEmail, SMTP_FROM_NAME);
    }
    $mail->addAddress($toEmail);
    $mail->isHTML(true);
    $mail->Subject = APP_NAME . ' — Your password was reset';

    $logoPath = APP_ROOT . '/assets/email/it-suite-logo.png';
    $logoHtml = '';
    if (is_file($logoPath) && is_readable($logoPath)) {
        $mail->addEmbeddedImage($logoPath, 'it_suite_logo', 'it-suite-logo.png');
        $logoHtml = '<p style="margin:0 0 24px 0;">'
            . '<img src="cid:it_suite_logo" alt="' . $h(APP_NAME) . '" width="260" '
            . 'style="max-width:100%;height:auto;display:block;border:0;" />'
            . '</p>';
    }

    $mailto = 'mailto:' . $toEmail;
    $mail->Body = '<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1f2937;background:#f8fafc;">'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;">'
        . '<tr><td style="padding:28px 28px 8px 28px;">'
        . $logoHtml
        . '<p style="margin:0 0 12px 0;">Hello,</p>'
        . '<p style="margin:0 0 16px 0;">An administrator has reset your ' . $h(APP_NAME) . ' password. Use the temporary password below to sign in, then change it under <strong>Profile</strong>.</p>'
        . '<p style="margin:0 0 8px 0;"><strong>Sign-in Email:</strong> <a href="' . $h($mailto) . '" style="color:#4f46e5;">' . $h($toEmail) . '</a></p>'
        . '<p style="margin:16px 0 8px 0;"><strong>Username:</strong> ' . $h($username) . '</p>'
        . '<p style="margin:0 0 20px 0;"><strong>Temporary Password:</strong> ' . $h($plainPassword) . '</p>'
        . '<p style="margin:0 0 24px 0;"><a href="' . $h($loginUrl) . '" style="display:inline-block;background:#1e1b4b;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;">Open Sign-In Page</a></p>'
        . '<p style="margin:0 0 12px 0;color:#64748b;font-size:13px;">If you did not ask for a password reset, contact your administrator.</p>'
        . '<p style="margin:24px 0 0 0;color:#64748b;">Best regards,<br><strong>' . $h(APP_NAME) . ' Team</strong></p>'
        . '</td></tr></table></body></html>';

    $mail->AltBody = "Hello,\n\n"
        . "An administrator has reset your " . APP_NAME . " password.\n\n"
        . "Sign-in Email: {$toEmail}\n"
        . "Username: {$username}\n"
        . "Temporary Password: {$plainPassword}\n\n"
        . "Sign in: {$loginUrl}\n\n"
        . "Change your password under Profile after signing in.\n\n"
        . APP_NAME . " Team\n";

    $mail->send();
}
