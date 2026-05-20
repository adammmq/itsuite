<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;

/**
 * Send vault OTP email to a single admin user.
 *
 * @param array  $user       ['email' => ..., 'username' => ...]
 * @param string $entryTitle Title of the vault entry being accessed
 * @param string $otp        Plaintext 6-digit one-time code
 */
function vaultSendOtpEmail(array $user, string $entryTitle, string $otp): void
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

    $email = trim((string) ($user['email'] ?? ''));
    $name  = trim((string) ($user['username'] ?? ''));
    if ($email === '') return;
    $mail->addAddress($email, $name);

    $mail->isHTML(true);
    $mail->Subject = '[VAULT] One-Time Access Code — ' . APP_NAME;

    $logoPath = APP_ROOT . '/assets/email/it-suite-logo.png';
    $logoHtml = '';
    if (is_file($logoPath) && is_readable($logoPath)) {
        $mail->addEmbeddedImage($logoPath, 'vault_logo', 'it-suite-logo.png');
        $logoHtml = '<p style="margin:0 0 20px 0;"><img src="cid:vault_logo" alt="' . $h(APP_NAME) . '" width="220" style="max-width:100%;height:auto;display:block;border:0;"/></p>';
    }

    $mail->Body = '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"></head>'
        . '<body style="margin:0;padding:24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1f2937;background:#f8fafc;">'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:520px;margin:0 auto;background:#ffffff;border-radius:14px;border:1px solid #e2e8f0;overflow:hidden;">'
        . '<tr><td style="background:linear-gradient(135deg,#1e1b4b 0%,#312e81 100%);padding:14px 28px;">'
        . '<p style="margin:0;font-size:13px;font-weight:700;color:#c7d2fe;letter-spacing:0.07em;">🔐 &nbsp;VAULT SECURITY — CONFIDENTIAL</p>'
        . '</td></tr>'
        . '<tr><td style="padding:28px 28px 8px 28px;">'
        . $logoHtml
        . '<p style="margin:0 0 6px 0;font-size:20px;font-weight:700;color:#111827;">Vault Access Request</p>'
        . '<p style="margin:0 0 20px 0;color:#374151;">Hi <strong>' . $h($name) . '</strong>, a one-time access code has been generated for the following vault entry:</p>'
        . '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="margin:0 0 20px 0;border-radius:10px;border:1px solid #e5e7eb;overflow:hidden;">'
        . '<tr><td style="background:#f5f3ff;padding:14px 18px;border-bottom:1px solid #e5e7eb;">'
        . '<p style="margin:0;font-size:11px;color:#6b7280;text-transform:uppercase;letter-spacing:0.07em;">Entry</p>'
        . '<p style="margin:5px 0 0;font-size:16px;font-weight:600;color:#1e1b4b;">🔑 &nbsp;' . $h($entryTitle) . '</p>'
        . '</td></tr>'
        . '<tr><td style="background:#fffbeb;padding:18px 18px;">'
        . '<p style="margin:0;font-size:11px;color:#6b7280;text-transform:uppercase;letter-spacing:0.07em;">One-Time Code</p>'
        . '<p style="margin:10px 0 4px;font-size:38px;font-weight:800;color:#78350f;letter-spacing:0.45em;font-family:\'Courier New\',monospace;">' . $h($otp) . '</p>'
        . '<p style="margin:6px 0 0;font-size:12px;color:#b45309;">⏳ &nbsp;Expires in <strong>5 minutes</strong> &nbsp;·&nbsp; Reveals entry for <strong>30 seconds</strong> only</p>'
        . '</td></tr>'
        . '</table>'
        . '<div style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:12px 16px;margin-bottom:20px;">'
        . '<p style="margin:0;font-size:13px;color:#991b1b;font-weight:600;">⚠ &nbsp;Do not share this code with anyone.</p>'
        . '<p style="margin:6px 0 0;font-size:12px;color:#b91c1c;">This code grants temporary access to sensitive vault credentials. If you did not request this, contact your administrator immediately.</p>'
        . '</div>'
        . '<p style="margin:0 0 20px 0;font-size:13px;color:#6b7280;border-top:1px solid #e5e7eb;padding-top:16px;">'
        . 'Automated security notification from ' . $h(APP_NAME) . ' Vault. Do not forward this email.'
        . '</p></td></tr></table></body></html>';

    $mail->AltBody = "VAULT SECURITY — CONFIDENTIAL\n\n"
        . "Vault Access Request\n"
        . str_repeat('─', 40) . "\n\n"
        . "Hi {$name},\n\n"
        . "A one-time access code has been generated for:\n"
        . "Entry: {$entryTitle}\n\n"
        . "ONE-TIME CODE: {$otp}\n\n"
        . "• Expires in 5 minutes\n"
        . "• Reveals entry content for 30 seconds only\n\n"
        . "WARNING: Do not share this code. If you did not request this, contact your administrator immediately.\n\n"
        . str_repeat('─', 40) . "\n"
        . APP_NAME . " Vault — Automated Security Notification";

    $mail->send();
}
