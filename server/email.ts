import { getResendConfig, isResendConfigured } from './config.ts';

interface SendEmailOptions {
  to: string;
  subject: string;
  html: string;
  text: string;
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function layoutEmail(appName: string, heading: string, bodyHtml: string, footerNote: string): string {
  const safeApp = escapeHtml(appName);
  const safeHeading = escapeHtml(heading);
  const safeFooter = escapeHtml(footerNote);
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width,initial-scale=1.0" />
    <title>${safeHeading}</title>
  </head>
  <body style="margin:0;padding:0;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f4f6f8;padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background-color:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
            <tr>
              <td style="padding:24px 32px;border-bottom:1px solid #e2e8f0;">
                <span style="font-size:16px;font-weight:700;letter-spacing:-0.02em;color:#0f172a;">${safeApp}</span>
              </td>
            </tr>
            <tr>
              <td style="padding:28px 32px;">
                <h1 style="margin:0 0 12px 0;font-size:20px;font-weight:600;color:#0f172a;">${safeHeading}</h1>
                ${bodyHtml}
              </td>
            </tr>
            <tr>
              <td style="padding:18px 32px;background-color:#f8fafc;border-top:1px solid #e2e8f0;font-size:12px;line-height:1.5;color:#64748b;">
                ${safeFooter}
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;
}

async function sendResendEmail(options: SendEmailOptions): Promise<{ ok: boolean; error?: string }> {
  if (!isResendConfigured()) {
    return { ok: false, error: 'Email service is not configured.' };
  }
  const { apiKey, fromEmail } = getResendConfig();
  try {
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: fromEmail,
        to: [options.to],
        subject: options.subject,
        html: options.html,
        text: options.text,
      }),
    });
    if (!response.ok) {
      return {
        ok: false,
        error:
          response.status === 429
            ? 'Email rate limit reached. Please try again later.'
            : 'Unable to send transactional email at this time.',
      };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Email delivery request failed.' };
  }
}

export async function sendLoginOtpEmail(params: {
  to: string;
  otp: string;
  expiryMinutes: number;
  appName: string;
}) {
  const safeOtp = escapeHtml(params.otp);
  const html = layoutEmail(
    params.appName,
    'Your sign-in verification code',
    `
      <p style="margin:0 0 18px 0;font-size:14px;line-height:1.6;color:#334155;">
        Enter the one-time code below to sign in to ${escapeHtml(params.appName)}. This code expires in ${params.expiryMinutes} minutes and can only be used once.
      </p>
      <div style="margin:20px 0;padding:18px 20px;background-color:#f1f5f9;border:1px solid #e2e8f0;border-radius:8px;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:30px;font-weight:700;letter-spacing:0.25em;color:#0f172a;">
        ${safeOtp}
      </div>
      <p style="margin:16px 0 0 0;font-size:13px;line-height:1.5;color:#64748b;">
        If you did not request this code, you can ignore this email. Never share your verification code with anyone.
      </p>
    `,
    `Sent by ${params.appName} security notifications. Never reply with codes or secrets.`
  );
  const text = `${params.appName} sign-in code: ${params.otp}\n\nExpires in ${params.expiryMinutes} minutes. Single-use only. If you did not request this code, ignore this email.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName} sign-in code: ${params.otp}`,
    html,
    text,
  });
}

export async function sendAdminInvitationEmail(params: {
  to: string;
  fullName: string;
  role: 'admin' | 'super_admin';
  invitedBy: string;
  appName: string;
}) {
  const roleLabel = params.role === 'super_admin' ? 'Super Admin' : 'Admin';
  const html = layoutEmail(
    params.appName,
    'Administrator access granted',
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        Hello ${escapeHtml(params.fullName)},
      </p>
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        ${escapeHtml(params.invitedBy)} added you to ${escapeHtml(params.appName)} with the role of <strong>${roleLabel}</strong>.
      </p>
      <p style="margin:0;font-size:14px;line-height:1.6;color:#334155;">
        Sign in using your email address and a one-time code. Authenticator MFA enrollment is required before accessing the Private Vault.
      </p>
    `,
    `Sent by ${params.appName}. Contact your Super Admin if this invitation was unexpected.`
  );
  const text = `Hello ${params.fullName},\n\n${params.invitedBy} granted you ${roleLabel} access to ${params.appName}. Sign in with your email address to request a one-time code. MFA enrollment is required for the Private Vault.`;
  return sendResendEmail({
    to: params.to,
    subject: `You have been invited to ${params.appName}`,
    html,
    text,
  });
}

export async function sendMfaEnrolledEmail(params: { to: string; appName: string }) {
  const html = layoutEmail(
    params.appName,
    'Two-factor authentication enabled',
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        Authenticator-based MFA has been enabled on your ${escapeHtml(params.appName)} account.
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        Store your recovery codes offline in a secure location. If you did not perform this change, notify a Super Admin immediately.
      </p>
    `,
    `Security alert from ${params.appName}. Secrets and recovery codes are never sent by email.`
  );
  const text = `Authenticator MFA has been enabled on your ${params.appName} account. If you did not authorize this change, contact a Super Admin immediately.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: MFA enabled on your account`,
    html,
    text,
  });
}

export async function sendMfaRecoveryNotificationEmail(params: {
  to: string;
  initiatedBy: string;
  appName: string;
}) {
  const html = layoutEmail(
    params.appName,
    'MFA configuration was reset',
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        A Super Admin (${escapeHtml(params.initiatedBy)}) initiated MFA recovery for your ${escapeHtml(params.appName)} account. Existing sessions and recovery codes have been revoked.
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        On your next sign-in, you must enroll a new authenticator app before accessing private URLs.
      </p>
    `,
    `Security alert from ${params.appName}.`
  );
  const text = `A Super Admin (${params.initiatedBy}) reset MFA for your ${params.appName} account. Existing sessions were revoked. Re-enroll your authenticator on next sign-in.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: MFA reset notification`,
    html,
    text,
  });
}

export async function sendSuspiciousActivityEmail(params: {
  to: string;
  eventDescription: string;
  appName: string;
}) {
  const html = layoutEmail(
    params.appName,
    'Security alert: unusual sign-in activity',
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        ${escapeHtml(params.eventDescription)}
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        If this was you, no further action is needed. Otherwise, contact a Super Admin to review audit logs and rotate access.
      </p>
    `,
    `Security alert from ${params.appName}.`
  );
  const text = `Security alert for ${params.appName}: ${params.eventDescription}`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: Unusual login activity detected`,
    html,
    text,
  });
}

export async function sendAccountDisabledEmail(params: { to: string; appName: string }) {
  const html = layoutEmail(
    params.appName,
    'Administrator account disabled',
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        Your ${escapeHtml(params.appName)} administrator account has been disabled and all active sessions have been revoked.
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        If you believe this was in error, contact your Super Admin.
      </p>
    `,
    `Security notice from ${params.appName}.`
  );
  const text = `Your ${params.appName} administrator account has been disabled and active sessions were revoked.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: Account disabled`,
    html,
    text,
  });
}
