import type { NextFunction, Request, Response } from 'express';
import type { AuthUser } from '../src/types.ts';
import { getCookieName, isSupabaseConfigured } from './config.ts';
import { decryptSecret, hashIp, hashRecoveryCode, hashSessionToken, safeEqualString, verifyTotpCode } from './crypto.ts';
import { getAppSettings, getSupabase, writeAuditLog } from './db.ts';

export interface SessionContext {
  sessionId: string;
  csrfToken: string;
  user: AuthUser;
}

declare global {
  namespace Express {
    interface Request {
      sessionCtx: SessionContext | null;
      ipHash: string;
      isSecureReq: boolean;
    }
  }
}

export function isSecureRequest(req: Request): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim() === 'https') return true;
  return req.secure;
}

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function setSessionCookie(req: Request, res: Response, token: string, maxAgeSeconds: number): void {
  const secure = isSecureRequest(req);
  const name = getCookieName(secure);
  const parts = [
    `${name}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'Path=/',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const secure = isSecureRequest(req);
  const name = getCookieName(secure);
  const parts = [`${name}=`, 'HttpOnly', 'Path=/', 'Max-Age=0'];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function setNoStoreHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Vary', 'Cookie');
}

export function securityHeadersMiddleware(req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('X-XSS-Protection', '0');
  if (isSecureRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  // CSP allows self + Google Fonts; avoids X-Frame-Options so iframe preview works cleanly
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  next();
}

export async function attachSessionMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  req.sessionCtx = null;
  req.isSecureReq = isSecureRequest(req);
  req.ipHash = hashIp(getClientIp(req));

  if (!isSupabaseConfigured()) {
    next();
    return;
  }

  try {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[getCookieName(req.isSecureReq)] || cookies['urlvault_session'] || '';
    if (!token || token.length < 20) {
      next();
      return;
    }

    const tokenHash = hashSessionToken(token);
    const sb = getSupabase();
    const { data: sessionRow } = await sb
      .from('sessions')
      .select('id, user_id, csrf_token, mfa_verified_at, mfa_expires_at, expires_at, revoked_at')
      .eq('token_hash', tokenHash)
      .maybeSingle();

    if (!sessionRow || sessionRow.revoked_at) {
      next();
      return;
    }

    const now = Date.now();
    if (new Date(sessionRow.expires_at).getTime() <= now) {
      await sb.from('sessions').update({ revoked_at: new Date().toISOString() }).eq('id', sessionRow.id);
      next();
      return;
    }

    const [{ data: userRow }, { data: mfaRow }, { count: recoveryCount }, settings] = await Promise.all([
      sb
        .from('users')
        .select('id, email, full_name, role, status, last_login_at')
        .eq('id', sessionRow.user_id)
        .maybeSingle(),
      sb
        .from('mfa_credentials')
        .select('is_enabled')
        .eq('user_id', sessionRow.user_id)
        .maybeSingle(),
      sb
        .from('mfa_recovery_codes')
        .select('id', { count: 'exact', head: true })
        .eq('user_id', sessionRow.user_id)
        .is('consumed_at', null),
      getAppSettings(),
    ]);

    if (!userRow || userRow.status !== 'active') {
      await sb.from('sessions').update({ revoked_at: new Date().toISOString() }).eq('id', sessionRow.id);
      clearSessionCookie(req, res);
      next();
      return;
    }

    const mfaEnrolled = Boolean(mfaRow?.is_enabled);
    const mfaExpiresAt = sessionRow.mfa_expires_at ? new Date(sessionRow.mfa_expires_at).getTime() : 0;
    const mfaUnlocked = mfaEnrolled && mfaExpiresAt > now;

    req.sessionCtx = {
      sessionId: sessionRow.id,
      csrfToken: sessionRow.csrf_token,
      user: {
        id: userRow.id,
        email: userRow.email,
        fullName: userRow.full_name || userRow.email,
        role: userRow.role,
        status: userRow.status,
        mfaEnrolled,
        mfaUnlocked,
        mfaExpiresAt: mfaUnlocked ? sessionRow.mfa_expires_at : null,
        mfaSessionMinutes: settings.mfaSessionMinutes,
        lastLoginAt: userRow.last_login_at,
        recoveryCodesRemaining: recoveryCount ?? 0,
      },
    };
  } catch {
    req.sessionCtx = null;
  }

  next();
}

export function csrfProtectionMiddleware(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  // Require matching Origin when browser sends it
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string) || req.headers.host || '';
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== host.split(',')[0].trim()) {
        res.status(403).json({ error: 'Cross-site request blocked.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Invalid request origin.' });
      return;
    }
  }

  // Require custom header on all API mutations
  const requestedWith = req.headers['x-requested-with'];
  if (requestedWith !== 'URLVault') {
    res.status(403).json({ error: 'Missing security request header.' });
    return;
  }

  // For authenticated cookie sessions, validate session-bound CSRF token
  if (req.sessionCtx) {
    const csrfHeader = (req.headers['x-csrf-token'] as string) || '';
    if (!csrfHeader || !safeEqualString(csrfHeader, req.sessionCtx.csrfToken)) {
      res.status(403).json({ error: 'Invalid CSRF token. Refresh the page and try again.' });
      return;
    }
  }

  next();
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  setNoStoreHeaders(res);
  if (!req.sessionCtx) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  next();
}

export function requireSuperAdmin(req: Request, res: Response, next: NextFunction): void {
  setNoStoreHeaders(res);
  if (!req.sessionCtx) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.sessionCtx.user.role !== 'super_admin') {
    void writeAuditLog({
      userId: req.sessionCtx.user.id,
      actorEmail: req.sessionCtx.user.email,
      action: 'access.denied.super_admin',
      resourceType: 'route',
      resourceId: req.path,
      result: 'denied',
      ipHash: req.ipHash,
    });
    res.status(403).json({ error: 'Super Admin permission required.' });
    return;
  }
  next();
}

export function requireMfaVault(req: Request, res: Response, next: NextFunction): void {
  setNoStoreHeaders(res);
  if (!req.sessionCtx) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (!req.sessionCtx.user.mfaEnrolled) {
    res.status(403).json({ error: 'MFA enrollment is required before accessing the Private Vault.', code: 'MFA_NOT_ENROLLED' });
    return;
  }
  if (!req.sessionCtx.user.mfaUnlocked) {
    res.status(403).json({ error: 'Private Vault is locked. Verify your authenticator code.', code: 'MFA_LOCKED' });
    return;
  }
  next();
}

export async function verifyFreshMfaCode(
  req: Request,
  totpCode?: string,
  recoveryCode?: string,
  allowRecovery = true
): Promise<{ ok: boolean; error?: string; method?: 'totp' | 'recovery' }> {
  const ctx = req.sessionCtx;
  if (!ctx) return { ok: false, error: 'Authentication required.' };
  if (!ctx.user.mfaEnrolled) {
    return { ok: false, error: 'Enroll an authenticator app before performing this action.' };
  }

  const sb = getSupabase();
  const { data: cred } = await sb
    .from('mfa_credentials')
    .select('encrypted_secret, is_enabled')
    .eq('user_id', ctx.user.id)
    .maybeSingle();

  if (!cred?.is_enabled || !cred.encrypted_secret) {
    return { ok: false, error: 'MFA is not enabled on this account.' };
  }

  if (totpCode && /^\d{6}$/.test(totpCode.trim())) {
    let secret: string;
    try {
      secret = decryptSecret(cred.encrypted_secret, `mfa:${ctx.user.id}`);
    } catch {
      return { ok: false, error: 'Unable to decrypt MFA credential. Contact a Super Admin.' };
    }
    const result = verifyTotpCode(secret, totpCode.trim(), 1);
    if (!result.valid || result.step === null) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: 'mfa.verify',
        resourceType: 'mfa',
        result: 'failure',
        metadata: { reason: 'invalid_code' },
        ipHash: req.ipHash,
      });
      return { ok: false, error: 'Invalid or expired authenticator code.' };
    }

    // Atomic replay protection
    const { data: advanced } = await sb.rpc('advance_totp_step', {
      p_user_id: ctx.user.id,
      p_step: result.step,
    });
    if (!advanced) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: 'mfa.verify',
        resourceType: 'mfa',
        result: 'failure',
        metadata: { reason: 'replayed_code' },
        ipHash: req.ipHash,
      });
      return { ok: false, error: 'This code was already used. Wait for the next 30-second code.' };
    }

    return { ok: true, method: 'totp' };
  }

  if (allowRecovery && recoveryCode && recoveryCode.trim().length >= 6) {
    const codeHash = hashRecoveryCode(ctx.user.id, recoveryCode);
    const { data: consumed } = await sb.rpc('consume_recovery_code', {
      p_user_id: ctx.user.id,
      p_code_hash: codeHash,
    });
    if (!consumed) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: 'mfa.recovery_code',
        resourceType: 'mfa',
        result: 'failure',
        ipHash: req.ipHash,
      });
      return { ok: false, error: 'Invalid or already used recovery code.' };
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'mfa.recovery_code',
      resourceType: 'mfa',
      result: 'success',
      ipHash: req.ipHash,
    });
    return { ok: true, method: 'recovery' };
  }

  return { ok: false, error: 'Enter your 6-digit authenticator code to continue.' };
}
