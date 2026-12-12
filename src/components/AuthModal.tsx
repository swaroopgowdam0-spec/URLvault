import React, { useEffect, useState } from 'react';
import { ArrowLeft, KeyRound, Mail, ShieldCheck } from 'lucide-react';
import type { AuthUser, LoginMethod } from '../types.ts';
import { apiRequest, setCsrfToken } from '../lib/api.ts';
import { Modal } from './Modal.tsx';

interface AuthModalProps {
  open: boolean;
  configured: boolean;
  appName: string;
  loginMethod: LoginMethod;
  onClose: () => void;
  onAuthenticated: (user: AuthUser) => void;
}

export function AuthModal({
  open,
  configured,
  appName,
  loginMethod,
  onClose,
  onAuthenticated,
}: AuthModalProps) {
  const [step, setStep] = useState<'email' | 'otp'>('email');
  const [email, setEmail] = useState('');
  const [otp, setOtp] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [cooldown, setCooldown] = useState(0);

  useEffect(() => {
    if (!open) {
      setStep('email');
      setOtp('');
      setMfaCode('');
      setUseRecovery(false);
      setError(null);
      setMessage(null);
    }
  }, [open]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setTimeout(() => setCooldown((c) => c - 1), 1000);
    return () => window.clearTimeout(timer);
  }, [cooldown]);

  const requestOtp = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setError(null);
    setMessage(null);
    const trimmed = email.trim().toLowerCase();
    if (!trimmed || !trimmed.includes('@')) {
      setError('Enter a valid administrator email address.');
      return;
    }

    setBusy(true);
    try {
      const res = await apiRequest<{ ok: boolean; message: string; cooldownSeconds: number }>(
        '/api/auth/request-otp',
        {
          method: 'POST',
          body: JSON.stringify({ email: trimmed }),
        }
      );
      setEmail(trimmed);
      setMessage(res.message);
      setCooldown(res.cooldownSeconds || 60);
      setStep('otp');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send verification code.');
    } finally {
      setBusy(false);
    }
  };

  const verifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!/^\d{6}$/.test(otp.trim())) {
      setError('Enter the 6-digit code sent to your email.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest<{ ok: boolean; csrfToken: string; user: AuthUser }>(
        '/api/auth/verify-otp',
        {
          method: 'POST',
          body: JSON.stringify({ email, otp: otp.trim() }),
        }
      );
      setCsrfToken(res.csrfToken);
      onAuthenticated(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid or expired verification code.');
    } finally {
      setBusy(false);
    }
  };

  const verifyMfaOnly = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmed = mfaCode.trim();
    if (!useRecovery && !/^\d{6}$/.test(trimmed)) {
      setError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    if (useRecovery && trimmed.length < 6) {
      setError('Enter a valid single-use recovery code.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest<{ ok: boolean; csrfToken: string; user: AuthUser }>(
        '/api/auth/verify-mfa-login',
        {
          method: 'POST',
          body: JSON.stringify(useRecovery ? { recoveryCode: trimmed } : { totpCode: trimmed }),
        }
      );
      setCsrfToken(res.csrfToken);
      onAuthenticated(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid or expired authenticator code.');
    } finally {
      setBusy(false);
    }
  };

  const isMfaOnly = loginMethod === 'mfa_only';

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={
        isMfaOnly
          ? `Sign in to ${appName}`
          : step === 'email'
            ? `Sign in to ${appName}`
            : 'Enter verification code'
      }
      description={
        isMfaOnly
          ? 'Enter your authenticator code to sign in and unlock the Private Vault.'
          : step === 'email'
            ? 'Passwordless administrator access using a single-use 6-digit email code.'
            : 'Codes expire after 5 minutes and allow up to 5 attempts.'
      }
      maxWidthClass="max-w-md"
    >
      <div className="mb-5 flex justify-center">
        <span className="inline-flex items-center rounded-lg dark:bg-white dark:px-2.5 dark:py-1.5">
          <img
            src="/assets/aistudio/URLVault_Vault_and_Chain_Logo_48bcef14.png"
            alt={appName}
            className="h-14 w-auto object-contain"
          />
        </span>
      </div>

      {!configured && (
        <div className="mb-4 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/40 p-3.5 text-xs text-amber-900 dark:text-amber-200 leading-relaxed">
          Complete environment configuration before signing in.
        </div>
      )}

      {isMfaOnly ? (
        <form onSubmit={verifyMfaOnly} className="space-y-4">
          <div className="flex items-start gap-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 p-3 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 shrink-0" />
            <span>
              Direct MFA sign-in is enabled. Open Google Authenticator, Microsoft Authenticator, Authy, or 2FAS to retrieve your code.
            </span>
          </div>

          <div>
            <label htmlFor="login-mfa-code" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {useRecovery ? 'Single-use recovery code' : '6-digit authenticator code'}
            </label>
            <input
              id="login-mfa-code"
              type="text"
              autoFocus
              autoComplete="one-time-code"
              inputMode={useRecovery ? 'text' : 'numeric'}
              value={mfaCode}
              onChange={(e) =>
                setMfaCode(
                  useRecovery
                    ? e.target.value.toUpperCase().slice(0, 12)
                    : e.target.value.replace(/\D/g, '').slice(0, 6)
                )
              }
              placeholder={useRecovery ? 'XXXX-XXXX' : '000000'}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-center font-mono text-2xl tracking-[0.28em] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
            />
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-600 dark:text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy || !configured || (!useRecovery && mfaCode.length !== 6)}
            className="w-full rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition-colors"
          >
            {busy ? 'Verifying...' : 'Verify and sign in'}
          </button>

          <div className="text-center pt-1">
            <button
              type="button"
              onClick={() => {
                setUseRecovery((prev) => !prev);
                setMfaCode('');
                setError(null);
              }}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              {useRecovery ? 'Use authenticator app code' : 'Use a single-use recovery code'}
            </button>
          </div>
        </form>
      ) : step === 'email' ? (
        <form onSubmit={requestOtp} className="space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Administrator email
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="login-email"
                type="email"
                required
                autoFocus
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@company.com"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 pl-9 pr-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
              />
            </div>
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-600 dark:text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy || !configured}
            className="w-full rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition-colors"
          >
            {busy ? 'Sending code...' : 'Send one-time code'}
          </button>

          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Access is restricted to authorized administrators. Authenticator MFA is required for the Private Vault.
          </p>
        </form>
      ) : (
        <form onSubmit={verifyOtp} className="space-y-4">
          {message && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 p-3 text-xs text-slate-600 dark:text-slate-300 leading-relaxed flex items-start gap-2.5">
              <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 shrink-0" />
              <span>{message}</span>
            </div>
          )}

          <div>
            <label htmlFor="login-otp" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              6-digit code for <span className="font-mono text-slate-900 dark:text-slate-100">{email}</span>
            </label>
            <input
              id="login-otp"
              type="text"
              autoFocus
              autoComplete="one-time-code"
              inputMode="numeric"
              value={otp}
              onChange={(e) => setOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-center font-mono text-2xl tracking-[0.3em] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
            />
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-600 dark:text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy || otp.length !== 6}
            className="w-full rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition-colors"
          >
            {busy ? 'Verifying...' : 'Verify and sign in'}
          </button>

          <div className="flex items-center justify-between pt-1 text-xs">
            <button
              type="button"
              onClick={() => {
                setStep('email');
                setOtp('');
                setError(null);
              }}
              className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Change email
            </button>
            <button
              type="button"
              disabled={cooldown > 0 || busy}
              onClick={() => void requestOtp()}
              className="font-medium text-blue-600 dark:text-blue-400 disabled:text-slate-400 tabular-nums hover:underline"
            >
              {cooldown > 0 ? `Resend in ${cooldown}s` : 'Resend code'}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}
