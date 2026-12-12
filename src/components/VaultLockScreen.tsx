import React, { useState } from 'react';
import { Copy, Check, KeyRound, Lock, ShieldCheck, Smartphone } from 'lucide-react';
import type { AuthUser, MfaEnrollmentSetup } from '../types.ts';
import { apiRequest } from '../lib/api.ts';
import { useToast } from './Toast.tsx';

interface VaultLockScreenProps {
  user: AuthUser | null;
  onRequestLogin: () => void;
  onUnlocked: (mfaExpiresAt: string, mfaSessionMinutes: number, enrolledNow?: boolean) => void;
}

export function VaultLockScreen({ user, onRequestLogin, onUnlocked }: VaultLockScreenProps) {
  const { notify } = useToast();
  const [setup, setSetup] = useState<MfaEnrollmentSetup | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [pendingUnlock, setPendingUnlock] = useState<{ expiresAt: string; minutes: number } | null>(null);
  const [code, setCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!user) {
    return (
      <div className="mx-auto max-w-lg py-16 px-6 text-center">
        <div className="mx-auto w-12 h-12 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-center mb-5">
          <Lock className="w-5 h-5 text-slate-700 dark:text-slate-200" />
        </div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Private Vault is locked
        </h2>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
          Private URLs are encrypted and completely excluded from public access. Sign in as an authorized administrator and verify your authenticator app to unlock.
        </p>
        <button
          type="button"
          onClick={onRequestLogin}
          className="mt-6 inline-flex items-center justify-center rounded-lg bg-blue-600 hover:bg-blue-700 px-5 py-2.5 text-sm font-medium text-white transition-colors"
        >
          Sign in as administrator
        </button>
      </div>
    );
  }

  // Show newly generated recovery codes once after enrollment
  if (recoveryCodes && pendingUnlock) {
    const copyAllCodes = async () => {
      await navigator.clipboard.writeText(recoveryCodes.join('\n'));
      setCopiedCodes(true);
      notify('Recovery codes copied. Store them offline safely.', 'success');
      window.setTimeout(() => setCopiedCodes(false), 2000);
    };

    return (
      <div className="mx-auto max-w-xl py-8">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8">
          <div className="flex items-center gap-3 mb-4">
            <div className="w-10 h-10 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-900 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Save your recovery codes
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                These 10 single-use codes are shown only once.
              </p>
            </div>
          </div>

          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed mb-5">
            If you lose access to your authenticator app, each code can unlock your vault or verify a critical action once. They are hashed on the server and never sent by email.
          </p>

          <div className="grid grid-cols-2 gap-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 font-mono text-sm tabular-nums text-slate-800 dark:text-slate-100">
            {recoveryCodes.map((c) => (
              <div key={c} className="text-center py-1 select-all">
                {c}
              </div>
            ))}
          </div>

          <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() => void copyAllCodes()}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
            >
              {copiedCodes ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedCodes ? 'Copied' : 'Copy all codes'}
            </button>
            <button
              type="button"
              onClick={() => onUnlocked(pendingUnlock.expiresAt, pendingUnlock.minutes, true)}
              className="rounded-lg bg-blue-600 hover:bg-blue-700 px-5 py-2 text-xs font-medium text-white transition-colors"
            >
              I saved these codes — Open vault
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Mandatory MFA enrollment flow
  if (!user.mfaEnrolled) {
    const startSetup = async () => {
      setError(null);
      setBusy(true);
      try {
        const res = await apiRequest<MfaEnrollmentSetup>('/api/mfa/setup', { method: 'POST' });
        setSetup(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to start MFA setup.');
      } finally {
        setBusy(false);
      }
    };

    const verifyEnrollment = async (e: React.FormEvent) => {
      e.preventDefault();
      setError(null);
      if (!/^\d{6}$/.test(code.trim())) {
        setError('Enter the 6-digit code displayed in your authenticator app.');
        return;
      }
      setBusy(true);
      try {
        const res = await apiRequest<{
          ok: boolean;
          recoveryCodes: string[];
          mfaExpiresAt: string;
          mfaSessionMinutes: number;
        }>('/api/mfa/enroll', {
          method: 'POST',
          body: JSON.stringify({ code: code.trim() }),
        });
        setRecoveryCodes(res.recoveryCodes);
        setPendingUnlock({ expiresAt: res.mfaExpiresAt, minutes: res.mfaSessionMinutes });
        setCode('');
        notify('Authenticator MFA enrolled successfully.', 'success');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Invalid verification code.');
      } finally {
        setBusy(false);
      }
    };

    const copySecret = async () => {
      if (!setup) return;
      await navigator.clipboard.writeText(setup.secret);
      setCopiedSecret(true);
      notify('Setup key copied.', 'success');
      window.setTimeout(() => setCopiedSecret(false), 1800);
    };

    return (
      <div className="mx-auto max-w-xl py-8">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8">
          <div className="flex items-center gap-3 mb-4">
            <div className="w-10 h-10 rounded-lg bg-blue-50 dark:bg-blue-950/50 border border-blue-200 dark:border-blue-900 flex items-center justify-center">
              <Smartphone className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Set up authenticator MFA
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Required before viewing or managing Private Vault URLs.
              </p>
            </div>
          </div>

          {!setup ? (
            <>
              <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed mb-5">
                URLVault supports standard TOTP authenticator apps including Google Authenticator, Microsoft Authenticator, Authy, and 2FAS.
              </p>
              {error && (
                <p role="alert" className="mb-4 text-xs text-red-600 dark:text-red-400">
                  {error}
                </p>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={() => void startSetup()}
                className="rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-5 py-2.5 text-sm font-medium text-white transition-colors"
              >
                {busy ? 'Generating key...' : 'Begin MFA enrollment'}
              </button>
            </>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-col sm:flex-row gap-5 items-center">
                <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white p-2 shrink-0">
                  <img
                    src={setup.qrCodeDataUrl}
                    alt="TOTP Authenticator QR Code"
                    className="w-40 h-40 block"
                    referrerPolicy="no-referrer"
                  />
                </div>
                <div className="flex-1 min-w-0 space-y-2.5 text-sm">
                  <p className="text-slate-700 dark:text-slate-200 font-medium">
                    1. Scan this QR code in your authenticator app.
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                    Or enter the manual setup key below:
                  </p>
                  <div className="flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2">
                    <code className="font-mono text-xs text-slate-800 dark:text-slate-100 break-all flex-1 select-all">
                      {setup.secret}
                    </code>
                    <button
                      type="button"
                      onClick={() => void copySecret()}
                      aria-label="Copy setup key"
                      className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 shrink-0"
                    >
                      {copiedSecret ? <Check className="w-4 h-4 text-emerald-600" /> : <Copy className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
              </div>

              <form onSubmit={verifyEnrollment} className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    2. Enter the 6-digit code to verify enrollment
                  </label>
                  <input
                    type="text"
                    autoFocus
                    autoComplete="one-time-code"
                    inputMode="numeric"
                    value={code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="000000"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-center font-mono text-2xl tracking-[0.3em] text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
                  />
                </div>
                {error && (
                  <p role="alert" className="text-xs text-red-600 dark:text-red-400">
                    {error}
                  </p>
                )}
                <button
                  type="submit"
                  disabled={busy || code.length !== 6}
                  className="w-full rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition-colors"
                >
                  {busy ? 'Activating MFA...' : 'Verify and enable MFA'}
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    );
  }

  // Standard Unlock Screen
  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmed = code.trim();
    if (!useRecovery && !/^\d{6}$/.test(trimmed)) {
      setError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest<{
        ok: boolean;
        mfaExpiresAt: string;
        mfaSessionMinutes: number;
      }>('/api/mfa/unlock', {
        method: 'POST',
        body: JSON.stringify(useRecovery ? { recoveryCode: trimmed } : { totpCode: trimmed }),
      });
      setCode('');
      notify(`Private Vault unlocked for ${res.mfaSessionMinutes} minutes.`, 'success');
      onUnlocked(res.mfaExpiresAt, res.mfaSessionMinutes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-md py-12">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8">
        <div className="w-11 h-11 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 flex items-center justify-center mb-5">
          <KeyRound className="w-5 h-5 text-blue-600 dark:text-blue-400" />
        </div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Unlock Private Vault
        </h2>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
          Enter a code from your authenticator app to decrypt and view private URLs for {user.mfaSessionMinutes} minutes.
        </p>

        <form onSubmit={handleUnlock} className="mt-6 space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {useRecovery ? 'Single-use recovery code' : '6-digit authenticator code'}
            </label>
            <input
              type="text"
              autoFocus
              autoComplete="one-time-code"
              inputMode={useRecovery ? 'text' : 'numeric'}
              value={code}
              onChange={(e) =>
                setCode(
                  useRecovery
                    ? e.target.value.toUpperCase().slice(0, 12)
                    : e.target.value.replace(/\D/g, '').slice(0, 6)
                )
              }
              placeholder={useRecovery ? 'XXXX-XXXX' : '000000'}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-3 text-center font-mono text-2xl tracking-[0.25em] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
            />
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-600 dark:text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy || (!useRecovery && code.length !== 6)}
            className="w-full rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition-colors"
          >
            {busy ? 'Verifying...' : 'Unlock vault'}
          </button>

          <div className="text-center pt-1">
            <button
              type="button"
              onClick={() => {
                setUseRecovery((p) => !p);
                setCode('');
                setError(null);
              }}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              {useRecovery ? 'Use authenticator app code' : 'Use a single-use recovery code'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
