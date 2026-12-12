import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  FolderPlus,
  Globe,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  Trash2,
  UserPlus,
} from 'lucide-react';
import type {
  AdminUserRecord,
  AppSettings,
  AuditLogRecord,
  AuthUser,
  CategoryRecord,
  Visibility,
} from '../types.ts';
import { apiRequest, formatDateTime } from '../lib/api.ts';
import { ConfirmDialog, MfaStepUpModal } from './Modal.tsx';
import { useToast } from './Toast.tsx';

/* ------------------------------------------------------------------------- */
/* Categories Panel                                                          */
/* ------------------------------------------------------------------------- */
export function CategoriesPanel({
  categories,
  user,
  onChanged,
  onSelectCategory,
}: {
  categories: CategoryRecord[];
  user: AuthUser | null;
  onChanged: () => void;
  onSelectCategory: (cat: CategoryRecord) => void;
}) {
  const { notify } = useToast();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [visibility, setVisibility] = useState<Visibility>('public');
  const [busy, setBusy] = useState(false);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await apiRequest('/api/categories', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), description: description.trim(), visibility }),
      });
      setName('');
      setDescription('');
      notify('Category created.', 'success');
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to create category.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await apiRequest(`/api/categories/${id}`, { method: 'DELETE' });
      notify('Category removed.', 'success');
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to delete category.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {user && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5"
        >
          <div className="flex items-center gap-2 mb-4 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <FolderPlus className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            New category
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Category name"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus:border-blue-600 focus:outline-none"
            />
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Short description (optional)"
              className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus:border-blue-600 focus:outline-none"
            />
            <div className="flex gap-2">
              <select
                value={visibility}
                onChange={(e) => setVisibility(e.target.value as Visibility)}
                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-2 text-xs"
              >
                <option value="public">Public</option>
                <option value="private" disabled={!user.mfaUnlocked}>
                  Private
                </option>
              </select>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 px-4 py-2 text-xs font-medium text-white whitespace-nowrap disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                Add
              </button>
            </div>
          </div>
        </form>
      )}

      {categories.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 py-14 text-center">
          <p className="text-sm font-medium text-slate-700 dark:text-slate-300">No categories yet</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Categories organize public and private links into structured collections.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {categories.map((cat) => (
            <div
              key={cat.id}
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
            >
              <button
                type="button"
                onClick={() => onSelectCategory(cat)}
                className="text-left space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {cat.name}
                  </span>
                  {cat.visibility === 'private' ? (
                    <Lock className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                  ) : (
                    <Globe className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                  )}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-2 min-h-[2rem]">
                  {cat.description || 'No description'}
                </p>
              </button>
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 pt-3 border-t border-slate-100 dark:border-slate-800">
                <span className="tabular-nums">
                  {cat.urlCount ?? 0} links · {cat.visibility === 'private' ? 'Private' : 'Public'}
                </span>
                {user && (
                  <button
                    type="button"
                    onClick={() => void handleDelete(cat.id)}
                    aria-label={`Delete ${cat.name}`}
                    className="text-slate-400 hover:text-red-600 dark:hover:text-red-400 transition-colors"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* Audit Logs Panel (Immutable, read-only)                                   */
/* ------------------------------------------------------------------------- */
export function AuditLogsPanel({ user }: { user: AuthUser }) {
  const [items, setItems] = useState<AuditLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [action, setAction] = useState('');
  const [result, setResult] = useState('');
  const [actor, setActor] = useState('');
  const [from, setFrom] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (action.trim()) qs.set('action', action.trim());
      if (result) qs.set('result', result);
      if (actor.trim()) qs.set('actor', actor.trim());
      if (from) qs.set('from', new Date(from).toISOString());
      const res = await apiRequest<{ items: AuditLogRecord[] }>(`/api/audit-logs?${qs.toString()}`);
      setItems(res.items || []);
    } catch {
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, [action, result, actor, from]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
        <input
          type="text"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          placeholder="Filter action (e.g. mfa, url)"
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs focus:border-blue-600 focus:outline-none"
        />
        {user.role === 'super_admin' && (
          <input
            type="text"
            value={actor}
            onChange={(e) => setActor(e.target.value)}
            placeholder="Filter actor email"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs focus:border-blue-600 focus:outline-none"
          />
        )}
        <select
          value={result}
          onChange={(e) => setResult(e.target.value)}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs"
        >
          <option value="">All results</option>
          <option value="success">Success</option>
          <option value="failure">Failure</option>
          <option value="denied">Denied</option>
        </select>
        <input
          type="date"
          value={from}
          onChange={(e) => setFrom(e.target.value)}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs"
        />
        <button
          type="button"
          onClick={() => void load()}
          className="ml-auto inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <th className="py-3 px-4 font-medium">Timestamp</th>
              <th className="py-3 px-4 font-medium">Actor</th>
              <th className="py-3 px-4 font-medium">Action</th>
              <th className="py-3 px-4 font-medium">Result</th>
              <th className="py-3 px-4 font-medium">Resource</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {loading ? (
              Array.from({ length: 4 }).map((_, i) => (
                <tr key={i}>
                  <td colSpan={5} className="py-3.5 px-4">
                    <div className="h-4 w-full rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
                  </td>
                </tr>
              ))
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-10 text-center text-slate-500 dark:text-slate-400">
                  No matching audit log events.
                </td>
              </tr>
            ) : (
              items.map((log) => (
                <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {formatDateTime(log.createdAt)}
                  </td>
                  <td className="py-3 px-4 text-slate-800 dark:text-slate-200">
                    {log.actorEmail || 'System'}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-900 dark:text-slate-100">
                    {log.action}
                  </td>
                  <td
                    className={`py-3 px-4 font-medium capitalize ${
                      log.result === 'success'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : log.result === 'denied'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-red-700 dark:text-red-400'
                    }`}
                  >
                    {log.result}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-500 dark:text-slate-400 truncate max-w-[180px]">
                    {log.resourceType}
                    {log.resourceId ? ` · ${log.resourceId.slice(0, 8)}` : ''}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        Audit records are append-only. OTP codes, MFA secrets, session tokens, and private URL destinations are never logged.
      </p>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* User Management Panel (Super Admin only)                                  */
/* ------------------------------------------------------------------------- */
export function UsersPanel({ currentUser }: { currentUser: AuthUser }) {
  const { notify } = useToast();
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [role, setRole] = useState<'admin' | 'super_admin'>('admin');
  const [confirmTarget, setConfirmTarget] = useState<{
    type: 'reset-mfa' | 'delete';
    user: AdminUserRecord;
  } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiRequest<AdminUserRecord[]>('/api/users');
      setUsers(data);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to load administrators.', 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/users', {
        method: 'POST',
        body: JSON.stringify({ email: email.trim(), fullName: fullName.trim(), role }),
      });
      setEmail('');
      setFullName('');
      notify('Administrator added and invitation email queued.', 'success');
      void load();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to add administrator.', 'error');
    }
  };

  const toggleStatus = async (u: AdminUserRecord) => {
    const next = u.status === 'active' ? 'disabled' : 'active';
    try {
      await apiRequest(`/api/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: next }),
      });
      notify(`Account ${next}.`, 'success');
      void load();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to update status.', 'error');
    }
  };

  const executeConfirm = async () => {
    if (!confirmTarget) return;
    try {
      if (confirmTarget.type === 'reset-mfa') {
        await apiRequest(`/api/users/${confirmTarget.user.id}/reset-mfa`, { method: 'POST' });
        notify('MFA reset initiated and active sessions revoked.', 'success');
      } else {
        await apiRequest(`/api/users/${confirmTarget.user.id}`, { method: 'DELETE' });
        notify('Administrator removed.', 'success');
      }
      setConfirmTarget(null);
      void load();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Action failed.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleInvite}
        className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5"
      >
        <div className="flex items-center gap-2 mb-4 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <UserPlus className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          Add administrator
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            required
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            placeholder="Full name"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus:border-blue-600 focus:outline-none"
          />
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="admin@company.com"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus:border-blue-600 focus:outline-none"
          />
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as 'admin' | 'super_admin')}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
          >
            <option value="admin">Admin</option>
            <option value="super_admin">Super Admin</option>
          </select>
          <button
            type="submit"
            className="rounded-lg bg-blue-600 hover:bg-blue-700 px-4 py-2 text-xs font-medium text-white"
          >
            Add and invite
          </button>
        </div>
      </form>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <th className="py-3 px-4 font-medium">Administrator</th>
              <th className="py-3 px-4 font-medium">Role</th>
              <th className="py-3 px-4 font-medium">MFA</th>
              <th className="py-3 px-4 font-medium">Status</th>
              <th className="py-3 px-4 font-medium">Last login</th>
              <th className="py-3 px-4 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-500">
                  Loading administrators...
                </td>
              </tr>
            ) : (
              users.map((u) => (
                <tr key={u.id}>
                  <td className="py-3 px-4">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{u.fullName}</div>
                    <div className="text-slate-500 dark:text-slate-400 font-mono">{u.email}</div>
                  </td>
                  <td className="py-3 px-4 text-slate-700 dark:text-slate-300">
                    {u.role === 'super_admin' ? 'Super Admin' : 'Admin'}
                  </td>
                  <td className="py-3 px-4 text-slate-700 dark:text-slate-300">
                    {u.mfaEnrolled ? 'Enrolled' : 'Pending'}
                  </td>
                  <td
                    className={`py-3 px-4 font-medium capitalize ${
                      u.status === 'active'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-red-700 dark:text-red-400'
                    }`}
                  >
                    {u.status}
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {formatDateTime(u.lastLoginAt)}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                    <button
                      type="button"
                      onClick={() => setConfirmTarget({ type: 'reset-mfa', user: u })}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Reset MFA
                    </button>
                    {u.id !== currentUser.id && (
                      <>
                        <button
                          type="button"
                          onClick={() => void toggleStatus(u)}
                          className="rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          {u.status === 'active' ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmTarget({ type: 'delete', user: u })}
                          className="rounded-md border border-red-200 dark:border-red-900 px-2.5 py-1 text-xs text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                        >
                          Remove
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <ConfirmDialog
        open={Boolean(confirmTarget)}
        onClose={() => setConfirmTarget(null)}
        onConfirm={executeConfirm}
        destructive={confirmTarget?.type === 'delete'}
        title={confirmTarget?.type === 'reset-mfa' ? 'Reset MFA credentials?' : 'Remove administrator?'}
        message={
          confirmTarget?.type === 'reset-mfa'
            ? `This revokes ${confirmTarget.user.email}'s existing sessions and recovery codes and requires fresh authenticator enrollment.`
            : `Remove ${confirmTarget?.user.email} from URLVault? Their sessions will end immediately.`
        }
        confirmLabel={confirmTarget?.type === 'reset-mfa' ? 'Reset MFA' : 'Remove account'}
      />
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* Settings & Personal MFA Panel                                             */
/* ------------------------------------------------------------------------- */
export function SettingsPanel({
  user,
  onSettingsSaved,
}: {
  user: AuthUser;
  onSettingsSaved: (s: AppSettings) => void;
}) {
  const { notify } = useToast();
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [regenModalOpen, setRegenModalOpen] = useState(false);
  const [newCodes, setNewCodes] = useState<string[] | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    void apiRequest<AppSettings>('/api/settings')
      .then(setSettings)
      .catch(() => {});
  }, []);

  const saveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    setSaving(true);
    try {
      const updated = await apiRequest<AppSettings>('/api/settings', {
        method: 'PATCH',
        body: JSON.stringify(settings),
      });
      setSettings(updated);
      onSettingsSaved(updated);
      notify('Application settings saved.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to save settings.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const regenerateCodes = async (codes: { totpCode?: string }) => {
    const res = await apiRequest<{ ok: boolean; recoveryCodes: string[] }>(
      '/api/mfa/regenerate-recovery-codes',
      {
        method: 'POST',
        body: JSON.stringify({ totpCode: codes.totpCode }),
      }
    );
    setNewCodes(res.recoveryCodes);
    notify('New single-use recovery codes generated.', 'success');
  };

  return (
    <div className="space-y-6 max-w-2xl">
      {/* Personal MFA Section */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Personal MFA security
          </h3>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-4 text-sm">
          <div>
            <p className="text-slate-800 dark:text-slate-200 font-medium">
              Authenticator status: {user.mfaEnrolled ? 'Enabled' : 'Enrollment required'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
              Remaining single-use recovery codes: {user.recoveryCodesRemaining}
            </p>
          </div>
          {user.mfaEnrolled && (
            <button
              type="button"
              onClick={() => setRegenModalOpen(true)}
              className="rounded-lg border border-slate-200 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              Regenerate recovery codes
            </button>
          )}
        </div>

        {newCodes && (
          <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Save these new recovery codes offline — shown only once.
              </span>
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(newCodes.join('\n'));
                  setCopied(true);
                  window.setTimeout(() => setCopied(false), 1800);
                }}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2 font-mono text-xs tabular-nums">
              {newCodes.map((c) => (
                <div key={c} className="select-all">
                  {c}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Super Admin Application Settings */}
      {user.role === 'super_admin' && settings && (
        <form
          onSubmit={saveSettings}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4"
        >
          <div className="flex items-center gap-2.5">
            <Shield className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Application security settings
            </h3>
          </div>

          <div className="space-y-2.5 pb-2 border-b border-slate-100 dark:border-slate-800">
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Login preference
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label
                className={`flex items-start gap-3 rounded-lg border p-3.5 cursor-pointer transition-colors ${
                  settings.loginMethod === 'otp_and_mfa'
                    ? 'border-blue-600 bg-blue-50/60 dark:border-blue-500 dark:bg-blue-950/40'
                    : 'border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                }`}
              >
                <input
                  type="radio"
                  name="loginMethod"
                  checked={settings.loginMethod === 'otp_and_mfa'}
                  onChange={() => setSettings({ ...settings, loginMethod: 'otp_and_mfa' })}
                  className="mt-0.5 text-blue-600"
                />
                <div className="space-y-0.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Email OTP + MFA
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    Sign in with administrator email code, then verify MFA for Private Vault.
                  </p>
                </div>
              </label>

              <label
                className={`flex items-start gap-3 rounded-lg border p-3.5 transition-colors ${
                  !user.mfaEnrolled && settings.loginMethod !== 'mfa_only'
                    ? 'opacity-55 cursor-not-allowed border-slate-200 dark:border-slate-800'
                    : settings.loginMethod === 'mfa_only'
                      ? 'cursor-pointer border-blue-600 bg-blue-50/60 dark:border-blue-500 dark:bg-blue-950/40'
                      : 'cursor-pointer border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                }`}
              >
                <input
                  type="radio"
                  name="loginMethod"
                  disabled={!user.mfaEnrolled && settings.loginMethod !== 'mfa_only'}
                  checked={settings.loginMethod === 'mfa_only'}
                  onChange={() => setSettings({ ...settings, loginMethod: 'mfa_only' })}
                  className="mt-0.5 text-blue-600"
                />
                <div className="space-y-0.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Only MFA
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    {user.mfaEnrolled || settings.loginMethod === 'mfa_only'
                      ? 'Skip email and OTP. Prompt directly for the 6-digit authenticator code.'
                      : 'Enroll your authenticator app first to enable MFA-only login.'}
                  </p>
                </div>
              </label>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Application name
              <input
                type="text"
                value={settings.appName}
                onChange={(e) => setSettings({ ...settings, appName: e.target.value })}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Private Vault MFA session (minutes)
              <input
                type="number"
                min={1}
                max={60}
                value={settings.mfaSessionMinutes}
                onChange={(e) => setSettings({ ...settings, mfaSessionMinutes: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Email OTP expiry (minutes)
              <input
                type="number"
                min={2}
                max={15}
                value={settings.otpExpiryMinutes}
                onChange={(e) => setSettings({ ...settings, otpExpiryMinutes: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              OTP resend cooldown (seconds)
              <input
                type="number"
                min={30}
                max={300}
                value={settings.otpResendCooldownSeconds}
                onChange={(e) =>
                  setSettings({ ...settings, otpResendCooldownSeconds: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Authenticated session duration (hours)
              <input
                type="number"
                min={1}
                max={72}
                value={settings.sessionDurationHours}
                onChange={(e) => setSettings({ ...settings, sessionDurationHours: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
              />
            </label>
            <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 mt-5 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.allowCsvImport}
                onChange={(e) => setSettings({ ...settings, allowCsvImport: e.target.checked })}
              />
              Allow CSV URL import
            </label>
          </div>

          <div className="pt-2">
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white"
            >
              {saving ? 'Saving...' : 'Save settings'}
            </button>
          </div>
        </form>
      )}

      <MfaStepUpModal
        open={regenModalOpen}
        onClose={() => setRegenModalOpen(false)}
        title="Regenerate recovery codes"
        description="This immediately invalidates all previous recovery codes."
        actionLabel="Regenerate"
        onSubmit={regenerateCodes}
      />
    </div>
  );
}
