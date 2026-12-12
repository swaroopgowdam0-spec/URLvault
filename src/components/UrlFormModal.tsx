import React, { useEffect, useState } from 'react';
import { AlertTriangle, Globe, Lock, ShieldCheck } from 'lucide-react';
import type { CategoryRecord, UrlRecord, UrlStatus, Visibility } from '../types.ts';
import { apiRequest, isSafeHttpUrl } from '../lib/api.ts';
import { Modal } from './Modal.tsx';

interface UrlFormModalProps {
  open: boolean;
  onClose: () => void;
  editingUrl: UrlRecord | null;
  defaultVisibility: Visibility;
  categories: CategoryRecord[];
  mfaUnlocked: boolean;
  onSaved: (saved: UrlRecord) => void;
}

export function UrlFormModal({
  open,
  onClose,
  editingUrl,
  defaultVisibility,
  categories,
  mfaUnlocked,
  onSaved,
}: UrlFormModalProps) {
  const [title, setTitle] = useState('');
  const [destinationUrl, setDestinationUrl] = useState('');
  const [description, setDescription] = useState('');
  const [visibility, setVisibility] = useState<Visibility>(defaultVisibility);
  const [categoryId, setCategoryId] = useState<string>('');
  const [tagsInput, setTagsInput] = useState('');
  const [isFavourite, setIsFavourite] = useState(false);
  const [status, setStatus] = useState<UrlStatus>('active');
  const [totpCode, setTotpCode] = useState('');
  const [confirmMakePublic, setConfirmMakePublic] = useState(false);
  const [duplicateWarning, setDuplicateWarning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    if (editingUrl) {
      setTitle(editingUrl.title);
      setDestinationUrl(editingUrl.destinationUrl);
      setDescription(editingUrl.description);
      setVisibility(editingUrl.visibility);
      setCategoryId(editingUrl.categoryId || '');
      setTagsInput(editingUrl.tags.map((t) => t.name).join(', '));
      setIsFavourite(editingUrl.isFavourite);
      setStatus(editingUrl.status);
    } else {
      setTitle('');
      setDestinationUrl('');
      setDescription('');
      setVisibility(mfaUnlocked ? defaultVisibility : 'public');
      setCategoryId('');
      setTagsInput('');
      setIsFavourite(false);
      setStatus('active');
    }
    setTotpCode('');
    setConfirmMakePublic(false);
    setDuplicateWarning(false);
    setError(null);
  }, [open, editingUrl, defaultVisibility, mfaUnlocked]);

  const visibilityChanged = Boolean(editingUrl && editingUrl.visibility !== visibility);
  const downgradingToPublic = Boolean(
    editingUrl && editingUrl.visibility === 'private' && visibility === 'public'
  );
  const needsFreshMfa =
    !mfaUnlocked &&
    (visibility === 'private' || editingUrl?.visibility === 'private' || visibilityChanged);

  const scopedCategories = categories.filter((c) => c.visibility === visibility);

  const checkDuplicate = async () => {
    if (!isSafeHttpUrl(destinationUrl)) {
      setDuplicateWarning(false);
      return;
    }
    if (visibility === 'private' && !mfaUnlocked) return;
    try {
      const res = await apiRequest<{ duplicate: boolean }>('/api/urls/check-duplicate', {
        method: 'POST',
        body: JSON.stringify({
          url: destinationUrl.trim(),
          visibility,
          excludeId: editingUrl?.id,
        }),
      });
      setDuplicateWarning(res.duplicate);
    } catch {
      setDuplicateWarning(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!title.trim()) {
      setError('Title is required.');
      return;
    }
    if (!isSafeHttpUrl(destinationUrl)) {
      setError('Enter a valid http:// or https:// URL. Unsafe protocols are rejected.');
      return;
    }
    if (downgradingToPublic && !confirmMakePublic) {
      setError('Confirm that you understand making a private URL public exposes it to everyone.');
      return;
    }
    if (needsFreshMfa && !/^\d{6}$/.test(totpCode.trim())) {
      setError('Enter a fresh 6-digit authenticator code to authorize this change.');
      return;
    }

    const tags = tagsInput
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    const payload: Record<string, unknown> = {
      title: title.trim(),
      destinationUrl: destinationUrl.trim(),
      description: description.trim(),
      visibility,
      categoryId: categoryId || null,
      tags,
      isFavourite,
      status,
    };
    if (needsFreshMfa) {
      payload.totpCode = totpCode.trim();
    }

    setSaving(true);
    try {
      const saved = editingUrl
        ? await apiRequest<UrlRecord>(`/api/urls/${editingUrl.id}`, {
            method: 'PATCH',
            body: JSON.stringify(payload),
          })
        : await apiRequest<UrlRecord>('/api/urls', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
      onSaved(saved);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save URL.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={editingUrl ? 'Edit URL' : 'Add URL'}
      description="Only http:// and https:// URLs are allowed. Private URLs are encrypted with AES-256-GCM."
      maxWidthClass="max-w-xl"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Visibility selector */}
        <div>
          <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
            Visibility
          </span>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => {
                setVisibility('public');
                setCategoryId('');
              }}
              className={`flex items-center justify-center gap-2 rounded-lg border px-3 py-2.5 text-xs font-medium transition-colors ${
                visibility === 'public'
                  ? 'border-blue-600 bg-blue-50 text-blue-700 dark:border-blue-500 dark:bg-blue-950/50 dark:text-blue-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              <Globe className="w-4 h-4" />
              Public
            </button>
            <button
              type="button"
              disabled={!mfaUnlocked}
              onClick={() => {
                setVisibility('private');
                setCategoryId('');
              }}
              className={`flex items-center justify-center gap-2 rounded-lg border px-3 py-2.5 text-xs font-medium transition-colors disabled:opacity-45 disabled:cursor-not-allowed ${
                visibility === 'private'
                  ? 'border-blue-600 bg-blue-50 text-blue-700 dark:border-blue-500 dark:bg-blue-950/50 dark:text-blue-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              <Lock className="w-4 h-4" />
              {mfaUnlocked ? 'Private Vault' : 'Private (Unlock MFA)'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Title *
            </label>
            <input
              type="text"
              required
              maxLength={160}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Production API Documentation"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Destination URL *
            </label>
            <input
              type="url"
              required
              maxLength={2048}
              value={destinationUrl}
              onChange={(e) => setDestinationUrl(e.target.value)}
              onBlur={() => void checkDuplicate()}
              placeholder="https://example.com/resource"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
            />
            {duplicateWarning && (
              <p className="mt-1.5 flex items-center gap-1.5 text-xs text-amber-700 dark:text-amber-400">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                A matching URL already exists in this visibility scope.
              </p>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Description
            </label>
            <textarea
              rows={2}
              maxLength={1000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Optional context about this link"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none resize-none"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Category
            </label>
            <select
              value={categoryId}
              onChange={(e) => setCategoryId(e.target.value)}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
            >
              <option value="">Uncategorized</option>
              {scopedCategories.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Tags (comma-separated)
            </label>
            <input
              type="text"
              value={tagsInput}
              onChange={(e) => setTagsInput(e.target.value)}
              placeholder="docs, cloud, internal"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 pt-1">
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={isFavourite}
              onChange={(e) => setIsFavourite(e.target.checked)}
              className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            Mark as favourite
          </label>
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={status === 'archived'}
              onChange={(e) => setStatus(e.target.checked ? 'archived' : 'active')}
              className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            Archived
          </label>
        </div>

        {downgradingToPublic && (
          <div className="rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/40 p-3.5 space-y-2">
            <div className="flex items-start gap-2 text-xs text-amber-900 dark:text-amber-200">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>Converting this private URL to public makes its title, description, and destination visible to everyone without login.</span>
            </div>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-amber-900 dark:text-amber-200 cursor-pointer">
              <input
                type="checkbox"
                checked={confirmMakePublic}
                onChange={(e) => setConfirmMakePublic(e.target.checked)}
              />
              I confirm making this URL public
            </label>
          </div>
        )}

        {needsFreshMfa && (
          <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/60 p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-100">
              <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              Fresh MFA verification required
            </div>
            <input
              type="text"
              autoComplete="one-time-code"
              inputMode="numeric"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-center font-mono text-lg tracking-[0.25em] text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
            />
          </div>
        )}

        {error && (
          <p role="alert" className="text-xs text-red-600 dark:text-red-400">
            {error}
          </p>
        )}

        <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            disabled={saving}
            className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white transition-colors"
          >
            {saving ? 'Saving...' : editingUrl ? 'Save changes' : 'Add URL'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
