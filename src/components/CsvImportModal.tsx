import React, { useState } from 'react';
import { ShieldCheck, Upload } from 'lucide-react';
import type { Visibility } from '../types.ts';
import { apiRequest } from '../lib/api.ts';
import { Modal } from './Modal.tsx';

interface CsvImportModalProps {
  open: boolean;
  onClose: () => void;
  mfaUnlocked: boolean;
  onImported: (result: { imported: number; skipped: number }) => void;
}

export function CsvImportModal({ open, onClose, mfaUnlocked, onImported }: CsvImportModalProps) {
  const [visibility, setVisibility] = useState<Visibility>('public');
  const [csv, setCsv] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<{ imported: number; skipped: number; errors: string[] } | null>(null);

  const includesPrivate =
    visibility === 'private' || /(^|[,\n\r"])private([,\n\r"]|$)/i.test(csv);
  const needsFreshMfa = includesPrivate && !mfaUnlocked;

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setCsv(text);
    setError(null);
    setSummary(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSummary(null);
    if (!csv.trim()) {
      setError('Upload a CSV file or paste CSV rows.');
      return;
    }
    if (needsFreshMfa && !/^\d{6}$/.test(totpCode.trim())) {
      setError('Enter a 6-digit authenticator code to import private URLs.');
      return;
    }

    setBusy(true);
    try {
      const res = await apiRequest<{
        ok: boolean;
        imported: number;
        skipped: number;
        errors: string[];
      }>('/api/urls/import/csv', {
        method: 'POST',
        body: JSON.stringify({
          csv,
          visibility,
          totpCode: needsFreshMfa ? totpCode.trim() : undefined,
        }),
      });
      setSummary({ imported: res.imported, skipped: res.skipped, errors: res.errors || [] });
      onImported({ imported: res.imported, skipped: res.skipped });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Import failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Import URLs from CSV"
      description="Expected columns: title, destination_url, description, visibility, category, tags (semicolon-separated), favourite, status."
      maxWidthClass="max-w-xl"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="flex flex-wrap items-center gap-4">
          <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
            Default visibility
            <select
              value={visibility}
              onChange={(e) => setVisibility(e.target.value as Visibility)}
              className="mt-1 block rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="public">Public</option>
              <option value="private" disabled={!mfaUnlocked}>
                Private Vault {!mfaUnlocked ? '(unlock MFA first)' : ''}
              </option>
            </select>
          </label>

          <label className="mt-4 inline-flex items-center gap-2 cursor-pointer rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors">
            <Upload className="w-3.5 h-3.5" />
            Choose CSV file
            <input type="file" accept=".csv,text/csv" onChange={(e) => void handleFile(e)} className="sr-only" />
          </label>
        </div>

        <textarea
          rows={6}
          value={csv}
          onChange={(e) => setCsv(e.target.value)}
          placeholder={'title,destination_url,description,visibility,category,tags,favourite,status\nCloud Docs,https://cloud.example.com,Platform documentation,public,Engineering,docs;cloud,no,active'}
          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
        />

        {needsFreshMfa && (
          <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/60 p-3.5 space-y-2">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-100">
              <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              MFA verification required for private CSV entries
            </div>
            <input
              type="text"
              inputMode="numeric"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-center font-mono text-lg tracking-[0.25em]"
            />
          </div>
        )}

        {summary && (
          <div className="rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 p-3 text-xs text-emerald-900 dark:text-emerald-200 space-y-1">
            <p className="font-medium tabular-nums">
              Imported {summary.imported} URLs · Skipped {summary.skipped} rows
            </p>
            {summary.errors.map((err, idx) => (
              <p key={idx} className="text-emerald-800 dark:text-emerald-300">
                {err}
              </p>
            ))}
          </div>
        )}

        {error && (
          <p role="alert" className="text-xs text-red-600 dark:text-red-400">
            {error}
          </p>
        )}

        <div className="flex items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            Close
          </button>
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white"
          >
            {busy ? 'Importing...' : 'Import URLs'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
