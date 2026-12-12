import { z } from 'zod';

const BLOCKED_PROTOCOLS = new Set(['javascript:', 'data:', 'file:', 'vbscript:', 'blob:', 'ftp:']);

export function validateSafeHttpUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new Error('URL must be between 1 and 2048 characters.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Enter a valid URL including https:// or http://.');
  }
  const proto = parsed.protocol.toLowerCase();
  if (BLOCKED_PROTOCOLS.has(proto) || (proto !== 'https:' && proto !== 'http:')) {
    throw new Error('Only http:// and https:// URLs are permitted.');
  }
  if (!parsed.hostname || parsed.hostname.length > 253) {
    throw new Error('URL must include a valid hostname.');
  }
  return parsed.toString();
}

export const safeUrlSchema = z
  .string()
  .trim()
  .min(1, 'Destination URL is required.')
  .max(2048)
  .transform((val, ctx) => {
    try {
      return validateSafeHttpUrl(val);
    } catch (err) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: err instanceof Error ? err.message : 'Invalid URL protocol.',
      });
      return z.NEVER;
    }
  });

export const emailSchema = z.string().trim().toLowerCase().email('Enter a valid email address.').max(254);

export const otpSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, 'Enter the 6-digit verification code.');

export const totpSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, 'Enter the 6-digit authenticator code.');

export const createUrlSchema = z.object({
  title: z.string().trim().min(1, 'Title is required.').max(160),
  destinationUrl: safeUrlSchema,
  description: z.string().trim().max(1000).optional().default(''),
  visibility: z.enum(['public', 'private']).default('public'),
  categoryId: z.string().uuid().nullable().optional().default(null),
  tags: z.array(z.string().trim().min(1).max(40)).max(15).optional().default([]),
  isFavourite: z.boolean().optional().default(false),
  status: z.enum(['active', 'archived']).optional().default('active'),
  totpCode: z.string().trim().optional(),
  recoveryCode: z.string().trim().optional(),
});

export const updateUrlSchema = z.object({
  title: z.string().trim().min(1).max(160).optional(),
  destinationUrl: safeUrlSchema.optional(),
  description: z.string().trim().max(1000).optional(),
  visibility: z.enum(['public', 'private']).optional(),
  categoryId: z.string().uuid().nullable().optional(),
  tags: z.array(z.string().trim().min(1).max(40)).max(15).optional(),
  isFavourite: z.boolean().optional(),
  status: z.enum(['active', 'archived']).optional(),
  totpCode: z.string().trim().optional(),
  recoveryCode: z.string().trim().optional(),
});

export const categorySchema = z.object({
  name: z.string().trim().min(1, 'Category name is required.').max(64),
  description: z.string().trim().max(240).optional().default(''),
  visibility: z.enum(['public', 'private']).default('public'),
});

export const tagSchema = z.object({
  name: z.string().trim().min(1, 'Tag name is required.').max(40),
  visibility: z.enum(['public', 'private']).default('public'),
});

export const inviteUserSchema = z.object({
  email: emailSchema,
  fullName: z.string().trim().min(1, 'Full name is required.').max(120),
  role: z.enum(['admin', 'super_admin']).default('admin'),
});

export const updateUserSchema = z.object({
  fullName: z.string().trim().min(1).max(120).optional(),
  role: z.enum(['admin', 'super_admin']).optional(),
  status: z.enum(['active', 'disabled']).optional(),
});

export const updateSettingsSchema = z.object({
  appName: z.string().trim().min(1).max(60).optional(),
  mfaSessionMinutes: z.number().int().min(1).max(60).optional(),
  otpExpiryMinutes: z.number().int().min(2).max(15).optional(),
  otpResendCooldownSeconds: z.number().int().min(30).max(300).optional(),
  sessionDurationHours: z.number().int().min(1).max(72).optional(),
  allowCsvImport: z.boolean().optional(),
  loginMethod: z.enum(['otp_and_mfa', 'mfa_only']).optional(),
});

export function slugify(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'item';
}

export function neutralizeCsvCell(value: string | number | boolean | null | undefined): string {
  const str = value === null || value === undefined ? '' : String(value);
  const needsPrefix = /^[=+\-@\t\r]/.test(str);
  const safe = needsPrefix ? `'${str}` : str;
  const escaped = safe.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function parseCsv(content: string): Array<Record<string, string>> {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    const next = content[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\n' || (ch === '\r' && next === '\n')) {
      if (ch === '\r') i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = '';
    } else if (ch !== '\r') {
      field += ch;
    }
  }
  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) {
    rows.push(row);
  }

  if (rows.length < 2) return [];
  const headers = rows[0].map((h) => h.toLowerCase().trim());
  return rows.slice(1).map((r) => {
    const obj: Record<string, string> = {};
    headers.forEach((header, idx) => {
      obj[header] = r[idx] ?? '';
    });
    return obj;
  });
}

export function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}
