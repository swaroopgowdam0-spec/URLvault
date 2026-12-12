# URLVault — Secure URL Management System

URLVault is a full-stack, free-tier-compatible URL management system with strict separation between **Public URLs** (accessible to anyone) and **Private URLs** (encrypted at rest with AES-256-GCM and accessible only to authorized administrators after passwordless Email OTP sign-in and TOTP MFA verification).

---

## Architecture Overview

- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Manrope & JetBrains Mono typography, Lucide Icons.
- **Backend:** Express TypeScript API routes (`/api/*`) with strict security headers, CSRF protection, `Cache-Control: no-store` on private responses, and server-side RBAC.
- **Database:** Supabase Free Tier PostgreSQL (accessed exclusively via the server-side `service_role` key; **no Supabase Auth** is used, and Row Level Security blocks all anonymous/authenticated client access).
- **Email Service:** Resend Free Tier REST API for passwordless 6-digit OTPs and security notifications.
- **Authentication & MFA:** Domain-separated HMAC-SHA256 keyed OTPs (5-min expiry, 60s resend cooldown, 5 max attempts, single-use) + RFC 6238 TOTP MFA (Google Authenticator, Microsoft Authenticator, Authy, 2FAS) with replay protection and single-use hashed recovery codes.

> **Runtime Note:** In this workspace, backend endpoints are implemented in Express (`server.ts` + `server/*.ts`) alongside Vite (`vite.middlewares` in development, static `dist/` in production). All Supabase SQL migrations, Resend templates, AES-256-GCM encryption, and security controls are production-ready and framework-portable.

---

## 1. Required Environment Variables

Create `.env` locally (never commit `.env`) or configure these variables in your hosting environment:

```env
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key

RESEND_API_KEY=re_your_api_key
RESEND_FROM_EMAIL="URLVault <mailer@example.com>"

SUPER_ADMIN_EMAIL=admin@example.com

APP_SECRET=your_secure_random_secret
ENCRYPTION_KEY=your_base64_encoded_32_byte_key
```

Generate cryptographically strong keys:

```bash
# APP_SECRET
openssl rand -base64 32

# ENCRYPTION_KEY (must decode to exactly 32 bytes for AES-256-GCM)
openssl rand -base64 32
```

**Security rules:**
- Never prefix any variable with `VITE_` or `NEXT_PUBLIC_`.
- Never expose `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, `APP_SECRET`, or `ENCRYPTION_KEY` to the browser.

---

## 2. Supabase Configuration

1. Create a free-tier project at [supabase.com](https://supabase.com).
2. Open the **SQL Editor** in your Supabase dashboard.
3. Run the entire migration script in:
   ```
   supabase/migrations/001_initial_schema.sql
   ```
   This creates all 12 tables (`users`, `categories`, `tags`, `urls`, `url_tags`, `auth_otps`, `sessions`, `mfa_credentials`, `mfa_recovery_codes`, `audit_logs`, `rate_limits`, `app_settings`), enables Row Level Security on every table, revokes `anon`/`authenticated` privileges, enforces append-only triggers on `audit_logs`, and installs atomic PostgreSQL RPC functions for rate limiting, OTP verification, TOTP replay prevention, recovery code consumption, and bounded opportunistic cleanup.
4. Copy your **Project URL** (`SUPABASE_URL`) and **Service Role Secret Key** (`SUPABASE_SERVICE_ROLE_KEY`) from **Project Settings → API**.
5. Do **not** enable or configure Supabase Auth.

---

## 3. Resend Configuration

1. Create a free-tier account at [resend.com](https://resend.com).
2. Add and verify your sending domain (DNS SPF/DKIM records).
3. Create an API key with sending permission (`RESEND_API_KEY`).
4. Set `RESEND_FROM_EMAIL` using your verified sender address, e.g. `URLVault <security@yourdomain.com>`.

---

## 4. Local Development

```bash
npm install
cp .env.example .env
# Populate all required variables in .env
npm run dev
```

The server listens on `http://localhost:3000`.

### First-Time Sign-In & MFA Setup

1. Click **Sign in** and enter the email configured in `SUPER_ADMIN_EMAIL`.
2. The server automatically bootstraps this user as `super_admin` on the first OTP request and sends a 6-digit single-use code via Resend.
3. Enter the code to create an authenticated `HttpOnly` session.
4. Open **Private Vault** and complete mandatory TOTP MFA enrollment by scanning the server-generated QR code (or entering the manual key) in Google Authenticator, Microsoft Authenticator, Authy, or 2FAS.
5. Save the 10 single-use recovery codes offline.

---

## 5. GitHub & Production Deployment

1. Push the repository to GitHub (`.gitignore` excludes `.env*` while preserving `.env.example`).
2. Configure all 7 environment variables in your host's environment / secrets panel (Vercel / Cloud Run / Node host).
3. Build command: `npm run build`
4. Start command: `node server.ts` (or use Vercel serverless routing if deploying as Next.js/Express adapter).
5. Verify `/api/health` reports `configured: true` (note: `/api/health` only reports boolean readiness and missing variable names—never secret values).

---

## 6. Security Controls Summary

- **No Private Leakage:** Private URL records store `[Encrypted]` in `title`, `NULL` in `destination_url`, and AES-256-GCM ciphertext (AAD bound to `url:<id>`) in `encrypted_payload`. Private counts, titles, categories, tags, and search results are never returned without an active MFA session.
- **MFA-Protected Private Mutations:** Creating, editing, deleting, changing visibility, or importing private URLs requires an active MFA-unlocked Private Vault session (or a verified authenticator/recovery code if locked). Regenerating recovery codes always requires a fresh TOTP code.
- **Automatic Vault Locking:** Default 5-minute MFA vault window (configurable by Super Admin). When expired or manually locked, private URL data is immediately purged from frontend React memory.
- **CSRF & Cookies:** Session tokens are opaque 256-bit random values stored hashed in PostgreSQL and sent via `HttpOnly` cookies (`__Host-urlvault_session; Secure; SameSite=None; Partitioned` on HTTPS). Mutations require matching `Origin`, `X-Requested-With: URLVault`, and session-bound `X-CSRF-Token`.
- **Safe URLs & CSVs:** Only `http:` and `https:` protocols are accepted (`javascript:`, `data:`, `file:`, etc. are rejected). CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`).
- **Immutable Audit Logs:** Database triggers block `UPDATE` and `DELETE` on `audit_logs`. OTP codes, MFA secrets, session tokens, and private URL destinations are stripped before logging.
- **No Browser Storage:** Application data and session tokens are never stored in `localStorage` or `sessionStorage`.

---

## 7. Current Limitations

- **Direct Destination Access:** MFA protects access inside URLVault; it cannot prevent someone from opening a destination URL directly if they already know it.
- **No Automated Link Checking / Scraping:** Intentionally omitted per security and free-tier constraints.
- **Environment Secrets Required:** Live email OTP delivery and database persistence require valid `SUPABASE_*`, `RESEND_*`, `SUPER_ADMIN_EMAIL`, `APP_SECRET`, and `ENCRYPTION_KEY` values.
