-- URLVault — Initial Supabase PostgreSQL Schema Migration
-- Compatible with Supabase Free Tier PostgreSQL
-- IMPORTANT: Run this migration via Supabase SQL Editor or Supabase CLI.
-- Do NOT enable Supabase Auth; URLVault manages authentication exclusively
-- through server-side passwordless email OTP + TOTP MFA using the service role key.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Helper: Automatic updated_at trigger
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------------
-- 1. users — Administrator identities and RBAC roles
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK (role IN ('admin', 'super_admin')) DEFAULT 'admin',
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled')) DEFAULT 'active',
  invited_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON public.users (LOWER(email));
CREATE INDEX IF NOT EXISTS idx_users_role_status ON public.users (role, status);

CREATE TRIGGER trg_users_updated_at
  BEFORE UPDATE ON public.users
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ---------------------------------------------------------------------------
-- 2. categories — Visibility-scoped URL categories
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.categories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')) DEFAULT 'public',
  created_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (slug, visibility)
);

CREATE INDEX IF NOT EXISTS idx_categories_visibility ON public.categories (visibility, name);

CREATE TRIGGER trg_categories_updated_at
  BEFORE UPDATE ON public.categories
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ---------------------------------------------------------------------------
-- 3. tags — Visibility-scoped tags
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.tags (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')) DEFAULT 'public',
  created_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (slug, visibility)
);

CREATE INDEX IF NOT EXISTS idx_tags_visibility ON public.tags (visibility, name);

-- ---------------------------------------------------------------------------
-- 4. urls — Public records & AES-256-GCM encrypted private records
-- For private rows, title stores '[Encrypted]', destination_url and
-- description are NULL, and encrypted_payload contains the authenticated
-- ciphertext (title, destination_url, description).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.urls (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title TEXT NOT NULL,
  destination_url TEXT,
  normalized_url_hash TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  encrypted_payload TEXT,
  visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')) DEFAULT 'public',
  category_id UUID REFERENCES public.categories(id) ON DELETE SET NULL,
  is_favourite BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL CHECK (status IN ('active', 'archived')) DEFAULT 'active',
  created_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_accessed_at TIMESTAMPTZ,
  access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
  CONSTRAINT chk_urls_storage_isolation CHECK (
    (visibility = 'public' AND destination_url IS NOT NULL AND encrypted_payload IS NULL)
    OR
    (visibility = 'private' AND destination_url IS NULL AND encrypted_payload IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_urls_visibility_status ON public.urls (visibility, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_urls_category_id ON public.urls (category_id);
CREATE INDEX IF NOT EXISTS idx_urls_favourite ON public.urls (visibility, is_favourite) WHERE is_favourite = TRUE;
CREATE INDEX IF NOT EXISTS idx_urls_last_accessed ON public.urls (visibility, last_accessed_at DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_urls_normalized_hash ON public.urls (visibility, normalized_url_hash);

CREATE TRIGGER trg_urls_updated_at
  BEFORE UPDATE ON public.urls
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ---------------------------------------------------------------------------
-- 5. url_tags — Many-to-many URL <-> Tag join table
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.url_tags (
  url_id UUID NOT NULL REFERENCES public.urls(id) ON DELETE CASCADE,
  tag_id UUID NOT NULL REFERENCES public.tags(id) ON DELETE CASCADE,
  PRIMARY KEY (url_id, tag_id)
);

CREATE INDEX IF NOT EXISTS idx_url_tags_tag_id ON public.url_tags (tag_id);

-- ---------------------------------------------------------------------------
-- 6. auth_otps — Keyed-hash, single-use Email OTPs
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.auth_otps (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  email_hash TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  request_ip_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_otps_email_created ON public.auth_otps (email_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_otps_expires_at ON public.auth_otps (expires_at);

-- ---------------------------------------------------------------------------
-- 7. sessions — Server-side hashed sessions with bounded MFA vault window
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  mfa_verified_at TIMESTAMPTZ,
  mfa_expires_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  user_agent TEXT NOT NULL DEFAULT '',
  ip_hash TEXT,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON public.sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON public.sessions (expires_at);

-- ---------------------------------------------------------------------------
-- 8. mfa_credentials — Encrypted TOTP secrets & replay protection state
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.mfa_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL UNIQUE REFERENCES public.users(id) ON DELETE CASCADE,
  encrypted_secret TEXT,
  pending_encrypted_secret TEXT,
  is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  last_used_step BIGINT,
  enrolled_at TIMESTAMPTZ,
  recovery_reset_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TRIGGER trg_mfa_credentials_updated_at
  BEFORE UPDATE ON public.mfa_credentials
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ---------------------------------------------------------------------------
-- 9. mfa_recovery_codes — Keyed-hash single-use MFA recovery codes
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.mfa_recovery_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user_active
  ON public.mfa_recovery_codes (user_id) WHERE consumed_at IS NULL;

-- ---------------------------------------------------------------------------
-- 10. audit_logs — Append-only security & administrative audit trail
-- Never store OTP codes, private URL destinations, MFA secrets, or tokens.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES public.users(id) ON DELETE SET NULL,
  actor_email TEXT,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT,
  result TEXT NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON public.audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON public.audit_logs (action, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON public.audit_logs (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_result ON public.audit_logs (result, created_at DESC);

-- Prevent modification or deletion of audit log rows
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only and cannot be modified or deleted';
END;
$$;

CREATE TRIGGER trg_audit_logs_immutable_update
  BEFORE UPDATE ON public.audit_logs
  FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_log_mutation();

CREATE TRIGGER trg_audit_logs_immutable_delete
  BEFORE DELETE ON public.audit_logs
  FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- ---------------------------------------------------------------------------
-- 11. rate_limits — Database-backed atomic rate limit counters
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.rate_limits (
  key TEXT PRIMARY KEY,
  window_start TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  count INTEGER NOT NULL DEFAULT 1 CHECK (count >= 0),
  blocked_until TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_updated_at ON public.rate_limits (updated_at);

-- ---------------------------------------------------------------------------
-- 12. app_settings — Application configuration (Super Admin managed)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.app_settings (
  key TEXT PRIMARY KEY,
  value JSONB NOT NULL,
  updated_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO public.app_settings (key, value)
VALUES
  ('mfa_session_minutes', '5'::jsonb),
  ('otp_expiry_minutes', '5'::jsonb),
  ('otp_resend_cooldown_seconds', '60'::jsonb),
  ('session_duration_hours', '12'::jsonb),
  ('app_name', '"URLVault"'::jsonb),
  ('allow_csv_import', 'true'::jsonb)
ON CONFLICT (key) DO NOTHING;

-- ---------------------------------------------------------------------------
-- Atomic RPC Functions (server-side service_role only)
-- ---------------------------------------------------------------------------

-- 1. Atomic fixed-window rate limit check + increment
CREATE OR REPLACE FUNCTION public.check_rate_limit(
  p_key TEXT,
  p_max_requests INTEGER,
  p_window_seconds INTEGER
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now TIMESTAMPTZ := NOW();
  v_row public.rate_limits%ROWTYPE;
  v_retry INTEGER;
BEGIN
  INSERT INTO public.rate_limits (key, window_start, count, updated_at)
  VALUES (p_key, v_now, 1, v_now)
  ON CONFLICT (key) DO UPDATE SET
    count = CASE
      WHEN public.rate_limits.window_start + make_interval(secs => p_window_seconds) <= v_now THEN 1
      ELSE public.rate_limits.count + 1
    END,
    window_start = CASE
      WHEN public.rate_limits.window_start + make_interval(secs => p_window_seconds) <= v_now THEN v_now
      ELSE public.rate_limits.window_start
    END,
    updated_at = v_now
  RETURNING * INTO v_row;

  IF v_row.count > p_max_requests THEN
    v_retry := GREATEST(1, CEIL(EXTRACT(EPOCH FROM (
      v_row.window_start + make_interval(secs => p_window_seconds) - v_now
    )))::INTEGER);
    RETURN jsonb_build_object(
      'allowed', FALSE,
      'remaining', 0,
      'retry_after_seconds', v_retry
    );
  END IF;

  RETURN jsonb_build_object(
    'allowed', TRUE,
    'remaining', GREATEST(0, p_max_requests - v_row.count),
    'retry_after_seconds', 0
  );
END;
$$;

-- 2. Atomic single-use OTP verification with attempt tracking
CREATE OR REPLACE FUNCTION public.verify_email_otp_atomic(
  p_email_hash TEXT,
  p_otp_hash TEXT
)
RETURNS TABLE (
  status TEXT,
  user_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_otp public.auth_otps%ROWTYPE;
BEGIN
  SELECT ao.*
  INTO v_otp
  FROM public.auth_otps AS ao
  WHERE ao.email_hash = p_email_hash
    AND ao.consumed_at IS NULL
  ORDER BY ao.created_at DESC
  LIMIT 1
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::TEXT, NULL::UUID;
    RETURN;
  END IF;

  IF v_otp.expires_at < NOW() THEN
    UPDATE public.auth_otps AS ao SET consumed_at = NOW() WHERE ao.id = v_otp.id;
    RETURN QUERY SELECT 'expired'::TEXT, NULL::UUID;
    RETURN;
  END IF;

  IF v_otp.attempts >= v_otp.max_attempts THEN
    UPDATE public.auth_otps AS ao SET consumed_at = NOW() WHERE ao.id = v_otp.id;
    RETURN QUERY SELECT 'locked'::TEXT, NULL::UUID;
    RETURN;
  END IF;

  IF v_otp.otp_hash = p_otp_hash THEN
    UPDATE public.auth_otps AS ao
    SET consumed_at = NOW(), attempts = ao.attempts + 1
    WHERE ao.id = v_otp.id;
    -- Invalidate any older unconsumed OTPs for this user
    UPDATE public.auth_otps AS ao
    SET consumed_at = NOW()
    WHERE ao.user_id = v_otp.user_id
      AND ao.consumed_at IS NULL
      AND ao.id <> v_otp.id;
    RETURN QUERY SELECT 'verified'::TEXT, v_otp.user_id;
    RETURN;
  END IF;

  UPDATE public.auth_otps AS ao
  SET attempts = ao.attempts + 1,
      consumed_at = CASE WHEN ao.attempts + 1 >= ao.max_attempts THEN NOW() ELSE NULL END
  WHERE ao.id = v_otp.id;

  IF v_otp.attempts + 1 >= v_otp.max_attempts THEN
    RETURN QUERY SELECT 'locked'::TEXT, v_otp.user_id;
  ELSE
    RETURN QUERY SELECT 'invalid'::TEXT, v_otp.user_id;
  END IF;
END;
$$;

-- 3. Atomic TOTP replay protection step advancement
CREATE OR REPLACE FUNCTION public.advance_totp_step(
  p_user_id UUID,
  p_step BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_updated INTEGER;
BEGIN
  UPDATE public.mfa_credentials
  SET last_used_step = p_step,
      updated_at = NOW()
  WHERE user_id = p_user_id
    AND is_enabled = TRUE
    AND (last_used_step IS NULL OR last_used_step < p_step);

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN v_updated = 1;
END;
$$;

-- 4. Atomic single-use recovery code consumption
CREATE OR REPLACE FUNCTION public.consume_recovery_code(
  p_user_id UUID,
  p_code_hash TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_code_id UUID;
BEGIN
  SELECT id
  INTO v_code_id
  FROM public.mfa_recovery_codes
  WHERE user_id = p_user_id
    AND code_hash = p_code_hash
    AND consumed_at IS NULL
  LIMIT 1
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;

  UPDATE public.mfa_recovery_codes
  SET consumed_at = NOW()
  WHERE id = v_code_id;

  RETURN TRUE;
END;
$$;

-- 5. Atomic URL access counter increment
CREATE OR REPLACE FUNCTION public.increment_url_access(p_url_id UUID)
RETURNS TABLE (access_count INTEGER, last_accessed_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  UPDATE public.urls
  SET access_count = public.urls.access_count + 1,
      last_accessed_at = NOW()
  WHERE id = p_url_id
  RETURNING public.urls.access_count, public.urls.last_accessed_at;
END;
$$;

-- 6. Bounded opportunistic cleanup for expired auth/rate-limit records
CREATE OR REPLACE FUNCTION public.cleanup_expired_records(p_batch_size INTEGER DEFAULT 100)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER := 0;
  v_tmp INTEGER := 0;
BEGIN
  WITH doomed AS (
    SELECT id FROM public.auth_otps
    WHERE expires_at < NOW() - INTERVAL '1 hour'
       OR (consumed_at IS NOT NULL AND consumed_at < NOW() - INTERVAL '1 day')
    LIMIT p_batch_size
  )
  DELETE FROM public.auth_otps WHERE id IN (SELECT id FROM doomed);
  GET DIAGNOSTICS v_tmp = ROW_COUNT;
  v_deleted := v_deleted + v_tmp;

  WITH doomed AS (
    SELECT id FROM public.sessions
    WHERE expires_at < NOW() - INTERVAL '1 day'
       OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '1 day')
    LIMIT p_batch_size
  )
  DELETE FROM public.sessions WHERE id IN (SELECT id FROM doomed);
  GET DIAGNOSTICS v_tmp = ROW_COUNT;
  v_deleted := v_deleted + v_tmp;

  WITH doomed AS (
    SELECT key FROM public.rate_limits
    WHERE updated_at < NOW() - INTERVAL '6 hours'
    LIMIT p_batch_size
  )
  DELETE FROM public.rate_limits WHERE key IN (SELECT key FROM doomed);
  GET DIAGNOSTICS v_tmp = ROW_COUNT;
  v_deleted := v_deleted + v_tmp;

  RETURN v_deleted;
END;
$$;

-- ---------------------------------------------------------------------------
-- Row Level Security (Deny ALL anon & authenticated direct access)
-- All database reads/writes flow through the server using service_role.
-- ---------------------------------------------------------------------------
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.urls ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.url_tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_otps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mfa_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.app_settings ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.users FROM anon, authenticated;
REVOKE ALL ON public.categories FROM anon, authenticated;
REVOKE ALL ON public.tags FROM anon, authenticated;
REVOKE ALL ON public.urls FROM anon, authenticated;
REVOKE ALL ON public.url_tags FROM anon, authenticated;
REVOKE ALL ON public.auth_otps FROM anon, authenticated;
REVOKE ALL ON public.sessions FROM anon, authenticated;
REVOKE ALL ON public.mfa_credentials FROM anon, authenticated;
REVOKE ALL ON public.mfa_recovery_codes FROM anon, authenticated;
REVOKE ALL ON public.audit_logs FROM anon, authenticated;
REVOKE ALL ON public.rate_limits FROM anon, authenticated;
REVOKE ALL ON public.app_settings FROM anon, authenticated;

REVOKE ALL ON FUNCTION public.check_rate_limit(TEXT, INTEGER, INTEGER) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.verify_email_otp_atomic(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.advance_totp_step(UUID, BIGINT) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.consume_recovery_code(UUID, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.increment_url_access(UUID) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.cleanup_expired_records(INTEGER) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.check_rate_limit(TEXT, INTEGER, INTEGER) TO service_role;
GRANT EXECUTE ON FUNCTION public.verify_email_otp_atomic(TEXT, TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.advance_totp_step(UUID, BIGINT) TO service_role;
GRANT EXECUTE ON FUNCTION public.consume_recovery_code(UUID, TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.increment_url_access(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.cleanup_expired_records(INTEGER) TO service_role;
