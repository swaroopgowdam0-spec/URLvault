-- URLVault Migration 002: Fix ambiguous column reference "user_id" in verify_email_otp_atomic
-- Safe to run on existing databases where 001_initial_schema.sql has already been applied.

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

REVOKE ALL ON FUNCTION public.verify_email_otp_atomic(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.verify_email_otp_atomic(TEXT, TEXT) TO service_role;
