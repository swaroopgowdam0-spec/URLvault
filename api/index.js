// server/app.ts
import express from "express";

// server/config.ts
import crypto from "node:crypto";
var REQUIRED_ENV_VARS = [
  "SUPABASE_URL",
  "SUPABASE_SERVICE_ROLE_KEY",
  "RESEND_API_KEY",
  "RESEND_FROM_EMAIL",
  "SUPER_ADMIN_EMAIL",
  "APP_SECRET",
  "ENCRYPTION_KEY"
];
var ephemeralAppSecret = crypto.randomBytes(32);
function getMissingEnvVars() {
  const missing = [];
  for (const key of REQUIRED_ENV_VARS) {
    const val = process.env[key];
    if (!val || !val.trim() || val.trim().startsWith("your_") || val.trim() === "re_your_api_key") {
      missing.push(key);
    }
  }
  return missing;
}
function isSupabaseConfigured() {
  const url = process.env.SUPABASE_URL?.trim() || "";
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || "";
  return Boolean(url && key) && url.startsWith("https://") && !url.includes("your-project.supabase.co") && !key.startsWith("your_");
}
function isResendConfigured() {
  const key = process.env.RESEND_API_KEY?.trim() || "";
  const from = process.env.RESEND_FROM_EMAIL?.trim() || "";
  return Boolean(key && from) && !key.startsWith("re_your_") && !from.includes("mailer@example.com");
}
function isCryptoConfigured() {
  const appSecret = process.env.APP_SECRET?.trim() || "";
  const encKey = process.env.ENCRYPTION_KEY?.trim() || "";
  if (!appSecret || appSecret.startsWith("your_") || appSecret.length < 16) return false;
  if (!encKey || encKey.startsWith("your_")) return false;
  try {
    return Buffer.from(encKey, "base64").length === 32;
  } catch {
    return false;
  }
}
function getConfigIssues() {
  const issues = [];
  const supaUrl = process.env.SUPABASE_URL?.trim() || "";
  const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || "";
  if (!supaUrl || supaUrl.includes("your-project.supabase.co")) {
    issues.push("SUPABASE_URL is missing.");
  } else if (!supaUrl.startsWith("https://")) {
    issues.push("SUPABASE_URL must start with https://.");
  }
  if (!supaKey || supaKey.startsWith("your_")) {
    issues.push("SUPABASE_SERVICE_ROLE_KEY is missing.");
  }
  const resendKey = process.env.RESEND_API_KEY?.trim() || "";
  const resendFrom = process.env.RESEND_FROM_EMAIL?.trim() || "";
  if (!resendKey || resendKey.startsWith("re_your_")) {
    issues.push("RESEND_API_KEY is missing.");
  }
  if (!resendFrom || resendFrom.includes("mailer@example.com")) {
    issues.push("RESEND_FROM_EMAIL is missing.");
  }
  const superAdmin = process.env.SUPER_ADMIN_EMAIL?.trim().toLowerCase() || "";
  if (!superAdmin || superAdmin === "admin@example.com" || !superAdmin.includes("@")) {
    issues.push("SUPER_ADMIN_EMAIL must be set to a valid email address.");
  }
  const appSecret = process.env.APP_SECRET?.trim() || "";
  if (!appSecret || appSecret.startsWith("your_")) {
    issues.push("APP_SECRET is missing.");
  } else if (appSecret.length < 16) {
    issues.push(`APP_SECRET must be at least 16 characters (currently ${appSecret.length}).`);
  }
  const encKey = process.env.ENCRYPTION_KEY?.trim() || "";
  if (!encKey || encKey.startsWith("your_")) {
    issues.push("ENCRYPTION_KEY is missing.");
  } else if (encKey.startsWith('"') || encKey.startsWith("'")) {
    issues.push("ENCRYPTION_KEY appears wrapped in quotes \u2014 remove the surrounding quotes.");
  } else {
    const byteLen = Buffer.from(encKey, "base64").length;
    if (byteLen !== 32) {
      if (/^[0-9a-fA-F]{64}$/.test(encKey)) {
        issues.push(
          "ENCRYPTION_KEY appears to be hex-encoded (64 hex chars). Provide a base64-encoded 32-byte key (generate with: openssl rand -base64 32)."
        );
      } else {
        issues.push(
          `ENCRYPTION_KEY must be a base64-encoded 32-byte key (currently decodes to ${byteLen} bytes; generate with: openssl rand -base64 32).`
        );
      }
    }
  }
  return issues;
}
function isFullyConfigured() {
  return getMissingEnvVars().length === 0 && isSupabaseConfigured() && isResendConfigured() && isCryptoConfigured();
}
function getSupabaseConfig() {
  const url = process.env.SUPABASE_URL?.trim() || "";
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || "";
  if (!isSupabaseConfigured()) {
    throw new Error("Supabase configuration is missing. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.");
  }
  return { url, serviceRoleKey };
}
function getResendConfig() {
  const apiKey = process.env.RESEND_API_KEY?.trim() || "";
  const fromEmail = process.env.RESEND_FROM_EMAIL?.trim() || "";
  if (!isResendConfigured()) {
    throw new Error("Resend email configuration is missing. Set RESEND_API_KEY and RESEND_FROM_EMAIL.");
  }
  return { apiKey, fromEmail };
}
function getSuperAdminEmail() {
  const email = process.env.SUPER_ADMIN_EMAIL?.trim().toLowerCase() || "";
  if (!email || email === "admin@example.com" || !email.includes("@")) return null;
  return email;
}
function getAppSecretKey() {
  const raw = process.env.APP_SECRET?.trim();
  if (raw && !raw.startsWith("your_")) {
    return crypto.createHash("sha256").update(raw, "utf8").digest();
  }
  return ephemeralAppSecret;
}
function getEncryptionKey() {
  const raw = process.env.ENCRYPTION_KEY?.trim() || "";
  if (!raw || raw.startsWith("your_")) {
    throw new Error("ENCRYPTION_KEY is missing or invalid. Provide a base64-encoded 32-byte key.");
  }
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) {
    throw new Error("ENCRYPTION_KEY must decode to exactly 32 bytes for AES-256-GCM.");
  }
  return key;
}
function getCookieName(isSecure) {
  return isSecure ? "__Host-urlvault_session" : "urlvault_session";
}

// server/crypto.ts
import crypto2 from "node:crypto";
function deriveDomainKey(domain) {
  const ikm = getAppSecretKey();
  const derived = crypto2.hkdfSync(
    "sha256",
    ikm,
    Buffer.from("urlvault-kdf-v1", "utf8"),
    Buffer.from(domain, "utf8"),
    32
  );
  return Buffer.from(derived);
}
function hmacHash(domain, value) {
  const key = deriveDomainKey(domain);
  return crypto2.createHmac("sha256", key).update(value, "utf8").digest("hex");
}
function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  const bufA = Buffer.from(a, "hex");
  const bufB = Buffer.from(b, "hex");
  if (bufA.length !== bufB.length) return false;
  return crypto2.timingSafeEqual(bufA, bufB);
}
function safeEqualString(a, b) {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    crypto2.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto2.timingSafeEqual(bufA, bufB);
}
function encryptSecret(plaintext, aadContext) {
  const key = getEncryptionKey();
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv("aes-256-gcm", key, iv);
  if (aadContext) {
    cipher.setAAD(Buffer.from(aadContext, "utf8"));
  }
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString("base64")}:${tag.toString("base64")}:${encrypted.toString("base64")}`;
}
function decryptSecret(envelope, aadContext) {
  const parts = envelope.split(":");
  if (parts.length !== 4 || parts[0] !== "v1") {
    throw new Error("Invalid encrypted payload format.");
  }
  const [, ivB64, tagB64, ctB64] = parts;
  const key = getEncryptionKey();
  const iv = Buffer.from(ivB64, "base64");
  const tag = Buffer.from(tagB64, "base64");
  const ct = Buffer.from(ctB64, "base64");
  const decipher = crypto2.createDecipheriv("aes-256-gcm", key, iv);
  if (aadContext) {
    decipher.setAAD(Buffer.from(aadContext, "utf8"));
  }
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ct), decipher.final()]);
  return decrypted.toString("utf8");
}
function generateSixDigitOtp() {
  const num = crypto2.randomInt(0, 1e6);
  return num.toString().padStart(6, "0");
}
function generateOpaqueToken(bytes = 32) {
  return crypto2.randomBytes(bytes).toString("base64url");
}
function hashOtp(email, otp) {
  return hmacHash("urlvault:otp", `${email.trim().toLowerCase()}:${otp.trim()}`);
}
function hashEmail(email) {
  return hmacHash("urlvault:email", email.trim().toLowerCase());
}
function hashSessionToken(token) {
  return hmacHash("urlvault:session", token);
}
function hashRecoveryCode(userId, code) {
  const normalized = code.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  return hmacHash("urlvault:recovery", `${userId}:${normalized}`);
}
function hashIp(ip) {
  return hmacHash("urlvault:ip", ip || "unknown").slice(0, 32);
}
function hashNormalizedUrl(rawUrl) {
  const parsed = new URL(rawUrl.trim());
  parsed.hash = "";
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.replace(/\/+$/, "") || "/";
  const canonical = `${parsed.protocol.toLowerCase()}//${host}${parsed.port ? `:${parsed.port}` : ""}${pathname}${parsed.search}`;
  return hmacHash("urlvault:url-hash", canonical);
}
function generateRecoveryCodes(count = 10) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const codes = [];
  for (let i = 0; i < count; i++) {
    let raw = "";
    for (let j = 0; j < 8; j++) {
      raw += alphabet[crypto2.randomInt(0, alphabet.length)];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
  }
  return codes;
}
var BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of buffer) {
    value = value << 8 | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[value << 5 - bits & 31];
  }
  return output;
}
function base32Decode(input) {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = value << 5 | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push(value >>> bits - 8 & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}
function generateTotpSecret() {
  return base32Encode(crypto2.randomBytes(20));
}
function buildOtpAuthUri(secret, email, issuer = "URLVault") {
  const label = encodeURIComponent(`${issuer}:${email}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30"
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}
function computeTotpAtStep(secret, step) {
  const key = base32Decode(secret);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step), 0);
  const hmac = crypto2.createHmac("sha1", key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 15;
  const code = (hmac[offset] & 127) << 24 | (hmac[offset + 1] & 255) << 16 | (hmac[offset + 2] & 255) << 8 | hmac[offset + 3] & 255;
  return (code % 1e6).toString().padStart(6, "0");
}
function verifyTotpCode(secret, token, window = 1, nowMs = Date.now()) {
  const clean = token.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return { valid: false, step: null };
  const currentStep = Math.floor(nowMs / 1e3 / 30);
  for (let delta = -window; delta <= window; delta++) {
    const candidateStep = currentStep + delta;
    const expected = computeTotpAtStep(secret, candidateStep);
    if (safeEqualString(clean, expected)) {
      return { valid: true, step: candidateStep };
    }
  }
  return { valid: false, step: null };
}

// server/db.ts
import { createClient } from "@supabase/supabase-js";
var cachedClient = null;
var superAdminBootstrapped = false;
function getSupabase() {
  if (!isSupabaseConfigured()) {
    throw new Error("Database service is not configured.");
  }
  if (!cachedClient) {
    const { url, serviceRoleKey } = getSupabaseConfig();
    cachedClient = createClient(url, serviceRoleKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false
      },
      global: {
        headers: {
          "X-Client-Info": "urlvault-server"
        }
      }
    });
  }
  return cachedClient;
}
var DEFAULT_SETTINGS = {
  appName: "URLVault",
  mfaSessionMinutes: 5,
  otpExpiryMinutes: 5,
  otpResendCooldownSeconds: 60,
  sessionDurationHours: 12,
  allowCsvImport: true,
  loginMethod: "otp_and_mfa"
};
async function getAppSettings() {
  if (!isSupabaseConfigured()) return DEFAULT_SETTINGS;
  try {
    const sb = getSupabase();
    const { data, error } = await sb.from("app_settings").select("key, value");
    if (error || !data) return DEFAULT_SETTINGS;
    const map = new Map(data.map((r) => [r.key, r.value]));
    const rawLoginMethod = map.get("login_method");
    const loginMethod = rawLoginMethod === "mfa_only" ? "mfa_only" : "otp_and_mfa";
    return {
      appName: typeof map.get("app_name") === "string" ? map.get("app_name") : DEFAULT_SETTINGS.appName,
      mfaSessionMinutes: Number(map.get("mfa_session_minutes")) || DEFAULT_SETTINGS.mfaSessionMinutes,
      otpExpiryMinutes: Number(map.get("otp_expiry_minutes")) || DEFAULT_SETTINGS.otpExpiryMinutes,
      otpResendCooldownSeconds: Number(map.get("otp_resend_cooldown_seconds")) || DEFAULT_SETTINGS.otpResendCooldownSeconds,
      sessionDurationHours: Number(map.get("session_duration_hours")) || DEFAULT_SETTINGS.sessionDurationHours,
      allowCsvImport: map.get("allow_csv_import") !== false,
      loginMethod
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}
async function hasAnyActiveMfaUser() {
  if (!isSupabaseConfigured()) return false;
  try {
    const sb = getSupabase();
    const { data: creds } = await sb.from("mfa_credentials").select("user_id").eq("is_enabled", true);
    if (!creds || creds.length === 0) return false;
    const userIds = creds.map((c) => c.user_id);
    const { count } = await sb.from("users").select("id", { count: "exact", head: true }).in("id", userIds).eq("status", "active");
    return (count ?? 0) > 0;
  } catch {
    return false;
  }
}
async function ensureSuperAdminBootstrapped() {
  if (superAdminBootstrapped || !isSupabaseConfigured()) return;
  const email = getSuperAdminEmail();
  if (!email) return;
  try {
    const sb = getSupabase();
    const { data: existing } = await sb.from("users").select("id, role").ilike("email", email).maybeSingle();
    if (!existing) {
      await sb.from("users").insert({
        email,
        full_name: "Super Administrator",
        role: "super_admin",
        status: "active"
      });
    } else if (existing.role !== "super_admin") {
      await sb.from("users").update({ role: "super_admin", status: "active" }).eq("id", existing.id);
    }
    superAdminBootstrapped = true;
  } catch {
  }
}
var SENSITIVE_METADATA_KEYS = /* @__PURE__ */ new Set([
  "otp",
  "code",
  "secret",
  "token",
  "sessiontoken",
  "destinationurl",
  "destination_url",
  "url",
  "encryptedpayload",
  "encrypted_payload",
  "recoverycode",
  "recovery_code",
  "password",
  "key"
]);
function sanitizeAuditMetadata(metadata = {}) {
  const clean = {};
  for (const [k, v] of Object.entries(metadata)) {
    if (SENSITIVE_METADATA_KEYS.has(k.toLowerCase())) continue;
    if (typeof v === "string" && v.length > 200) {
      clean[k] = v.slice(0, 200);
    } else if (typeof v === "string" || typeof v === "number" || typeof v === "boolean" || v === null) {
      clean[k] = v;
    }
  }
  return clean;
}
async function writeAuditLog(entry) {
  if (!isSupabaseConfigured()) return;
  try {
    const sb = getSupabase();
    await sb.from("audit_logs").insert({
      user_id: entry.userId ?? null,
      actor_email: entry.actorEmail ? entry.actorEmail.toLowerCase() : null,
      action: entry.action,
      resource_type: entry.resourceType ?? "",
      resource_id: entry.resourceId ?? null,
      result: entry.result,
      metadata: sanitizeAuditMetadata(entry.metadata),
      ip_hash: entry.ipHash ?? null
    });
  } catch {
  }
}
async function checkRateLimit(key, maxRequests, windowSeconds) {
  const sb = getSupabase();
  const { data, error } = await sb.rpc("check_rate_limit", {
    p_key: key,
    p_max_requests: maxRequests,
    p_window_seconds: windowSeconds
  });
  if (error || !data) {
    return { allowed: false, remaining: 0, retryAfterSeconds: 60 };
  }
  return {
    allowed: Boolean(data.allowed),
    remaining: Number(data.remaining ?? 0),
    retryAfterSeconds: Number(data.retry_after_seconds ?? 0)
  };
}
var lastCleanupAt = 0;
async function runOpportunisticCleanup() {
  const now = Date.now();
  if (now - lastCleanupAt < 10 * 60 * 1e3 || !isSupabaseConfigured()) return;
  lastCleanupAt = now;
  try {
    const sb = getSupabase();
    await sb.rpc("cleanup_expired_records", { p_batch_size: 100 });
  } catch {
  }
}

// server/middleware.ts
function isSecureRequest(req) {
  const proto = req.headers["x-forwarded-proto"];
  if (typeof proto === "string" && proto.split(",")[0].trim() === "https") return true;
  return req.secure;
}
function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    return forwarded.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "unknown";
}
function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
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
function setSessionCookie(req, res, token, maxAgeSeconds) {
  const secure = isSecureRequest(req);
  const name = getCookieName(secure);
  const parts = [
    `${name}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "Path=/",
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`
  ];
  if (secure) {
    parts.push("Secure", "SameSite=None", "Partitioned");
  } else {
    parts.push("SameSite=Lax");
  }
  res.setHeader("Set-Cookie", parts.join("; "));
}
function clearSessionCookie(req, res) {
  const secure = isSecureRequest(req);
  const name = getCookieName(secure);
  const parts = [`${name}=`, "HttpOnly", "Path=/", "Max-Age=0"];
  if (secure) {
    parts.push("Secure", "SameSite=None", "Partitioned");
  } else {
    parts.push("SameSite=Lax");
  }
  res.setHeader("Set-Cookie", parts.join("; "));
}
function setNoStoreHeaders(res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private, max-age=0");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  res.setHeader("Vary", "Cookie");
}
function securityHeadersMiddleware(req, res, next) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  res.setHeader("X-XSS-Protection", "0");
  if (isSecureRequest(req)) {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'"
    ].join("; ")
  );
  next();
}
async function attachSessionMiddleware(req, res, next) {
  req.sessionCtx = null;
  req.isSecureReq = isSecureRequest(req);
  req.ipHash = hashIp(getClientIp(req));
  if (!isSupabaseConfigured()) {
    next();
    return;
  }
  try {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[getCookieName(req.isSecureReq)] || cookies["urlvault_session"] || "";
    if (!token || token.length < 20) {
      next();
      return;
    }
    const tokenHash = hashSessionToken(token);
    const sb = getSupabase();
    const { data: sessionRow } = await sb.from("sessions").select("id, user_id, csrf_token, mfa_verified_at, mfa_expires_at, expires_at, revoked_at").eq("token_hash", tokenHash).maybeSingle();
    if (!sessionRow || sessionRow.revoked_at) {
      next();
      return;
    }
    const now = Date.now();
    if (new Date(sessionRow.expires_at).getTime() <= now) {
      await sb.from("sessions").update({ revoked_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("id", sessionRow.id);
      next();
      return;
    }
    const [{ data: userRow }, { data: mfaRow }, { count: recoveryCount }, settings] = await Promise.all([
      sb.from("users").select("id, email, full_name, role, status, last_login_at").eq("id", sessionRow.user_id).maybeSingle(),
      sb.from("mfa_credentials").select("is_enabled").eq("user_id", sessionRow.user_id).maybeSingle(),
      sb.from("mfa_recovery_codes").select("id", { count: "exact", head: true }).eq("user_id", sessionRow.user_id).is("consumed_at", null),
      getAppSettings()
    ]);
    if (!userRow || userRow.status !== "active") {
      await sb.from("sessions").update({ revoked_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("id", sessionRow.id);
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
        recoveryCodesRemaining: recoveryCount ?? 0
      }
    };
  } catch {
    req.sessionCtx = null;
  }
  next();
}
function csrfProtectionMiddleware(req, res, next) {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    next();
    return;
  }
  const origin = req.headers.origin;
  const host = req.headers["x-forwarded-host"] || req.headers.host || "";
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== host.split(",")[0].trim()) {
        res.status(403).json({ error: "Cross-site request blocked." });
        return;
      }
    } catch {
      res.status(403).json({ error: "Invalid request origin." });
      return;
    }
  }
  const requestedWith = req.headers["x-requested-with"];
  if (requestedWith !== "URLVault") {
    res.status(403).json({ error: "Missing security request header." });
    return;
  }
  if (req.sessionCtx) {
    const csrfHeader = req.headers["x-csrf-token"] || "";
    if (!csrfHeader || !safeEqualString(csrfHeader, req.sessionCtx.csrfToken)) {
      res.status(403).json({ error: "Invalid CSRF token. Refresh the page and try again." });
      return;
    }
  }
  next();
}
function requireAuth(req, res, next) {
  setNoStoreHeaders(res);
  if (!req.sessionCtx) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  next();
}
function requireSuperAdmin(req, res, next) {
  setNoStoreHeaders(res);
  if (!req.sessionCtx) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  if (req.sessionCtx.user.role !== "super_admin") {
    void writeAuditLog({
      userId: req.sessionCtx.user.id,
      actorEmail: req.sessionCtx.user.email,
      action: "access.denied.super_admin",
      resourceType: "route",
      resourceId: req.path,
      result: "denied",
      ipHash: req.ipHash
    });
    res.status(403).json({ error: "Super Admin permission required." });
    return;
  }
  next();
}
async function verifyFreshMfaCode(req, totpCode, recoveryCode, allowRecovery = true) {
  const ctx = req.sessionCtx;
  if (!ctx) return { ok: false, error: "Authentication required." };
  if (!ctx.user.mfaEnrolled) {
    return { ok: false, error: "Enroll an authenticator app before performing this action." };
  }
  const sb = getSupabase();
  const { data: cred } = await sb.from("mfa_credentials").select("encrypted_secret, is_enabled").eq("user_id", ctx.user.id).maybeSingle();
  if (!cred?.is_enabled || !cred.encrypted_secret) {
    return { ok: false, error: "MFA is not enabled on this account." };
  }
  if (totpCode && /^\d{6}$/.test(totpCode.trim())) {
    let secret;
    try {
      secret = decryptSecret(cred.encrypted_secret, `mfa:${ctx.user.id}`);
    } catch {
      return { ok: false, error: "Unable to decrypt MFA credential. Contact a Super Admin." };
    }
    const result = verifyTotpCode(secret, totpCode.trim(), 1);
    if (!result.valid || result.step === null) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: "mfa.verify",
        resourceType: "mfa",
        result: "failure",
        metadata: { reason: "invalid_code" },
        ipHash: req.ipHash
      });
      return { ok: false, error: "Invalid or expired authenticator code." };
    }
    const { data: advanced } = await sb.rpc("advance_totp_step", {
      p_user_id: ctx.user.id,
      p_step: result.step
    });
    if (!advanced) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: "mfa.verify",
        resourceType: "mfa",
        result: "failure",
        metadata: { reason: "replayed_code" },
        ipHash: req.ipHash
      });
      return { ok: false, error: "This code was already used. Wait for the next 30-second code." };
    }
    return { ok: true, method: "totp" };
  }
  if (allowRecovery && recoveryCode && recoveryCode.trim().length >= 6) {
    const codeHash = hashRecoveryCode(ctx.user.id, recoveryCode);
    const { data: consumed } = await sb.rpc("consume_recovery_code", {
      p_user_id: ctx.user.id,
      p_code_hash: codeHash
    });
    if (!consumed) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: "mfa.recovery_code",
        resourceType: "mfa",
        result: "failure",
        ipHash: req.ipHash
      });
      return { ok: false, error: "Invalid or already used recovery code." };
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "mfa.recovery_code",
      resourceType: "mfa",
      result: "success",
      ipHash: req.ipHash
    });
    return { ok: true, method: "recovery" };
  }
  return { ok: false, error: "Enter your 6-digit authenticator code to continue." };
}

// server/routes.ts
import { Router } from "express";
import QRCode from "qrcode";
import crypto3 from "node:crypto";

// server/email.ts
function escapeHtml(input) {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function layoutEmail(appName, heading, bodyHtml, footerNote) {
  const safeApp = escapeHtml(appName);
  const safeHeading = escapeHtml(heading);
  const safeFooter = escapeHtml(footerNote);
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width,initial-scale=1.0" />
    <title>${safeHeading}</title>
  </head>
  <body style="margin:0;padding:0;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f4f6f8;padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background-color:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
            <tr>
              <td style="padding:24px 32px;border-bottom:1px solid #e2e8f0;">
                <span style="font-size:16px;font-weight:700;letter-spacing:-0.02em;color:#0f172a;">${safeApp}</span>
              </td>
            </tr>
            <tr>
              <td style="padding:28px 32px;">
                <h1 style="margin:0 0 12px 0;font-size:20px;font-weight:600;color:#0f172a;">${safeHeading}</h1>
                ${bodyHtml}
              </td>
            </tr>
            <tr>
              <td style="padding:18px 32px;background-color:#f8fafc;border-top:1px solid #e2e8f0;font-size:12px;line-height:1.5;color:#64748b;">
                ${safeFooter}
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;
}
async function sendResendEmail(options) {
  if (!isResendConfigured()) {
    return { ok: false, error: "Email service is not configured." };
  }
  const { apiKey, fromEmail } = getResendConfig();
  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: fromEmail,
        to: [options.to],
        subject: options.subject,
        html: options.html,
        text: options.text
      })
    });
    if (!response.ok) {
      return {
        ok: false,
        error: response.status === 429 ? "Email rate limit reached. Please try again later." : "Unable to send transactional email at this time."
      };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: "Email delivery request failed." };
  }
}
async function sendLoginOtpEmail(params) {
  const safeOtp = escapeHtml(params.otp);
  const html = layoutEmail(
    params.appName,
    "Your sign-in verification code",
    `
      <p style="margin:0 0 18px 0;font-size:14px;line-height:1.6;color:#334155;">
        Enter the one-time code below to sign in to ${escapeHtml(params.appName)}. This code expires in ${params.expiryMinutes} minutes and can only be used once.
      </p>
      <div style="margin:20px 0;padding:18px 20px;background-color:#f1f5f9;border:1px solid #e2e8f0;border-radius:8px;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:30px;font-weight:700;letter-spacing:0.25em;color:#0f172a;">
        ${safeOtp}
      </div>
      <p style="margin:16px 0 0 0;font-size:13px;line-height:1.5;color:#64748b;">
        If you did not request this code, you can ignore this email. Never share your verification code with anyone.
      </p>
    `,
    `Sent by ${params.appName} security notifications. Never reply with codes or secrets.`
  );
  const text = `${params.appName} sign-in code: ${params.otp}

Expires in ${params.expiryMinutes} minutes. Single-use only. If you did not request this code, ignore this email.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName} sign-in code: ${params.otp}`,
    html,
    text
  });
}
async function sendAdminInvitationEmail(params) {
  const roleLabel = params.role === "super_admin" ? "Super Admin" : "Admin";
  const html = layoutEmail(
    params.appName,
    "Administrator access granted",
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        Hello ${escapeHtml(params.fullName)},
      </p>
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        ${escapeHtml(params.invitedBy)} added you to ${escapeHtml(params.appName)} with the role of <strong>${roleLabel}</strong>.
      </p>
      <p style="margin:0;font-size:14px;line-height:1.6;color:#334155;">
        Sign in using your email address and a one-time code. Authenticator MFA enrollment is required before accessing the Private Vault.
      </p>
    `,
    `Sent by ${params.appName}. Contact your Super Admin if this invitation was unexpected.`
  );
  const text = `Hello ${params.fullName},

${params.invitedBy} granted you ${roleLabel} access to ${params.appName}. Sign in with your email address to request a one-time code. MFA enrollment is required for the Private Vault.`;
  return sendResendEmail({
    to: params.to,
    subject: `You have been invited to ${params.appName}`,
    html,
    text
  });
}
async function sendMfaEnrolledEmail(params) {
  const html = layoutEmail(
    params.appName,
    "Two-factor authentication enabled",
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        Authenticator-based MFA has been enabled on your ${escapeHtml(params.appName)} account.
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        Store your recovery codes offline in a secure location. If you did not perform this change, notify a Super Admin immediately.
      </p>
    `,
    `Security alert from ${params.appName}. Secrets and recovery codes are never sent by email.`
  );
  const text = `Authenticator MFA has been enabled on your ${params.appName} account. If you did not authorize this change, contact a Super Admin immediately.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: MFA enabled on your account`,
    html,
    text
  });
}
async function sendMfaRecoveryNotificationEmail(params) {
  const html = layoutEmail(
    params.appName,
    "MFA configuration was reset",
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        A Super Admin (${escapeHtml(params.initiatedBy)}) initiated MFA recovery for your ${escapeHtml(params.appName)} account. Existing sessions and recovery codes have been revoked.
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        On your next sign-in, you must enroll a new authenticator app before accessing private URLs.
      </p>
    `,
    `Security alert from ${params.appName}.`
  );
  const text = `A Super Admin (${params.initiatedBy}) reset MFA for your ${params.appName} account. Existing sessions were revoked. Re-enroll your authenticator on next sign-in.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: MFA reset notification`,
    html,
    text
  });
}
async function sendSuspiciousActivityEmail(params) {
  const html = layoutEmail(
    params.appName,
    "Security alert: unusual sign-in activity",
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        ${escapeHtml(params.eventDescription)}
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        If this was you, no further action is needed. Otherwise, contact a Super Admin to review audit logs and rotate access.
      </p>
    `,
    `Security alert from ${params.appName}.`
  );
  const text = `Security alert for ${params.appName}: ${params.eventDescription}`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: Unusual login activity detected`,
    html,
    text
  });
}
async function sendAccountDisabledEmail(params) {
  const html = layoutEmail(
    params.appName,
    "Administrator account disabled",
    `
      <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#334155;">
        Your ${escapeHtml(params.appName)} administrator account has been disabled and all active sessions have been revoked.
      </p>
      <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
        If you believe this was in error, contact your Super Admin.
      </p>
    `,
    `Security notice from ${params.appName}.`
  );
  const text = `Your ${params.appName} administrator account has been disabled and active sessions were revoked.`;
  return sendResendEmail({
    to: params.to,
    subject: `${params.appName}: Account disabled`,
    html,
    text
  });
}

// server/validation.ts
import { z } from "zod";
var BLOCKED_PROTOCOLS = /* @__PURE__ */ new Set(["javascript:", "data:", "file:", "vbscript:", "blob:", "ftp:"]);
function validateSafeHttpUrl(raw) {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new Error("URL must be between 1 and 2048 characters.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Enter a valid URL including https:// or http://.");
  }
  const proto = parsed.protocol.toLowerCase();
  if (BLOCKED_PROTOCOLS.has(proto) || proto !== "https:" && proto !== "http:") {
    throw new Error("Only http:// and https:// URLs are permitted.");
  }
  if (!parsed.hostname || parsed.hostname.length > 253) {
    throw new Error("URL must include a valid hostname.");
  }
  return parsed.toString();
}
var safeUrlSchema = z.string().trim().min(1, "Destination URL is required.").max(2048).transform((val, ctx) => {
  try {
    return validateSafeHttpUrl(val);
  } catch (err) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: err instanceof Error ? err.message : "Invalid URL protocol."
    });
    return z.NEVER;
  }
});
var emailSchema = z.string().trim().toLowerCase().email("Enter a valid email address.").max(254);
var otpSchema = z.string().trim().regex(/^\d{6}$/, "Enter the 6-digit verification code.");
var totpSchema = z.string().trim().regex(/^\d{6}$/, "Enter the 6-digit authenticator code.");
var createUrlSchema = z.object({
  title: z.string().trim().min(1, "Title is required.").max(160),
  destinationUrl: safeUrlSchema,
  description: z.string().trim().max(1e3).optional().default(""),
  visibility: z.enum(["public", "private"]).default("public"),
  categoryId: z.string().uuid().nullable().optional().default(null),
  tags: z.array(z.string().trim().min(1).max(40)).max(15).optional().default([]),
  isFavourite: z.boolean().optional().default(false),
  status: z.enum(["active", "archived"]).optional().default("active"),
  totpCode: z.string().trim().optional(),
  recoveryCode: z.string().trim().optional()
});
var updateUrlSchema = z.object({
  title: z.string().trim().min(1).max(160).optional(),
  destinationUrl: safeUrlSchema.optional(),
  description: z.string().trim().max(1e3).optional(),
  visibility: z.enum(["public", "private"]).optional(),
  categoryId: z.string().uuid().nullable().optional(),
  tags: z.array(z.string().trim().min(1).max(40)).max(15).optional(),
  isFavourite: z.boolean().optional(),
  status: z.enum(["active", "archived"]).optional(),
  totpCode: z.string().trim().optional(),
  recoveryCode: z.string().trim().optional()
});
var categorySchema = z.object({
  name: z.string().trim().min(1, "Category name is required.").max(64),
  description: z.string().trim().max(240).optional().default(""),
  visibility: z.enum(["public", "private"]).default("public")
});
var tagSchema = z.object({
  name: z.string().trim().min(1, "Tag name is required.").max(40),
  visibility: z.enum(["public", "private"]).default("public")
});
var inviteUserSchema = z.object({
  email: emailSchema,
  fullName: z.string().trim().min(1, "Full name is required.").max(120),
  role: z.enum(["admin", "super_admin"]).default("admin")
});
var updateUserSchema = z.object({
  fullName: z.string().trim().min(1).max(120).optional(),
  role: z.enum(["admin", "super_admin"]).optional(),
  status: z.enum(["active", "disabled"]).optional()
});
var updateSettingsSchema = z.object({
  appName: z.string().trim().min(1).max(60).optional(),
  mfaSessionMinutes: z.number().int().min(1).max(60).optional(),
  otpExpiryMinutes: z.number().int().min(2).max(15).optional(),
  otpResendCooldownSeconds: z.number().int().min(30).max(300).optional(),
  sessionDurationHours: z.number().int().min(1).max(72).optional(),
  allowCsvImport: z.boolean().optional(),
  loginMethod: z.enum(["otp_and_mfa", "mfa_only"]).optional()
});
function slugify(input) {
  return input.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64) || "item";
}
function neutralizeCsvCell(value) {
  const str = value === null || value === void 0 ? "" : String(value);
  const needsPrefix = /^[=+\-@\t\r]/.test(str);
  const safe = needsPrefix ? `'${str}` : str;
  const escaped = safe.replace(/"/g, '""');
  return `"${escaped}"`;
}
function parseCsv(content) {
  const rows = [];
  let row = [];
  let field = "";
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
    } else if (ch === ",") {
      row.push(field.trim());
      field = "";
    } else if (ch === "\n" || ch === "\r" && next === "\n") {
      if (ch === "\r") i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = "";
    } else if (ch !== "\r") {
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
    const obj = {};
    headers.forEach((header, idx) => {
      obj[header] = r[idx] ?? "";
    });
    return obj;
  });
}
function isUuid(value) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

// server/routes.ts
function hydrateUrlRow(row, categoriesById, tagsByUrlId, usersById) {
  let title = row.title;
  let destinationUrl = row.destination_url || "";
  let description = row.description || "";
  if (row.visibility === "private" && row.encrypted_payload) {
    const decrypted = JSON.parse(decryptSecret(row.encrypted_payload, `url:${row.id}`));
    title = decrypted.title;
    destinationUrl = decrypted.destinationUrl;
    description = decrypted.description || "";
  }
  return {
    id: row.id,
    title,
    destinationUrl,
    description,
    visibility: row.visibility,
    categoryId: row.category_id,
    categoryName: row.category_id ? categoriesById.get(row.category_id) ?? null : null,
    tags: tagsByUrlId.get(row.id) ?? [],
    isFavourite: Boolean(row.is_favourite),
    status: row.status,
    createdBy: row.created_by,
    createdByName: row.created_by ? usersById.get(row.created_by) ?? null : null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    lastAccessedAt: row.last_accessed_at,
    accessCount: row.access_count ?? 0
  };
}
async function fetchHydratedRelations(rows) {
  const sb = getSupabase();
  const urlIds = rows.map((r) => r.id);
  const categoryIds = Array.from(new Set(rows.map((r) => r.category_id).filter(Boolean)));
  const userIds = Array.from(new Set(rows.map((r) => r.created_by).filter(Boolean)));
  const categoriesById = /* @__PURE__ */ new Map();
  const usersById = /* @__PURE__ */ new Map();
  const tagsByUrlId = /* @__PURE__ */ new Map();
  if (categoryIds.length > 0) {
    const { data: cats } = await sb.from("categories").select("id, name").in("id", categoryIds);
    for (const c of cats ?? []) categoriesById.set(c.id, c.name);
  }
  if (userIds.length > 0) {
    const { data: users } = await sb.from("users").select("id, full_name, email").in("id", userIds);
    for (const u of users ?? []) usersById.set(u.id, u.full_name || u.email);
  }
  if (urlIds.length > 0) {
    const { data: joinRows } = await sb.from("url_tags").select("url_id, tags(id, name, slug, visibility, created_at)").in("url_id", urlIds);
    for (const jr of joinRows ?? []) {
      const tagItems = Array.isArray(jr.tags) ? jr.tags : jr.tags ? [jr.tags] : [];
      for (const tag of tagItems) {
        const list = tagsByUrlId.get(jr.url_id) ?? [];
        list.push({
          id: tag.id,
          name: tag.name,
          slug: tag.slug,
          visibility: tag.visibility,
          createdAt: tag.created_at
        });
        tagsByUrlId.set(jr.url_id, list);
      }
    }
  }
  return { categoriesById, usersById, tagsByUrlId };
}
async function syncUrlTags(urlId, tagNames, visibility, userId) {
  const sb = getSupabase();
  await sb.from("url_tags").delete().eq("url_id", urlId);
  const uniqueNames = Array.from(new Set(tagNames.map((t) => t.trim()).filter(Boolean))).slice(0, 15);
  if (uniqueNames.length === 0) return;
  const tagIds = [];
  for (const name of uniqueNames) {
    const slug = slugify(name);
    const { data: existing } = await sb.from("tags").select("id").eq("slug", slug).eq("visibility", visibility).maybeSingle();
    if (existing?.id) {
      tagIds.push(existing.id);
    } else {
      const { data: inserted } = await sb.from("tags").insert({ name, slug, visibility, created_by: userId }).select("id").single();
      if (inserted?.id) tagIds.push(inserted.id);
    }
  }
  if (tagIds.length > 0) {
    await sb.from("url_tags").insert(tagIds.map((tagId) => ({ url_id: urlId, tag_id: tagId })));
  }
}
function createApiRouter() {
  const router = Router();
  router.get("/health", async (_req, res) => {
    setNoStoreHeaders(res);
    let schemaReady = false;
    if (isSupabaseConfigured()) {
      try {
        const sb = getSupabase();
        const { error } = await sb.from("app_settings").select("key", { head: true, count: "exact" });
        schemaReady = !error;
      } catch {
        schemaReady = false;
      }
    }
    res.json({
      ok: true,
      configured: isFullyConfigured(),
      supabaseReady: isSupabaseConfigured(),
      schemaReady,
      resendReady: isResendConfigured(),
      cryptoReady: isCryptoConfigured(),
      missingEnvVars: getMissingEnvVars(),
      configIssues: getConfigIssues()
    });
  });
  router.get("/auth/session", async (req, res) => {
    setNoStoreHeaders(res);
    const settings = await getAppSettings();
    const effectiveLoginMethod = settings.loginMethod === "mfa_only" && await hasAnyActiveMfaUser() ? "mfa_only" : "otp_and_mfa";
    res.json({
      configured: isFullyConfigured(),
      missingEnvVars: getMissingEnvVars(),
      configIssues: getConfigIssues(),
      authenticated: Boolean(req.sessionCtx),
      user: req.sessionCtx?.user ?? null,
      csrfToken: req.sessionCtx?.csrfToken ?? null,
      appName: settings.appName,
      allowCsvImport: settings.allowCsvImport,
      loginMethod: effectiveLoginMethod
    });
  });
  function ensureConfigured(res) {
    if (!isSupabaseConfigured()) {
      res.status(503).json({
        error: "Database is not configured yet. Configure the required environment variables to enable live persistence.",
        code: "NOT_CONFIGURED",
        missingEnvVars: getMissingEnvVars()
      });
      return false;
    }
    return true;
  }
  router.post("/auth/request-otp", async (req, res) => {
    setNoStoreHeaders(res);
    if (!ensureConfigured(res)) return;
    if (!isResendConfigured()) {
      res.status(503).json({ error: "Email service is not configured yet. Set RESEND_API_KEY and RESEND_FROM_EMAIL." });
      return;
    }
    await ensureSuperAdminBootstrapped();
    void runOpportunisticCleanup();
    const preSettings = await getAppSettings();
    if (preSettings.loginMethod === "mfa_only" && await hasAnyActiveMfaUser()) {
      res.status(403).json({
        error: "Email OTP sign-in is disabled. Sign in using your authenticator app code."
      });
      return;
    }
    const parsed = emailSchema.safeParse(req.body?.email);
    if (!parsed.success) {
      res.status(400).json({ error: "Enter a valid email address." });
      return;
    }
    const email = parsed.data;
    const emailHashVal = hashEmail(email);
    const ipLimit = await checkRateLimit(`otp:ip:${req.ipHash}`, 10, 600);
    if (!ipLimit.allowed) {
      res.status(429).json({
        error: `Too many sign-in requests. Please wait ${ipLimit.retryAfterSeconds} seconds.`
      });
      return;
    }
    const settings = await getAppSettings();
    const cooldownLimit = await checkRateLimit(
      `otp:cooldown:${emailHashVal}`,
      1,
      settings.otpResendCooldownSeconds
    );
    if (!cooldownLimit.allowed) {
      res.status(429).json({
        error: `Please wait ${cooldownLimit.retryAfterSeconds} seconds before requesting another code.`
      });
      return;
    }
    const emailHourlyLimit = await checkRateLimit(`otp:hour:${emailHashVal}`, 8, 3600);
    if (!emailHourlyLimit.allowed) {
      res.status(429).json({
        error: "Too many codes requested for this email. Try again later."
      });
      return;
    }
    const sb = getSupabase();
    const { data: user } = await sb.from("users").select("id, email, status").ilike("email", email).maybeSingle();
    const genericResponse = {
      ok: true,
      message: "If this email is registered as an active administrator, a 6-digit verification code has been sent.",
      cooldownSeconds: settings.otpResendCooldownSeconds
    };
    if (!user || user.status !== "active") {
      await writeAuditLog({
        actorEmail: email,
        action: "auth.otp_request",
        resourceType: "auth",
        result: "denied",
        metadata: { reason: user ? "account_disabled" : "unregistered_email" },
        ipHash: req.ipHash
      });
      res.json(genericResponse);
      return;
    }
    const otp = generateSixDigitOtp();
    const otpHashVal = hashOtp(email, otp);
    const expiresAt = new Date(Date.now() + settings.otpExpiryMinutes * 60 * 1e3).toISOString();
    await sb.from("auth_otps").update({ consumed_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("user_id", user.id).is("consumed_at", null);
    const { error: insertError } = await sb.from("auth_otps").insert({
      user_id: user.id,
      email_hash: emailHashVal,
      otp_hash: otpHashVal,
      attempts: 0,
      max_attempts: 5,
      expires_at: expiresAt,
      request_ip_hash: req.ipHash
    });
    if (insertError) {
      res.status(500).json({ error: "Unable to initiate verification code." });
      return;
    }
    const mailResult = await sendLoginOtpEmail({
      to: user.email,
      otp,
      expiryMinutes: settings.otpExpiryMinutes,
      appName: settings.appName
    });
    if (!mailResult.ok) {
      await writeAuditLog({
        userId: user.id,
        actorEmail: user.email,
        action: "auth.otp_request",
        resourceType: "auth",
        result: "failure",
        metadata: { reason: "email_delivery_failed" },
        ipHash: req.ipHash
      });
      res.status(502).json({ error: mailResult.error || "Failed to send verification email." });
      return;
    }
    await writeAuditLog({
      userId: user.id,
      actorEmail: user.email,
      action: "auth.otp_request",
      resourceType: "auth",
      result: "success",
      ipHash: req.ipHash
    });
    res.json(genericResponse);
  });
  router.post("/auth/verify-otp", async (req, res) => {
    setNoStoreHeaders(res);
    if (!ensureConfigured(res)) return;
    const emailParsed = emailSchema.safeParse(req.body?.email);
    const otpParsed = otpSchema.safeParse(req.body?.otp);
    if (!emailParsed.success || !otpParsed.success) {
      res.status(400).json({ error: "Invalid email or verification code." });
      return;
    }
    const email = emailParsed.data;
    const emailHashVal = hashEmail(email);
    const ipLimit = await checkRateLimit(`otp-verify:ip:${req.ipHash}`, 20, 600);
    if (!ipLimit.allowed) {
      res.status(429).json({ error: "Too many verification attempts. Try again later." });
      return;
    }
    const sb = getSupabase();
    const otpHashVal = hashOtp(email, otpParsed.data);
    const { data: rpcRows, error: rpcError } = await sb.rpc("verify_email_otp_atomic", {
      p_email_hash: emailHashVal,
      p_otp_hash: otpHashVal
    });
    let outcome = null;
    if (!rpcError) {
      outcome = Array.isArray(rpcRows) ? rpcRows[0] : rpcRows;
    } else if (rpcError.code === "42702") {
      const { data: otpRow } = await sb.from("auth_otps").select("id, user_id, otp_hash, attempts, max_attempts, expires_at").eq("email_hash", emailHashVal).is("consumed_at", null).order("created_at", { ascending: false }).limit(1).maybeSingle();
      if (!otpRow) {
        outcome = { status: "invalid", user_id: null };
      } else if (new Date(otpRow.expires_at).getTime() < Date.now()) {
        await sb.from("auth_otps").update({ consumed_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("id", otpRow.id).is("consumed_at", null);
        outcome = { status: "expired", user_id: null };
      } else if (otpRow.attempts >= otpRow.max_attempts) {
        await sb.from("auth_otps").update({ consumed_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("id", otpRow.id).is("consumed_at", null);
        outcome = { status: "locked", user_id: null };
      } else if (safeEqualHex(otpRow.otp_hash, otpHashVal)) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const { data: claimed } = await sb.from("auth_otps").update({ consumed_at: nowIso, attempts: otpRow.attempts + 1 }).eq("id", otpRow.id).is("consumed_at", null).select("id, user_id").maybeSingle();
        if (claimed) {
          await sb.from("auth_otps").update({ consumed_at: nowIso }).eq("user_id", claimed.user_id).is("consumed_at", null).neq("id", claimed.id);
          outcome = { status: "verified", user_id: claimed.user_id };
        } else {
          outcome = { status: "invalid", user_id: null };
        }
      } else {
        const nextAttempts = otpRow.attempts + 1;
        const shouldLock = nextAttempts >= otpRow.max_attempts;
        await sb.from("auth_otps").update({
          attempts: nextAttempts,
          ...shouldLock ? { consumed_at: (/* @__PURE__ */ new Date()).toISOString() } : {}
        }).eq("id", otpRow.id).is("consumed_at", null);
        outcome = { status: shouldLock ? "locked" : "invalid", user_id: otpRow.user_id };
      }
    } else {
      console.error("OTP RPC verification failed:", rpcError.code || "unknown");
      res.status(500).json({ error: "Verification could not be completed." });
      return;
    }
    if (!outcome || outcome.status !== "verified" || !outcome.user_id) {
      const status = outcome?.status || "invalid";
      await writeAuditLog({
        userId: outcome?.user_id ?? null,
        actorEmail: email,
        action: "auth.login_failed",
        resourceType: "auth",
        result: "failure",
        metadata: { reason: status },
        ipHash: req.ipHash
      });
      if (status === "locked" && outcome?.user_id) {
        const settings2 = await getAppSettings();
        void sendSuspiciousActivityEmail({
          to: email,
          eventDescription: "Multiple failed one-time sign-in verification attempts caused a temporary code lockout.",
          appName: settings2.appName
        });
      }
      res.status(401).json({ error: "Invalid or expired verification code." });
      return;
    }
    const { data: user } = await sb.from("users").select("id, email, full_name, role, status").eq("id", outcome.user_id).maybeSingle();
    if (!user || user.status !== "active") {
      res.status(401).json({ error: "Invalid or expired verification code." });
      return;
    }
    const settings = await getAppSettings();
    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashSessionToken(rawToken);
    const csrfToken = generateOpaqueToken(24);
    const maxAgeSeconds = settings.sessionDurationHours * 3600;
    const expiresAt = new Date(Date.now() + maxAgeSeconds * 1e3).toISOString();
    const { error: sessionError } = await sb.from("sessions").insert({
      user_id: user.id,
      token_hash: tokenHash,
      csrf_token: csrfToken,
      expires_at: expiresAt,
      user_agent: String(req.headers["user-agent"] || "").slice(0, 240),
      ip_hash: req.ipHash
    });
    if (sessionError) {
      res.status(500).json({ error: "Unable to create session." });
      return;
    }
    await sb.from("users").update({ last_login_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("id", user.id);
    setSessionCookie(req, res, rawToken, maxAgeSeconds);
    await writeAuditLog({
      userId: user.id,
      actorEmail: user.email,
      action: "auth.login_success",
      resourceType: "session",
      result: "success",
      ipHash: req.ipHash
    });
    const [{ data: mfaRow }, { count: recoveryCount }] = await Promise.all([
      sb.from("mfa_credentials").select("is_enabled").eq("user_id", user.id).maybeSingle(),
      sb.from("mfa_recovery_codes").select("id", { count: "exact", head: true }).eq("user_id", user.id).is("consumed_at", null)
    ]);
    res.json({
      ok: true,
      csrfToken,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name || user.email,
        role: user.role,
        status: user.status,
        mfaEnrolled: Boolean(mfaRow?.is_enabled),
        mfaUnlocked: false,
        mfaExpiresAt: null,
        mfaSessionMinutes: settings.mfaSessionMinutes,
        lastLoginAt: (/* @__PURE__ */ new Date()).toISOString(),
        recoveryCodesRemaining: recoveryCount ?? 0
      }
    });
  });
  router.post("/auth/logout", async (req, res) => {
    setNoStoreHeaders(res);
    if (req.sessionCtx && isSupabaseConfigured()) {
      const sb = getSupabase();
      await sb.from("sessions").update({ revoked_at: (/* @__PURE__ */ new Date()).toISOString(), mfa_expires_at: null }).eq("id", req.sessionCtx.sessionId);
      await writeAuditLog({
        userId: req.sessionCtx.user.id,
        actorEmail: req.sessionCtx.user.email,
        action: "auth.logout",
        resourceType: "session",
        resourceId: req.sessionCtx.sessionId,
        result: "success",
        ipHash: req.ipHash
      });
    }
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });
  router.post("/auth/verify-mfa-login", async (req, res) => {
    setNoStoreHeaders(res);
    if (!ensureConfigured(res)) return;
    if (!isCryptoConfigured()) {
      res.status(503).json({ error: "Encryption key is not configured on the server." });
      return;
    }
    const settings = await getAppSettings();
    if (settings.loginMethod !== "mfa_only" || !await hasAnyActiveMfaUser()) {
      res.status(403).json({ error: "MFA-only sign-in is not enabled." });
      return;
    }
    const ipLimit = await checkRateLimit(`mfa-login:ip:${req.ipHash}`, 10, 600);
    if (!ipLimit.allowed) {
      res.status(429).json({
        error: `Too many sign-in attempts. Please wait ${ipLimit.retryAfterSeconds} seconds.`
      });
      return;
    }
    const globalLimit = await checkRateLimit("mfa-login:global", 30, 600);
    if (!globalLimit.allowed) {
      res.status(429).json({
        error: "Too many sign-in attempts right now. Please try again shortly."
      });
      return;
    }
    const rawTotp = typeof req.body?.totpCode === "string" ? req.body.totpCode.trim() : "";
    const rawRecovery = typeof req.body?.recoveryCode === "string" ? req.body.recoveryCode.trim() : "";
    const useTotp = /^\d{6}$/.test(rawTotp);
    const useRecovery = !useTotp && rawRecovery.length >= 6;
    if (!useTotp && !useRecovery) {
      res.status(400).json({ error: "Enter a valid 6-digit authenticator code or recovery code." });
      return;
    }
    const sb = getSupabase();
    const { data: creds } = await sb.from("mfa_credentials").select("user_id, encrypted_secret").eq("is_enabled", true);
    if (!creds || creds.length === 0) {
      res.status(401).json({ error: "Invalid or expired authenticator code." });
      return;
    }
    const userIds = creds.map((c) => c.user_id);
    const { data: activeUsers } = await sb.from("users").select("id, email, full_name, role, status").in("id", userIds).eq("status", "active");
    const activeUserMap = new Map((activeUsers ?? []).map((u) => [u.id, u]));
    let matchedUser = null;
    let method = "totp";
    if (useTotp) {
      const matches = [];
      for (const cred of creds) {
        if (!cred.encrypted_secret || !activeUserMap.has(cred.user_id)) continue;
        try {
          const secret = decryptSecret(cred.encrypted_secret, `mfa:${cred.user_id}`);
          const check = verifyTotpCode(secret, rawTotp, 1);
          if (check.valid && check.step !== null) {
            matches.push({ userId: cred.user_id, step: check.step });
          }
        } catch {
        }
      }
      if (matches.length !== 1) {
        await writeAuditLog({
          action: "auth.mfa_login_failed",
          resourceType: "auth",
          result: "failure",
          metadata: { reason: matches.length > 1 ? "ambiguous_match" : "invalid_code" },
          ipHash: req.ipHash
        });
        res.status(401).json({
          error: matches.length > 1 ? "Wait for the next 30-second authenticator code and try again." : "Invalid or expired authenticator code."
        });
        return;
      }
      const target = matches[0];
      const { data: advanced } = await sb.rpc("advance_totp_step", {
        p_user_id: target.userId,
        p_step: target.step
      });
      if (!advanced) {
        await writeAuditLog({
          userId: target.userId,
          actorEmail: activeUserMap.get(target.userId)?.email ?? null,
          action: "auth.mfa_login_failed",
          resourceType: "auth",
          result: "failure",
          metadata: { reason: "replayed_code" },
          ipHash: req.ipHash
        });
        res.status(401).json({ error: "This code was already used. Wait for the next 30-second code." });
        return;
      }
      matchedUser = activeUserMap.get(target.userId) ?? null;
      method = "totp";
    } else {
      for (const cred of creds) {
        if (!activeUserMap.has(cred.user_id)) continue;
        const codeHash = hashRecoveryCode(cred.user_id, rawRecovery);
        const { data: consumed } = await sb.rpc("consume_recovery_code", {
          p_user_id: cred.user_id,
          p_code_hash: codeHash
        });
        if (consumed) {
          matchedUser = activeUserMap.get(cred.user_id) ?? null;
          method = "recovery";
          break;
        }
      }
      if (!matchedUser) {
        await writeAuditLog({
          action: "auth.mfa_login_failed",
          resourceType: "auth",
          result: "failure",
          metadata: { reason: "invalid_recovery_code" },
          ipHash: req.ipHash
        });
        res.status(401).json({ error: "Invalid or already used recovery code." });
        return;
      }
    }
    if (!matchedUser) {
      res.status(401).json({ error: "Invalid or expired authenticator code." });
      return;
    }
    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashSessionToken(rawToken);
    const csrfToken = generateOpaqueToken(24);
    const maxAgeSeconds = settings.sessionDurationHours * 3600;
    const expiresAt = new Date(Date.now() + maxAgeSeconds * 1e3).toISOString();
    const mfaExpiresAt = new Date(Date.now() + settings.mfaSessionMinutes * 60 * 1e3).toISOString();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const { error: sessionError } = await sb.from("sessions").insert({
      user_id: matchedUser.id,
      token_hash: tokenHash,
      csrf_token: csrfToken,
      mfa_verified_at: nowIso,
      mfa_expires_at: mfaExpiresAt,
      expires_at: expiresAt,
      user_agent: String(req.headers["user-agent"] || "").slice(0, 240),
      ip_hash: req.ipHash
    });
    if (sessionError) {
      res.status(500).json({ error: "Unable to create session." });
      return;
    }
    await sb.from("users").update({ last_login_at: nowIso }).eq("id", matchedUser.id);
    setSessionCookie(req, res, rawToken, maxAgeSeconds);
    await writeAuditLog({
      userId: matchedUser.id,
      actorEmail: matchedUser.email,
      action: "auth.mfa_login_success",
      resourceType: "session",
      result: "success",
      metadata: { method },
      ipHash: req.ipHash
    });
    const { count: recoveryCount } = await sb.from("mfa_recovery_codes").select("id", { count: "exact", head: true }).eq("user_id", matchedUser.id).is("consumed_at", null);
    res.json({
      ok: true,
      csrfToken,
      user: {
        id: matchedUser.id,
        email: matchedUser.email,
        fullName: matchedUser.full_name || matchedUser.email,
        role: matchedUser.role,
        status: matchedUser.status,
        mfaEnrolled: true,
        mfaUnlocked: true,
        mfaExpiresAt,
        mfaSessionMinutes: settings.mfaSessionMinutes,
        lastLoginAt: nowIso,
        recoveryCodesRemaining: recoveryCount ?? 0
      }
    });
  });
  router.post("/mfa/setup", requireAuth, async (req, res) => {
    if (!isCryptoConfigured()) {
      res.status(503).json({ error: "Encryption key is not configured on the server." });
      return;
    }
    const ctx = req.sessionCtx;
    if (ctx.user.mfaEnrolled) {
      res.status(409).json({ error: "MFA is already enrolled. Contact a Super Admin to reset MFA." });
      return;
    }
    const settings = await getAppSettings();
    const secret = generateTotpSecret();
    const otpauthUrl = buildOtpAuthUri(secret, ctx.user.email, settings.appName);
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl, {
      width: 240,
      margin: 2,
      errorCorrectionLevel: "M",
      color: { dark: "#0f172a", light: "#ffffff" }
    });
    const encryptedPending = encryptSecret(secret, `mfa:${ctx.user.id}`);
    const sb = getSupabase();
    await sb.from("mfa_credentials").upsert(
      {
        user_id: ctx.user.id,
        pending_encrypted_secret: encryptedPending,
        is_enabled: false
      },
      { onConflict: "user_id" }
    );
    res.json({
      secret,
      otpauthUrl,
      qrCodeDataUrl
    });
  });
  router.post("/mfa/enroll", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const parsed = totpSchema.safeParse(req.body?.code);
    if (!parsed.success) {
      res.status(400).json({ error: "Enter the 6-digit code from your authenticator app." });
      return;
    }
    const sb = getSupabase();
    const { data: cred } = await sb.from("mfa_credentials").select("pending_encrypted_secret, is_enabled").eq("user_id", ctx.user.id).maybeSingle();
    if (cred?.is_enabled) {
      res.status(409).json({ error: "MFA is already enrolled." });
      return;
    }
    if (!cred?.pending_encrypted_secret) {
      res.status(400).json({ error: "Start MFA setup first to generate a secret." });
      return;
    }
    let secret;
    try {
      secret = decryptSecret(cred.pending_encrypted_secret, `mfa:${ctx.user.id}`);
    } catch {
      res.status(500).json({ error: "Unable to validate setup secret." });
      return;
    }
    const check = verifyTotpCode(secret, parsed.data, 1);
    if (!check.valid || check.step === null) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: "mfa.enroll_failed",
        resourceType: "mfa",
        result: "failure",
        ipHash: req.ipHash
      });
      res.status(400).json({ error: "Invalid verification code. Check your device clock and try again." });
      return;
    }
    const recoveryCodes = generateRecoveryCodes(10);
    const settings = await getAppSettings();
    const mfaExpiresAt = new Date(Date.now() + settings.mfaSessionMinutes * 60 * 1e3).toISOString();
    await sb.from("mfa_credentials").update({
      encrypted_secret: cred.pending_encrypted_secret,
      pending_encrypted_secret: null,
      is_enabled: true,
      last_used_step: check.step,
      enrolled_at: (/* @__PURE__ */ new Date()).toISOString()
    }).eq("user_id", ctx.user.id);
    await sb.from("mfa_recovery_codes").delete().eq("user_id", ctx.user.id);
    await sb.from("mfa_recovery_codes").insert(
      recoveryCodes.map((code) => ({
        user_id: ctx.user.id,
        code_hash: hashRecoveryCode(ctx.user.id, code)
      }))
    );
    await sb.from("sessions").update({
      mfa_verified_at: (/* @__PURE__ */ new Date()).toISOString(),
      mfa_expires_at: mfaExpiresAt
    }).eq("id", ctx.sessionId);
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "mfa.enrolled",
      resourceType: "mfa",
      result: "success",
      ipHash: req.ipHash
    });
    void sendMfaEnrolledEmail({ to: ctx.user.email, appName: settings.appName });
    res.json({
      ok: true,
      recoveryCodes,
      mfaExpiresAt,
      mfaSessionMinutes: settings.mfaSessionMinutes
    });
  });
  router.post("/mfa/unlock", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const rl = await checkRateLimit(`mfa:user:${ctx.user.id}`, 8, 300);
    if (!rl.allowed) {
      res.status(429).json({
        error: `Too many verification attempts. Wait ${rl.retryAfterSeconds} seconds.`
      });
      return;
    }
    const result = await verifyFreshMfaCode(req, req.body?.totpCode, req.body?.recoveryCode, true);
    if (!result.ok) {
      res.status(401).json({ error: result.error });
      return;
    }
    const settings = await getAppSettings();
    const mfaExpiresAt = new Date(Date.now() + settings.mfaSessionMinutes * 60 * 1e3).toISOString();
    const sb = getSupabase();
    await sb.from("sessions").update({
      mfa_verified_at: (/* @__PURE__ */ new Date()).toISOString(),
      mfa_expires_at: mfaExpiresAt
    }).eq("id", ctx.sessionId);
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "mfa.vault_unlocked",
      resourceType: "session",
      resourceId: ctx.sessionId,
      result: "success",
      metadata: { method: result.method },
      ipHash: req.ipHash
    });
    res.json({
      ok: true,
      mfaExpiresAt,
      mfaSessionMinutes: settings.mfaSessionMinutes,
      method: result.method
    });
  });
  router.post("/mfa/lock", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const sb = getSupabase();
    await sb.from("sessions").update({ mfa_expires_at: null }).eq("id", ctx.sessionId);
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "mfa.vault_locked",
      resourceType: "session",
      resourceId: ctx.sessionId,
      result: "success",
      ipHash: req.ipHash
    });
    res.json({ ok: true });
  });
  router.post("/mfa/regenerate-recovery-codes", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const check = await verifyFreshMfaCode(req, req.body?.totpCode, void 0, false);
    if (!check.ok) {
      res.status(401).json({ error: check.error });
      return;
    }
    const recoveryCodes = generateRecoveryCodes(10);
    const sb = getSupabase();
    await sb.from("mfa_recovery_codes").delete().eq("user_id", ctx.user.id);
    await sb.from("mfa_recovery_codes").insert(
      recoveryCodes.map((code) => ({
        user_id: ctx.user.id,
        code_hash: hashRecoveryCode(ctx.user.id, code)
      }))
    );
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "mfa.recovery_codes_regenerated",
      resourceType: "mfa",
      result: "success",
      ipHash: req.ipHash
    });
    res.json({ ok: true, recoveryCodes });
  });
  router.get("/dashboard", async (req, res) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    if (req.sessionCtx || mfaUnlocked) setNoStoreHeaders(res);
    else res.setHeader("Cache-Control", "public, max-age=30, stale-while-revalidate=60");
    if (!isSupabaseConfigured()) {
      res.json({
        totalUrls: 0,
        publicUrls: 0,
        privateUrls: mfaUnlocked ? 0 : null,
        favouriteUrls: 0,
        archivedUrls: 0,
        categoriesCount: 0,
        mfaUnlocked,
        mfaExpiresAt: null,
        recentlyAccessed: [],
        recentlyAdded: [],
        categories: []
      });
      return;
    }
    try {
      const sb = getSupabase();
      const allowedVisibilities = mfaUnlocked ? ["public", "private"] : ["public"];
      const [
        { count: publicCount },
        privateCountResult,
        { count: favCount },
        { count: archivedCount },
        { data: catRows },
        { data: recentAddedRows },
        { data: recentAccessRows }
      ] = await Promise.all([
        sb.from("urls").select("id", { count: "exact", head: true }).eq("visibility", "public").eq("status", "active"),
        mfaUnlocked ? sb.from("urls").select("id", { count: "exact", head: true }).eq("visibility", "private").eq("status", "active") : Promise.resolve({ count: null }),
        sb.from("urls").select("id", { count: "exact", head: true }).in("visibility", allowedVisibilities).eq("status", "active").eq("is_favourite", true),
        sb.from("urls").select("id", { count: "exact", head: true }).in("visibility", allowedVisibilities).eq("status", "archived"),
        sb.from("categories").select("id, name, slug, description, visibility, created_at, updated_at").in("visibility", allowedVisibilities).order("name", { ascending: true }),
        sb.from("urls").select("*").in("visibility", allowedVisibilities).eq("status", "active").order("created_at", { ascending: false }).limit(6),
        sb.from("urls").select("*").in("visibility", allowedVisibilities).eq("status", "active").not("last_accessed_at", "is", null).order("last_accessed_at", { ascending: false }).limit(6)
      ]);
      const combinedRows = [...recentAddedRows ?? [], ...recentAccessRows ?? []];
      const uniqueMap = /* @__PURE__ */ new Map();
      for (const r of combinedRows) uniqueMap.set(r.id, r);
      const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations(Array.from(uniqueMap.values()));
      const pub = publicCount ?? 0;
      const priv = mfaUnlocked ? privateCountResult.count ?? 0 : null;
      res.json({
        totalUrls: pub + (priv ?? 0),
        publicUrls: pub,
        privateUrls: priv,
        favouriteUrls: favCount ?? 0,
        archivedUrls: archivedCount ?? 0,
        categoriesCount: catRows?.length ?? 0,
        mfaUnlocked,
        mfaExpiresAt: mfaUnlocked ? req.sessionCtx?.user.mfaExpiresAt ?? null : null,
        recentlyAdded: (recentAddedRows ?? []).map(
          (r) => hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById)
        ),
        recentlyAccessed: (recentAccessRows ?? []).map(
          (r) => hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById)
        ),
        categories: (catRows ?? []).map((c) => ({
          id: c.id,
          name: c.name,
          slug: c.slug,
          description: c.description,
          visibility: c.visibility,
          createdAt: c.created_at,
          updatedAt: c.updated_at
        }))
      });
    } catch {
      res.status(500).json({ error: "Unable to load dashboard summary." });
    }
  });
  router.get("/urls", async (req, res) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    const scope = String(req.query.visibility || "public");
    const status = req.query.status === "archived" ? "archived" : "active";
    const favourite = req.query.favourite === "true";
    const recent = req.query.recent === "true";
    const categoryId = typeof req.query.categoryId === "string" && isUuid(req.query.categoryId) ? req.query.categoryId : null;
    const tagSlug = typeof req.query.tag === "string" ? slugify(req.query.tag) : null;
    const search = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
    const sort = String(req.query.sort || "created_desc");
    const page = Math.max(1, Number(req.query.page) || 1);
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize) || 50));
    if (scope === "private" || scope === "all") {
      setNoStoreHeaders(res);
    }
    if (scope === "private" && !mfaUnlocked) {
      res.status(403).json({
        error: "Private Vault is locked. Verify your authenticator code to view private URLs.",
        code: req.sessionCtx?.user.mfaEnrolled ? "MFA_LOCKED" : "MFA_NOT_ENROLLED"
      });
      return;
    }
    if (!isSupabaseConfigured()) {
      res.json({ items: [], total: 0, page, pageSize });
      return;
    }
    try {
      const sb = getSupabase();
      const visibilities = scope === "private" ? ["private"] : scope === "all" && mfaUnlocked ? ["public", "private"] : ["public"];
      let query = sb.from("urls").select("*").in("visibility", visibilities).eq("status", status);
      if (favourite) query = query.eq("is_favourite", true);
      if (categoryId) query = query.eq("category_id", categoryId);
      if (recent) query = query.not("last_accessed_at", "is", null);
      if (visibilities.includes("public") && !visibilities.includes("private") && search) {
        const safeQ = search.replace(/[%_,]/g, "");
        if (safeQ) {
          query = query.or(`title.ilike.%${safeQ}%,description.ilike.%${safeQ}%,destination_url.ilike.%${safeQ}%`);
        }
      }
      const { data: rows, error } = await query.order("created_at", { ascending: false }).limit(500);
      if (error) {
        res.status(500).json({ error: "Unable to load URLs." });
        return;
      }
      const rawRows = rows ?? [];
      const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations(rawRows);
      let hydrated = rawRows.map((r) => hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById));
      if (tagSlug) {
        hydrated = hydrated.filter((item) => item.tags.some((t) => t.slug === tagSlug));
      }
      if (search && visibilities.includes("private")) {
        hydrated = hydrated.filter(
          (item) => item.title.toLowerCase().includes(search) || item.description.toLowerCase().includes(search) || item.destinationUrl.toLowerCase().includes(search) || (item.categoryName?.toLowerCase().includes(search) ?? false) || item.tags.some((t) => t.name.toLowerCase().includes(search))
        );
      } else if (search && !visibilities.includes("private")) {
        hydrated = hydrated.filter(
          (item) => item.title.toLowerCase().includes(search) || item.description.toLowerCase().includes(search) || item.destinationUrl.toLowerCase().includes(search) || (item.categoryName?.toLowerCase().includes(search) ?? false) || item.tags.some((t) => t.name.toLowerCase().includes(search))
        );
      }
      hydrated.sort((a, b) => {
        switch (sort) {
          case "title_asc":
            return a.title.localeCompare(b.title);
          case "title_desc":
            return b.title.localeCompare(a.title);
          case "recent_access":
            return new Date(b.lastAccessedAt || 0).getTime() - new Date(a.lastAccessedAt || 0).getTime();
          case "favourites":
            if (a.isFavourite !== b.isFavourite) return a.isFavourite ? -1 : 1;
            return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
          case "created_asc":
            return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
          default:
            return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
        }
      });
      const total = hydrated.length;
      const start = (page - 1) * pageSize;
      const items = hydrated.slice(start, start + pageSize);
      if (visibilities.includes("private")) {
        setNoStoreHeaders(res);
      }
      res.json({ items, total, page, pageSize });
    } catch {
      res.status(500).json({ error: "Unable to retrieve URLs." });
    }
  });
  router.post("/urls/check-duplicate", requireAuth, async (req, res) => {
    const rawUrl = String(req.body?.url || "");
    const visibility = req.body?.visibility === "private" ? "private" : "public";
    const excludeId = typeof req.body?.excludeId === "string" && isUuid(req.body.excludeId) ? req.body.excludeId : null;
    if (visibility === "private" && !req.sessionCtx?.user.mfaUnlocked) {
      res.status(403).json({ error: "Unlock Private Vault to check private duplicates." });
      return;
    }
    let safe;
    try {
      safe = validateSafeHttpUrl(rawUrl);
    } catch {
      res.json({ duplicate: false });
      return;
    }
    const sb = getSupabase();
    const urlHash = hashNormalizedUrl(safe);
    let q = sb.from("urls").select("id, visibility").eq("visibility", visibility).eq("normalized_url_hash", urlHash).limit(1);
    if (excludeId) q = q.neq("id", excludeId);
    const { data } = await q;
    res.json({ duplicate: Boolean(data && data.length > 0), existingId: data?.[0]?.id ?? null });
  });
  router.post("/urls", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const parsed = createUrlSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid URL payload." });
      return;
    }
    const input = parsed.data;
    if (input.visibility === "private") {
      if (!isCryptoConfigured()) {
        res.status(503).json({ error: "ENCRYPTION_KEY is not configured for private URL storage." });
        return;
      }
      if (!ctx.user.mfaUnlocked) {
        const mfaCheck = await verifyFreshMfaCode(req, input.totpCode, input.recoveryCode, true);
        if (!mfaCheck.ok) {
          res.status(403).json({ error: mfaCheck.error, code: "MFA_LOCKED" });
          return;
        }
      }
    }
    const sb = getSupabase();
    const newId = crypto3.randomUUID();
    const urlHash = hashNormalizedUrl(input.destinationUrl);
    const insertRecord = {
      id: newId,
      normalized_url_hash: urlHash,
      visibility: input.visibility,
      category_id: input.categoryId,
      is_favourite: input.isFavourite,
      status: input.status,
      created_by: ctx.user.id
    };
    if (input.visibility === "private") {
      insertRecord.title = "[Encrypted]";
      insertRecord.destination_url = null;
      insertRecord.description = "";
      insertRecord.encrypted_payload = encryptSecret(
        JSON.stringify({
          title: input.title,
          destinationUrl: input.destinationUrl,
          description: input.description
        }),
        `url:${newId}`
      );
    } else {
      insertRecord.title = input.title;
      insertRecord.destination_url = input.destinationUrl;
      insertRecord.description = input.description;
      insertRecord.encrypted_payload = null;
    }
    const { data: created, error } = await sb.from("urls").insert(insertRecord).select("*").single();
    if (error || !created) {
      res.status(500).json({ error: "Unable to save URL." });
      return;
    }
    if (input.tags.length > 0) {
      await syncUrlTags(newId, input.tags, input.visibility, ctx.user.id);
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: input.visibility === "private" ? "url.private_created" : "url.public_created",
      resourceType: "url",
      resourceId: newId,
      result: "success",
      metadata: { visibility: input.visibility, status: input.status },
      ipHash: req.ipHash
    });
    const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations([created]);
    res.status(201).json(hydrateUrlRow(created, categoriesById, tagsByUrlId, usersById));
  });
  router.patch("/urls/:id", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: "Invalid URL ID." });
      return;
    }
    const parsed = updateUrlSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid update payload." });
      return;
    }
    const input = parsed.data;
    const sb = getSupabase();
    const { data: existingRaw } = await sb.from("urls").select("*").eq("id", id).maybeSingle();
    if (!existingRaw) {
      res.status(404).json({ error: "URL not found." });
      return;
    }
    const existing = existingRaw;
    const visibilityChanged = input.visibility !== void 0 && input.visibility !== existing.visibility;
    const touchesPrivate = existing.visibility === "private" || input.visibility === "private";
    if ((touchesPrivate || visibilityChanged) && !ctx.user.mfaUnlocked) {
      const mfaCheck = await verifyFreshMfaCode(req, input.totpCode, input.recoveryCode, true);
      if (!mfaCheck.ok) {
        res.status(403).json({ error: mfaCheck.error, code: "MFA_LOCKED" });
        return;
      }
    }
    let currentTitle = existing.title;
    let currentDest = existing.destination_url || "";
    let currentDesc = existing.description || "";
    if (existing.visibility === "private" && existing.encrypted_payload) {
      const dec = JSON.parse(decryptSecret(existing.encrypted_payload, `url:${existing.id}`));
      currentTitle = dec.title;
      currentDest = dec.destinationUrl;
      currentDesc = dec.description || "";
    }
    const nextTitle = input.title ?? currentTitle;
    const nextDest = input.destinationUrl ?? currentDest;
    const nextDesc = input.description ?? currentDesc;
    const nextVis = input.visibility ?? existing.visibility;
    const nextHash = hashNormalizedUrl(nextDest);
    const updatePayload = {
      visibility: nextVis,
      normalized_url_hash: nextHash
    };
    if (input.categoryId !== void 0) updatePayload.category_id = input.categoryId;
    if (input.isFavourite !== void 0) updatePayload.is_favourite = input.isFavourite;
    if (input.status !== void 0) updatePayload.status = input.status;
    if (nextVis === "private") {
      updatePayload.title = "[Encrypted]";
      updatePayload.destination_url = null;
      updatePayload.description = "";
      updatePayload.encrypted_payload = encryptSecret(
        JSON.stringify({ title: nextTitle, destinationUrl: nextDest, description: nextDesc }),
        `url:${id}`
      );
    } else {
      updatePayload.title = nextTitle;
      updatePayload.destination_url = nextDest;
      updatePayload.description = nextDesc;
      updatePayload.encrypted_payload = null;
    }
    const { data: updated, error } = await sb.from("urls").update(updatePayload).eq("id", id).select("*").single();
    if (error || !updated) {
      res.status(500).json({ error: "Unable to update URL." });
      return;
    }
    if (input.tags !== void 0) {
      await syncUrlTags(id, input.tags, nextVis, ctx.user.id);
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: visibilityChanged ? "url.visibility_changed" : nextVis === "private" ? "url.private_updated" : "url.public_updated",
      resourceType: "url",
      resourceId: id,
      result: "success",
      metadata: {
        fromVisibility: existing.visibility,
        toVisibility: nextVis,
        visibilityChanged
      },
      ipHash: req.ipHash
    });
    const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations([updated]);
    res.json(hydrateUrlRow(updated, categoriesById, tagsByUrlId, usersById));
  });
  router.delete("/urls/:id", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: "Invalid URL ID." });
      return;
    }
    const sb = getSupabase();
    const { data: existing } = await sb.from("urls").select("id, visibility").eq("id", id).maybeSingle();
    if (!existing) {
      res.status(404).json({ error: "URL not found." });
      return;
    }
    if (existing.visibility === "private" && !ctx.user.mfaUnlocked) {
      const totpCode = String(req.body?.totpCode || req.headers["x-mfa-code"] || "");
      const recoveryCode = String(req.body?.recoveryCode || "");
      const mfaCheck = await verifyFreshMfaCode(req, totpCode, recoveryCode, true);
      if (!mfaCheck.ok) {
        res.status(403).json({ error: mfaCheck.error, code: "MFA_LOCKED" });
        return;
      }
    }
    const { error } = await sb.from("urls").delete().eq("id", id);
    if (error) {
      res.status(500).json({ error: "Unable to delete URL." });
      return;
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: existing.visibility === "private" ? "url.private_deleted" : "url.public_deleted",
      resourceType: "url",
      resourceId: id,
      result: "success",
      metadata: { visibility: existing.visibility },
      ipHash: req.ipHash
    });
    res.json({ ok: true });
  });
  router.post("/urls/:id/access", async (req, res) => {
    const id = req.params.id;
    if (!isUuid(id) || !isSupabaseConfigured()) {
      res.status(400).json({ error: "Invalid URL ID." });
      return;
    }
    const sb = getSupabase();
    const { data: existing } = await sb.from("urls").select("id, visibility").eq("id", id).maybeSingle();
    if (!existing) {
      res.status(404).json({ error: "URL not found." });
      return;
    }
    if (existing.visibility === "private") {
      setNoStoreHeaders(res);
      if (!req.sessionCtx?.user.mfaUnlocked) {
        res.status(403).json({ error: "Private Vault is locked." });
        return;
      }
    }
    const { data: stats } = await sb.rpc("increment_url_access", { p_url_id: id });
    const row = Array.isArray(stats) ? stats[0] : stats;
    if (existing.visibility === "private" && req.sessionCtx) {
      await writeAuditLog({
        userId: req.sessionCtx.user.id,
        actorEmail: req.sessionCtx.user.email,
        action: "url.private_accessed",
        resourceType: "url",
        resourceId: id,
        result: "success",
        metadata: { channel: req.body?.channel === "copy" ? "copy" : "open" },
        ipHash: req.ipHash
      });
    }
    res.json({
      ok: true,
      accessCount: row?.access_count ?? 1,
      lastAccessedAt: row?.last_accessed_at ?? (/* @__PURE__ */ new Date()).toISOString()
    });
  });
  router.get("/urls/export/csv", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const scope = String(req.query.visibility || "public");
    if ((scope === "private" || scope === "all") && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: "Unlock Private Vault with MFA before exporting private URLs." });
      return;
    }
    const sb = getSupabase();
    const visibilities = scope === "private" ? ["private"] : scope === "all" ? ["public", "private"] : ["public"];
    const { data: rows } = await sb.from("urls").select("*").in("visibility", visibilities).order("created_at", { ascending: false }).limit(2e3);
    const rawRows = rows ?? [];
    const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations(rawRows);
    const hydrated = rawRows.map((r) => hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById));
    const header = [
      "title",
      "destination_url",
      "description",
      "visibility",
      "category",
      "tags",
      "favourite",
      "status",
      "created_at",
      "access_count"
    ].join(",");
    const lines = hydrated.map(
      (u) => [
        neutralizeCsvCell(u.title),
        neutralizeCsvCell(u.destinationUrl),
        neutralizeCsvCell(u.description),
        neutralizeCsvCell(u.visibility),
        neutralizeCsvCell(u.categoryName || ""),
        neutralizeCsvCell(u.tags.map((t) => t.name).join(";")),
        neutralizeCsvCell(u.isFavourite ? "yes" : "no"),
        neutralizeCsvCell(u.status),
        neutralizeCsvCell(u.createdAt),
        neutralizeCsvCell(u.accessCount)
      ].join(",")
    );
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "url.csv_export",
      resourceType: "url",
      result: "success",
      metadata: { scope, count: hydrated.length },
      ipHash: req.ipHash
    });
    setNoStoreHeaders(res);
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="urlvault-${scope}.csv"`);
    res.send([header, ...lines].join("\n"));
  });
  router.post("/urls/import/csv", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const settings = await getAppSettings();
    if (!settings.allowCsvImport) {
      res.status(403).json({ error: "CSV import is disabled by administrator settings." });
      return;
    }
    const csvText = String(req.body?.csv || "");
    const defaultVisibility = req.body?.visibility === "private" ? "private" : "public";
    if (!csvText.trim() || csvText.length > 5e5) {
      res.status(400).json({ error: "Provide a valid CSV file (max 500 KB)." });
      return;
    }
    const rows = parseCsv(csvText).slice(0, 200);
    if (rows.length === 0) {
      res.status(400).json({ error: "No data rows found in CSV." });
      return;
    }
    const hasPrivate = defaultVisibility === "private" || rows.some((r) => (r.visibility || "").toLowerCase() === "private");
    if (hasPrivate && !ctx.user.mfaUnlocked) {
      const mfaCheck = await verifyFreshMfaCode(req, req.body?.totpCode, req.body?.recoveryCode, true);
      if (!mfaCheck.ok) {
        res.status(403).json({ error: mfaCheck.error, code: "MFA_LOCKED" });
        return;
      }
    }
    const sb = getSupabase();
    let imported = 0;
    let skipped = 0;
    const errors = [];
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      const title = (row.title || "").trim();
      const rawUrl = (row.destination_url || row.url || "").trim();
      const visibility = (row.visibility || defaultVisibility).toLowerCase() === "private" ? "private" : "public";
      const description = (row.description || "").trim().slice(0, 1e3);
      const isFav = ["yes", "true", "1"].includes((row.favourite || row.favorite || "").toLowerCase());
      const status = (row.status || "").toLowerCase() === "archived" ? "archived" : "active";
      const tags = (row.tags || "").split(/[;|]/).map((t) => t.trim()).filter(Boolean);
      if (!title || !rawUrl) {
        skipped++;
        errors.push(`Row ${i + 2}: missing title or destination_url.`);
        continue;
      }
      let safeUrl;
      try {
        safeUrl = validateSafeHttpUrl(rawUrl);
      } catch (err) {
        skipped++;
        errors.push(`Row ${i + 2}: ${err instanceof Error ? err.message : "invalid URL"}`);
        continue;
      }
      const urlHash = hashNormalizedUrl(safeUrl);
      const { data: dup } = await sb.from("urls").select("id").eq("visibility", visibility).eq("normalized_url_hash", urlHash).limit(1);
      if (dup && dup.length > 0) {
        skipped++;
        continue;
      }
      let categoryId = null;
      const catName = (row.category || "").trim();
      if (catName) {
        const slug = slugify(catName);
        const { data: existingCat } = await sb.from("categories").select("id").eq("slug", slug).eq("visibility", visibility).maybeSingle();
        if (existingCat?.id) {
          categoryId = existingCat.id;
        } else {
          const { data: newCat } = await sb.from("categories").insert({ name: catName.slice(0, 64), slug, visibility, created_by: ctx.user.id }).select("id").single();
          categoryId = newCat?.id ?? null;
        }
      }
      const newId = crypto3.randomUUID();
      const record = {
        id: newId,
        normalized_url_hash: urlHash,
        visibility,
        category_id: categoryId,
        is_favourite: isFav,
        status,
        created_by: ctx.user.id
      };
      if (visibility === "private") {
        record.title = "[Encrypted]";
        record.destination_url = null;
        record.description = "";
        record.encrypted_payload = encryptSecret(
          JSON.stringify({ title: title.slice(0, 160), destinationUrl: safeUrl, description }),
          `url:${newId}`
        );
      } else {
        record.title = title.slice(0, 160);
        record.destination_url = safeUrl;
        record.description = description;
        record.encrypted_payload = null;
      }
      const { error } = await sb.from("urls").insert(record);
      if (error) {
        skipped++;
        continue;
      }
      if (tags.length > 0) {
        await syncUrlTags(newId, tags, visibility, ctx.user.id);
      }
      imported++;
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "url.csv_import",
      resourceType: "url",
      result: "success",
      metadata: { imported, skipped, includedPrivate: hasPrivate },
      ipHash: req.ipHash
    });
    res.json({ ok: true, imported, skipped, errors: errors.slice(0, 10) });
  });
  router.get("/categories", async (req, res) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    if (mfaUnlocked) setNoStoreHeaders(res);
    if (!isSupabaseConfigured()) {
      res.json([]);
      return;
    }
    const sb = getSupabase();
    const visibilities = mfaUnlocked ? ["public", "private"] : ["public"];
    const [{ data: cats }, { data: urlCounts }] = await Promise.all([
      sb.from("categories").select("id, name, slug, description, visibility, created_at, updated_at").in("visibility", visibilities).order("name", { ascending: true }),
      sb.from("urls").select("category_id").in("visibility", visibilities).eq("status", "active")
    ]);
    const counts = /* @__PURE__ */ new Map();
    for (const row of urlCounts ?? []) {
      if (row.category_id) counts.set(row.category_id, (counts.get(row.category_id) ?? 0) + 1);
    }
    const result = (cats ?? []).map((c) => ({
      id: c.id,
      name: c.name,
      slug: c.slug,
      description: c.description,
      visibility: c.visibility,
      urlCount: counts.get(c.id) ?? 0,
      createdAt: c.created_at,
      updatedAt: c.updated_at
    }));
    res.json(result);
  });
  router.post("/categories", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const parsed = categorySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid category." });
      return;
    }
    if (parsed.data.visibility === "private" && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: "Unlock Private Vault to create private categories." });
      return;
    }
    const sb = getSupabase();
    const slug = slugify(parsed.data.name);
    const { data, error } = await sb.from("categories").insert({
      name: parsed.data.name,
      slug,
      description: parsed.data.description,
      visibility: parsed.data.visibility,
      created_by: ctx.user.id
    }).select("*").single();
    if (error || !data) {
      res.status(409).json({ error: "Category already exists in this visibility scope." });
      return;
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "category.created",
      resourceType: "category",
      resourceId: data.id,
      result: "success",
      metadata: { visibility: data.visibility },
      ipHash: req.ipHash
    });
    res.status(201).json({
      id: data.id,
      name: data.name,
      slug: data.slug,
      description: data.description,
      visibility: data.visibility,
      urlCount: 0,
      createdAt: data.created_at,
      updatedAt: data.updated_at
    });
  });
  router.delete("/categories/:id", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: "Invalid category ID." });
      return;
    }
    const sb = getSupabase();
    const { data: existing } = await sb.from("categories").select("id, visibility").eq("id", id).maybeSingle();
    if (!existing) {
      res.status(404).json({ error: "Category not found." });
      return;
    }
    if (existing.visibility === "private" && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: "Unlock Private Vault to delete private categories." });
      return;
    }
    await sb.from("categories").delete().eq("id", id);
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "category.deleted",
      resourceType: "category",
      resourceId: id,
      result: "success",
      ipHash: req.ipHash
    });
    res.json({ ok: true });
  });
  router.get("/tags", async (req, res) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    if (mfaUnlocked) setNoStoreHeaders(res);
    if (!isSupabaseConfigured()) {
      res.json([]);
      return;
    }
    const sb = getSupabase();
    const visibilities = mfaUnlocked ? ["public", "private"] : ["public"];
    const { data } = await sb.from("tags").select("id, name, slug, visibility, created_at").in("visibility", visibilities).order("name", { ascending: true });
    res.json(
      (data ?? []).map((t) => ({
        id: t.id,
        name: t.name,
        slug: t.slug,
        visibility: t.visibility,
        createdAt: t.created_at
      }))
    );
  });
  router.post("/tags", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const parsed = tagSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid tag." });
      return;
    }
    if (parsed.data.visibility === "private" && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: "Unlock Private Vault to create private tags." });
      return;
    }
    const sb = getSupabase();
    const slug = slugify(parsed.data.name);
    const { data, error } = await sb.from("tags").insert({
      name: parsed.data.name,
      slug,
      visibility: parsed.data.visibility,
      created_by: ctx.user.id
    }).select("*").single();
    if (error || !data) {
      res.status(409).json({ error: "Tag already exists in this visibility scope." });
      return;
    }
    res.status(201).json({
      id: data.id,
      name: data.name,
      slug: data.slug,
      visibility: data.visibility,
      createdAt: data.created_at
    });
  });
  router.get("/audit-logs", requireAuth, async (req, res) => {
    const ctx = req.sessionCtx;
    const sb = getSupabase();
    const action = typeof req.query.action === "string" ? req.query.action.trim() : "";
    const result = typeof req.query.result === "string" ? req.query.result.trim() : "";
    const actor = typeof req.query.actor === "string" ? req.query.actor.trim().toLowerCase() : "";
    const dateFrom = typeof req.query.from === "string" ? req.query.from.trim() : "";
    const page = Math.max(1, Number(req.query.page) || 1);
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize) || 50));
    let query = sb.from("audit_logs").select("id, user_id, actor_email, action, resource_type, resource_id, result, metadata, created_at", {
      count: "exact"
    }).order("created_at", { ascending: false });
    if (ctx.user.role !== "super_admin") {
      query = query.eq("user_id", ctx.user.id);
    }
    if (action) query = query.ilike("action", `%${action.replace(/[%_,]/g, "")}%`);
    if (result && ["success", "failure", "denied"].includes(result)) query = query.eq("result", result);
    if (actor && ctx.user.role === "super_admin") query = query.ilike("actor_email", `%${actor.replace(/[%_,]/g, "")}%`);
    if (dateFrom) query = query.gte("created_at", dateFrom);
    const from = (page - 1) * pageSize;
    const { data, count, error } = await query.range(from, from + pageSize - 1);
    if (error) {
      res.status(500).json({ error: "Unable to load audit logs." });
      return;
    }
    res.json({
      items: (data ?? []).map((r) => ({
        id: r.id,
        userId: r.user_id,
        actorEmail: r.actor_email,
        action: r.action,
        resourceType: r.resource_type,
        resourceId: r.resource_id,
        result: r.result,
        metadata: r.metadata ?? {},
        createdAt: r.created_at
      })),
      total: count ?? 0,
      page,
      pageSize
    });
  });
  router.get("/users", requireSuperAdmin, async (_req, res) => {
    const sb = getSupabase();
    const [{ data: users }, { data: mfas }] = await Promise.all([
      sb.from("users").select("id, email, full_name, role, status, last_login_at, created_at, updated_at").order("created_at", { ascending: true }),
      sb.from("mfa_credentials").select("user_id, is_enabled")
    ]);
    const mfaMap = new Map((mfas ?? []).map((m) => [m.user_id, Boolean(m.is_enabled)]));
    res.json(
      (users ?? []).map((u) => ({
        id: u.id,
        email: u.email,
        fullName: u.full_name || u.email,
        role: u.role,
        status: u.status,
        mfaEnrolled: mfaMap.get(u.id) ?? false,
        lastLoginAt: u.last_login_at,
        createdAt: u.created_at,
        updatedAt: u.updated_at
      }))
    );
  });
  router.post("/users", requireSuperAdmin, async (req, res) => {
    const ctx = req.sessionCtx;
    const parsed = inviteUserSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid user details." });
      return;
    }
    const sb = getSupabase();
    const { data: created, error } = await sb.from("users").insert({
      email: parsed.data.email,
      full_name: parsed.data.fullName,
      role: parsed.data.role,
      status: "active",
      invited_by: ctx.user.id
    }).select("*").single();
    if (error || !created) {
      res.status(409).json({ error: "An administrator with this email already exists." });
      return;
    }
    const settings = await getAppSettings();
    if (isResendConfigured()) {
      void sendAdminInvitationEmail({
        to: created.email,
        fullName: created.full_name,
        role: created.role,
        invitedBy: ctx.user.fullName,
        appName: settings.appName
      });
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "admin.created",
      resourceType: "user",
      resourceId: created.id,
      result: "success",
      metadata: { role: created.role },
      ipHash: req.ipHash
    });
    res.status(201).json({
      id: created.id,
      email: created.email,
      fullName: created.full_name,
      role: created.role,
      status: created.status,
      mfaEnrolled: false,
      lastLoginAt: null,
      createdAt: created.created_at,
      updatedAt: created.updated_at
    });
  });
  router.patch("/users/:id", requireSuperAdmin, async (req, res) => {
    const ctx = req.sessionCtx;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: "Invalid user ID." });
      return;
    }
    const parsed = updateUserSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid user update." });
      return;
    }
    if (id === ctx.user.id && parsed.data.status === "disabled") {
      res.status(400).json({ error: "You cannot disable your own account." });
      return;
    }
    const sb = getSupabase();
    const updateData = {};
    if (parsed.data.fullName !== void 0) updateData.full_name = parsed.data.fullName;
    if (parsed.data.role !== void 0) updateData.role = parsed.data.role;
    if (parsed.data.status !== void 0) updateData.status = parsed.data.status;
    const { data: updated, error } = await sb.from("users").update(updateData).eq("id", id).select("*").single();
    if (error || !updated) {
      res.status(404).json({ error: "Administrator not found." });
      return;
    }
    if (parsed.data.status === "disabled") {
      await sb.from("sessions").update({ revoked_at: (/* @__PURE__ */ new Date()).toISOString() }).eq("user_id", id);
      const settings = await getAppSettings();
      if (isResendConfigured()) {
        void sendAccountDisabledEmail({ to: updated.email, appName: settings.appName });
      }
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: parsed.data.status === "disabled" ? "admin.disabled" : "admin.updated",
      resourceType: "user",
      resourceId: id,
      result: "success",
      metadata: { role: updated.role, status: updated.status },
      ipHash: req.ipHash
    });
    res.json({ ok: true });
  });
  router.post("/users/:id/reset-mfa", requireSuperAdmin, async (req, res) => {
    const ctx = req.sessionCtx;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: "Invalid user ID." });
      return;
    }
    const sb = getSupabase();
    const { data: target } = await sb.from("users").select("id, email").eq("id", id).maybeSingle();
    if (!target) {
      res.status(404).json({ error: "Administrator not found." });
      return;
    }
    await sb.from("mfa_credentials").upsert(
      {
        user_id: id,
        encrypted_secret: null,
        pending_encrypted_secret: null,
        is_enabled: false,
        last_used_step: null,
        recovery_reset_at: (/* @__PURE__ */ new Date()).toISOString()
      },
      { onConflict: "user_id" }
    );
    await sb.from("mfa_recovery_codes").delete().eq("user_id", id);
    await sb.from("sessions").update({ revoked_at: (/* @__PURE__ */ new Date()).toISOString(), mfa_expires_at: null }).eq("user_id", id);
    const settings = await getAppSettings();
    if (isResendConfigured()) {
      void sendMfaRecoveryNotificationEmail({
        to: target.email,
        initiatedBy: ctx.user.email,
        appName: settings.appName
      });
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "mfa.recovery_initiated",
      resourceType: "user",
      resourceId: id,
      result: "success",
      ipHash: req.ipHash
    });
    res.json({ ok: true });
  });
  router.delete("/users/:id", requireSuperAdmin, async (req, res) => {
    const ctx = req.sessionCtx;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: "Invalid user ID." });
      return;
    }
    if (id === ctx.user.id) {
      res.status(400).json({ error: "You cannot delete your own account." });
      return;
    }
    const sb = getSupabase();
    const { error } = await sb.from("users").delete().eq("id", id);
    if (error) {
      res.status(500).json({ error: "Unable to remove administrator." });
      return;
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "admin.removed",
      resourceType: "user",
      resourceId: id,
      result: "success",
      ipHash: req.ipHash
    });
    res.json({ ok: true });
  });
  router.get("/settings", requireAuth, async (_req, res) => {
    const settings = await getAppSettings();
    res.json(settings);
  });
  router.patch("/settings", requireSuperAdmin, async (req, res) => {
    const ctx = req.sessionCtx;
    const parsed = updateSettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid settings values." });
      return;
    }
    const sb = getSupabase();
    const mapping = {};
    if (parsed.data.appName !== void 0) mapping.app_name = parsed.data.appName;
    if (parsed.data.mfaSessionMinutes !== void 0) mapping.mfa_session_minutes = parsed.data.mfaSessionMinutes;
    if (parsed.data.otpExpiryMinutes !== void 0) mapping.otp_expiry_minutes = parsed.data.otpExpiryMinutes;
    if (parsed.data.otpResendCooldownSeconds !== void 0) {
      mapping.otp_resend_cooldown_seconds = parsed.data.otpResendCooldownSeconds;
    }
    if (parsed.data.sessionDurationHours !== void 0) {
      mapping.session_duration_hours = parsed.data.sessionDurationHours;
    }
    if (parsed.data.allowCsvImport !== void 0) mapping.allow_csv_import = parsed.data.allowCsvImport;
    if (parsed.data.loginMethod !== void 0) {
      if (parsed.data.loginMethod === "mfa_only" && !await hasAnyActiveMfaUser()) {
        res.status(400).json({
          error: "Enroll authenticator MFA on at least one active administrator before switching to MFA-only login."
        });
        return;
      }
      mapping.login_method = parsed.data.loginMethod;
    }
    for (const [key, value] of Object.entries(mapping)) {
      await sb.from("app_settings").upsert(
        { key, value, updated_by: ctx.user.id, updated_at: (/* @__PURE__ */ new Date()).toISOString() },
        { onConflict: "key" }
      );
    }
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: "settings.updated",
      resourceType: "app_settings",
      result: "success",
      metadata: { updatedKeys: Object.keys(mapping).join(",") },
      ipHash: req.ipHash
    });
    res.json(await getAppSettings());
  });
  return router;
}

// server/app.ts
function createApiApp() {
  const app2 = express();
  app2.set("trust proxy", 1);
  app2.disable("x-powered-by");
  app2.use(securityHeadersMiddleware);
  app2.use(express.json({ limit: "1mb" }));
  app2.use("/api", attachSessionMiddleware, csrfProtectionMiddleware, createApiRouter());
  app2.use("/api", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });
  return app2;
}

// server/vercel.ts
var app = createApiApp();
function handler(req, res) {
  return app(req, res);
}
export {
  handler as default
};
