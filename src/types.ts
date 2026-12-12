export type UserRole = 'admin' | 'super_admin';
export type UserStatus = 'active' | 'disabled';
export type Visibility = 'public' | 'private';
export type UrlStatus = 'active' | 'archived';

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  status: UserStatus;
  mfaEnrolled: boolean;
  mfaUnlocked: boolean;
  mfaExpiresAt: string | null;
  mfaSessionMinutes: number;
  lastLoginAt: string | null;
  recoveryCodesRemaining: number;
}

export type LoginMethod = 'otp_and_mfa' | 'mfa_only';

export interface SessionInfo {
  configured: boolean;
  missingEnvVars: string[];
  configIssues?: string[];
  authenticated: boolean;
  user: AuthUser | null;
  csrfToken: string | null;
  appName: string;
  allowCsvImport: boolean;
  loginMethod: LoginMethod;
}

export interface CategoryRecord {
  id: string;
  name: string;
  slug: string;
  description: string;
  visibility: Visibility;
  urlCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface TagRecord {
  id: string;
  name: string;
  slug: string;
  visibility: Visibility;
  createdAt: string;
}

export interface UrlRecord {
  id: string;
  title: string;
  destinationUrl: string;
  description: string;
  visibility: Visibility;
  categoryId: string | null;
  categoryName: string | null;
  tags: TagRecord[];
  isFavourite: boolean;
  status: UrlStatus;
  createdBy: string | null;
  createdByName: string | null;
  createdAt: string;
  updatedAt: string;
  lastAccessedAt: string | null;
  accessCount: number;
}

export interface DashboardSummary {
  totalUrls: number;
  publicUrls: number;
  privateUrls: number | null; // null unless MFA vault is unlocked
  favouriteUrls: number;
  archivedUrls: number;
  categoriesCount: number;
  mfaUnlocked: boolean;
  mfaExpiresAt: string | null;
  recentlyAccessed: UrlRecord[];
  recentlyAdded: UrlRecord[];
  categories: CategoryRecord[];
}

export interface AuditLogRecord {
  id: string;
  userId: string | null;
  actorEmail: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  result: 'success' | 'failure' | 'denied';
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface AdminUserRecord {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  status: UserStatus;
  mfaEnrolled: boolean;
  lastLoginAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AppSettings {
  appName: string;
  mfaSessionMinutes: number;
  otpExpiryMinutes: number;
  otpResendCooldownSeconds: number;
  sessionDurationHours: number;
  allowCsvImport: boolean;
  loginMethod: LoginMethod;
}

export interface MfaEnrollmentSetup {
  secret: string;
  otpauthUrl: string;
  qrCodeDataUrl: string;
}

export type NavSection =
  | 'dashboard'
  | 'public'
  | 'private'
  | 'favourites'
  | 'categories'
  | 'recent'
  | 'archived'
  | 'logs'
  | 'users'
  | 'settings';
