import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Archive,
  Clock,
  Download,
  FolderOpen,
  Globe,
  LayoutDashboard,
  Lock,
  LogIn,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  ScrollText,
  Settings,
  Star,
  Sun,
  Upload,
  Users,
  X,
} from 'lucide-react';
import type {
  AuthUser,
  CategoryRecord,
  DashboardSummary,
  LoginMethod,
  NavSection,
  SessionInfo,
  TagRecord,
  UrlRecord,
} from './types.ts';
import {
  ApiError,
  apiRequest,
  extractHostname,
  formatCountdown,
  formatRelativeDate,
  isSafeHttpUrl,
  setCsrfToken,
} from './lib/api.ts';
import { AuthModal } from './components/AuthModal.tsx';
import { VaultLockScreen } from './components/VaultLockScreen.tsx';
import { UrlDirectory } from './components/UrlDirectory.tsx';
import { UrlFormModal } from './components/UrlFormModal.tsx';
import { CsvImportModal } from './components/CsvImportModal.tsx';
import { ConfirmDialog, MfaStepUpModal } from './components/Modal.tsx';
import {
  AuditLogsPanel,
  CategoriesPanel,
  SettingsPanel,
  UsersPanel,
} from './components/AdminPanels.tsx';
import { useToast } from './components/Toast.tsx';

export default function App() {
  const { notify } = useToast();
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [darkMode, setDarkMode] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [sessionLoading, setSessionLoading] = useState(true);
  const [configured, setConfigured] = useState(true);
  const [missingEnvVars, setMissingEnvVars] = useState<string[]>([]);
  const [configIssues, setConfigIssues] = useState<string[]>([]);
  const [appName, setAppName] = useState('URLVault');
  const [allowCsvImport, setAllowCsvImport] = useState(true);
  const [loginMethod, setLoginMethod] = useState<LoginMethod>('otp_and_mfa');
  const [user, setUser] = useState<AuthUser | null>(null);

  const [section, setSection] = useState<NavSection>('public');
  const [dashboard, setDashboard] = useState<DashboardSummary | null>(null);
  const [urls, setUrls] = useState<UrlRecord[]>([]);
  const [urlsLoading, setUrlsLoading] = useState(false);
  const [categories, setCategories] = useState<CategoryRecord[]>([]);
  const [tags, setTags] = useState<TagRecord[]>([]);

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategoryId, setSelectedCategoryId] = useState('');
  const [selectedTag, setSelectedTag] = useState('');
  const [sortBy, setSortBy] = useState('created_desc');

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [urlModalOpen, setUrlModalOpen] = useState(false);
  const [editingUrl, setEditingUrl] = useState<UrlRecord | null>(null);
  const [csvImportOpen, setCsvImportOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<UrlRecord | null>(null);
  const [mfaActionTarget, setMfaActionTarget] = useState<{
    title: string;
    description: string;
    actionLabel: string;
    destructive?: boolean;
    run: (codes: { totpCode?: string; recoveryCode?: string }) => Promise<void>;
  } | null>(null);

  const [countdownText, setCountdownText] = useState('');

  // Sync dark mode class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  // Clear all private data immediately from React memory when vault locks
  const purgePrivateState = useCallback(() => {
    setUrls((prev) => prev.filter((u) => u.visibility === 'public'));
    setCategories((prev) => prev.filter((c) => c.visibility === 'public'));
    setTags((prev) => prev.filter((t) => t.visibility === 'public'));
    setDashboard((prev) =>
      prev
        ? {
            ...prev,
            privateUrls: null,
            mfaUnlocked: false,
            mfaExpiresAt: null,
            recentlyAdded: prev.recentlyAdded.filter((u) => u.visibility === 'public'),
            recentlyAccessed: prev.recentlyAccessed.filter((u) => u.visibility === 'public'),
            categories: prev.categories.filter((c) => c.visibility === 'public'),
          }
        : null
    );
    setEditingUrl((prev) => (prev?.visibility === 'private' ? null : prev));
  }, []);

  const loadSession = useCallback(async () => {
    try {
      const info = await apiRequest<SessionInfo>('/api/auth/session');
      setConfigured(info.configured);
      setMissingEnvVars(Array.isArray(info.missingEnvVars) ? info.missingEnvVars : []);
      setConfigIssues(Array.isArray(info.configIssues) ? info.configIssues : []);
      setAppName(info.appName || 'URLVault');
      setAllowCsvImport(info.allowCsvImport);
      setLoginMethod(info.loginMethod === 'mfa_only' ? 'mfa_only' : 'otp_and_mfa');
      setCsrfToken(info.csrfToken);
      setUser(info.user);
      if (info.user) {
        setSection((prev) => (prev === 'private' ? 'private' : 'dashboard'));
      } else {
        setSection((prev) => (prev === 'private' ? 'private' : 'public'));
      }
      if (!info.user?.mfaUnlocked) {
        purgePrivateState();
      }
    } catch (err) {
      setUser(null);
      setCsrfToken(null);
      setConfigured(false);
      setConfigIssues([
        err instanceof Error && err.message
          ? `Unable to reach backend API: ${err.message}`
          : 'Unable to reach backend API (/api/auth/session). Check your deployment routing and environment variables.',
      ]);
      setSection((prev) => (prev === 'private' ? 'private' : 'public'));
    } finally {
      setSessionLoading(false);
    }
  }, [purgePrivateState]);

  const loadDashboard = useCallback(async () => {
    if (!user) {
      setDashboard(null);
      return;
    }
    try {
      const data = await apiRequest<DashboardSummary>('/api/dashboard');
      setDashboard(data);
    } catch {
      setDashboard(null);
    }
  }, [user]);

  const loadTaxonomy = useCallback(async () => {
    try {
      const [cats, tagRows] = await Promise.all([
        apiRequest<CategoryRecord[]>('/api/categories'),
        apiRequest<TagRecord[]>('/api/tags'),
      ]);
      setCategories(Array.isArray(cats) ? cats : []);
      setTags(Array.isArray(tagRows) ? tagRows : []);
    } catch {
      setCategories([]);
      setTags([]);
    }
  }, []);

  const loadUrls = useCallback(async () => {
    if (section === 'private' && !user?.mfaUnlocked) {
      setUrls([]);
      return;
    }
    if (!['public', 'private', 'favourites', 'recent', 'archived'].includes(section)) {
      return;
    }

    setUrlsLoading(true);
    try {
      const qs = new URLSearchParams();
      if (section === 'private') {
        qs.set('visibility', 'private');
      } else if (section === 'public') {
        qs.set('visibility', 'public');
      } else {
        qs.set('visibility', user?.mfaUnlocked ? 'all' : 'public');
      }
      if (section === 'archived') qs.set('status', 'archived');
      if (section === 'favourites') qs.set('favourite', 'true');
      if (section === 'recent') qs.set('recent', 'true');
      if (searchQuery.trim()) qs.set('q', searchQuery.trim());
      if (selectedCategoryId) qs.set('categoryId', selectedCategoryId);
      if (selectedTag) qs.set('tag', selectedTag);
      qs.set('sort', section === 'recent' && sortBy === 'created_desc' ? 'recent_access' : sortBy);

      const res = await apiRequest<{ items: UrlRecord[] }>(`/api/urls?${qs.toString()}`);
      setUrls(Array.isArray(res.items) ? res.items : []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403 && section === 'private') {
        purgePrivateState();
        setUser((prev) => (prev ? { ...prev, mfaUnlocked: false, mfaExpiresAt: null } : null));
      }
      setUrls([]);
    } finally {
      setUrlsLoading(false);
    }
  }, [section, user?.mfaUnlocked, searchQuery, selectedCategoryId, selectedTag, sortBy, purgePrivateState]);

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  useEffect(() => {
    if (!sessionLoading) {
      void loadDashboard();
      void loadTaxonomy();
    }
  }, [sessionLoading, user?.mfaUnlocked, loadDashboard, loadTaxonomy]);

  useEffect(() => {
    if (!sessionLoading) {
      const timer = window.setTimeout(() => {
        void loadUrls();
      }, 150);
      return () => window.clearTimeout(timer);
    }
  }, [sessionLoading, loadUrls]);

  // Automatic Private Vault expiration timer + immediate state purge
  useEffect(() => {
    if (!user?.mfaUnlocked || !user.mfaExpiresAt) {
      setCountdownText('');
      return;
    }

    const tick = () => {
      const remainingMs = new Date(user.mfaExpiresAt!).getTime() - Date.now();
      if (remainingMs <= 0) {
        purgePrivateState();
        setUser((prev) => (prev ? { ...prev, mfaUnlocked: false, mfaExpiresAt: null } : null));
        notify('Private Vault automatically locked after MFA session expiration.', 'info');
        return;
      }
      setCountdownText(formatCountdown(user.mfaExpiresAt));
    };

    tick();
    const interval = window.setInterval(tick, 1000);
    return () => window.clearInterval(interval);
  }, [user?.mfaUnlocked, user?.mfaExpiresAt, purgePrivateState, notify]);

  // Cmd/Ctrl+K focuses search bar
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (!['public', 'private', 'favourites', 'recent', 'archived'].includes(section)) {
          setSection('public');
        }
        window.setTimeout(() => searchInputRef.current?.focus(), 50);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [section]);

  const handleLockVault = async () => {
    try {
      await apiRequest('/api/mfa/lock', { method: 'POST' });
    } catch {
      // Lock locally even if request fails
    }
    purgePrivateState();
    setUser((prev) => (prev ? { ...prev, mfaUnlocked: false, mfaExpiresAt: null } : null));
    notify('Private Vault locked and private data cleared from view.', 'info');
    void loadDashboard();
    void loadTaxonomy();
  };

  const handleLogout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session regardless
    }
    purgePrivateState();
    setCsrfToken(null);
    setUser(null);
    setDashboard(null);
    setSection('public');
    notify('Signed out.', 'info');
    void loadTaxonomy();
  };

  const handleOpenUrl = async (item: UrlRecord) => {
    if (!isSafeHttpUrl(item.destinationUrl)) {
      notify('Blocked unsafe URL protocol.', 'error');
      return;
    }
    // Open safely without opener reference
    const anchor = document.createElement('a');
    anchor.href = item.destinationUrl;
    anchor.target = '_blank';
    anchor.rel = 'noopener noreferrer';
    anchor.click();

    try {
      const res = await apiRequest<{ accessCount: number; lastAccessedAt: string }>(
        `/api/urls/${item.id}/access`,
        {
          method: 'POST',
          body: JSON.stringify({ channel: 'open' }),
        }
      );
      setUrls((prev) =>
        prev.map((u) =>
          u.id === item.id
            ? { ...u, accessCount: res.accessCount, lastAccessedAt: res.lastAccessedAt }
            : u
        )
      );
    } catch {
      // Access tracking failure must not interrupt user
    }
  };

  const handleCopyUrl = async (item: UrlRecord) => {
    try {
      await navigator.clipboard.writeText(item.destinationUrl);
      notify('URL copied to clipboard.', 'success');
      if (item.visibility === 'private') {
        void apiRequest(`/api/urls/${item.id}/access`, {
          method: 'POST',
          body: JSON.stringify({ channel: 'copy' }),
        });
      }
    } catch {
      notify('Unable to copy to clipboard.', 'error');
    }
  };

  const handleToggleFavourite = async (item: UrlRecord) => {
    if (item.visibility === 'private' && !user?.mfaUnlocked) {
      setMfaActionTarget({
        title: item.isFavourite ? 'Remove from favourites' : 'Mark as favourite',
        description: 'Modifying a private URL requires authenticator verification.',
        actionLabel: 'Verify and update',
        run: async (codes) => {
          await apiRequest(`/api/urls/${item.id}`, {
            method: 'PATCH',
            body: JSON.stringify({ isFavourite: !item.isFavourite, ...codes }),
          });
          notify('Private URL updated.', 'success');
          void loadUrls();
          void loadDashboard();
        },
      });
      return;
    }

    try {
      await apiRequest(`/api/urls/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ isFavourite: !item.isFavourite }),
      });
      void loadUrls();
      void loadDashboard();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Update failed.', 'error');
    }
  };

  const handleToggleArchive = async (item: UrlRecord) => {
    const nextStatus = item.status === 'archived' ? 'active' : 'archived';
    if (item.visibility === 'private' && !user?.mfaUnlocked) {
      setMfaActionTarget({
        title: nextStatus === 'archived' ? 'Archive private URL' : 'Restore private URL',
        description: 'Modifying a private URL requires authenticator verification.',
        actionLabel: 'Verify and update',
        run: async (codes) => {
          await apiRequest(`/api/urls/${item.id}`, {
            method: 'PATCH',
            body: JSON.stringify({ status: nextStatus, ...codes }),
          });
          notify(nextStatus === 'archived' ? 'URL archived.' : 'URL restored.', 'success');
          void loadUrls();
          void loadDashboard();
        },
      });
      return;
    }

    try {
      await apiRequest(`/api/urls/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      notify(nextStatus === 'archived' ? 'URL archived.' : 'URL restored.', 'success');
      void loadUrls();
      void loadDashboard();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Update failed.', 'error');
    }
  };

  const handleDeleteRequest = (item: UrlRecord) => {
    if (item.visibility === 'private' && !user?.mfaUnlocked) {
      setMfaActionTarget({
        title: 'Delete private URL',
        description: `Permanently delete "${item.title}"? Enter your authenticator code to confirm.`,
        actionLabel: 'Delete permanently',
        destructive: true,
        run: async (codes) => {
          await apiRequest(`/api/urls/${item.id}`, {
            method: 'DELETE',
            body: JSON.stringify(codes),
          });
          notify('Private URL deleted.', 'success');
          void loadUrls();
          void loadDashboard();
        },
      });
      return;
    }
    setDeleteTarget(item);
  };

  const confirmPublicDelete = async () => {
    if (!deleteTarget) return;
    try {
      await apiRequest(`/api/urls/${deleteTarget.id}`, { method: 'DELETE' });
      notify('URL deleted.', 'success');
      setDeleteTarget(null);
      void loadUrls();
      void loadDashboard();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Delete failed.', 'error');
    }
  };

  const handleExportCsv = async (scope: 'public' | 'private' | 'all') => {
    try {
      const csvText = await apiRequest<string>(`/api/urls/export/csv?visibility=${scope}`);
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `urlvault-${scope}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      notify(`Exported ${scope} URLs as CSV.`, 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Export failed.', 'error');
    }
  };

  const navItems = useMemo(() => {
    const items: Array<{ id: NavSection; label: string; icon: React.ComponentType<{ className?: string }>; show: boolean }> = [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, show: Boolean(user) },
      { id: 'public', label: 'Public URLs', icon: Globe, show: true },
      { id: 'private', label: 'Private Vault', icon: Lock, show: true },
      { id: 'favourites', label: 'Favourites', icon: Star, show: Boolean(user) },
      { id: 'categories', label: 'Categories', icon: FolderOpen, show: Boolean(user) },
      { id: 'recent', label: 'Recently Accessed', icon: Clock, show: Boolean(user) },
      { id: 'archived', label: 'Archived URLs', icon: Archive, show: Boolean(user) },
      { id: 'logs', label: 'Activity Logs', icon: ScrollText, show: Boolean(user) },
      { id: 'users', label: 'User Management', icon: Users, show: user?.role === 'super_admin' },
      { id: 'settings', label: 'Settings', icon: Settings, show: Boolean(user) },
    ];
    return items.filter((i) => i.show);
  }, [user]);

  const currentTitle =
    navItems.find((i) => i.id === section)?.label || (user ? 'Dashboard' : 'Public URLs');

  const canManageCurrent = Boolean(
    user && (section !== 'private' || user.mfaUnlocked)
  );

  const navigate = (next: NavSection) => {
    setSection(next);
    setMobileMenuOpen(false);
    setSelectedCategoryId('');
    setSelectedTag('');
    setSearchQuery('');
  };

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-950/50 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Collapsible Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:shrink-0 lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        } ${sidebarCollapsed ? 'lg:w-[72px]' : 'w-64'}`}
      >
        <div
          className={`h-16 flex items-center border-b border-slate-200 dark:border-slate-800 shrink-0 ${
            sidebarCollapsed ? 'lg:justify-center px-3' : 'justify-between px-3'
          }`}
        >
          <button
            type="button"
            onClick={() => navigate(user ? 'dashboard' : 'public')}
            aria-label={appName}
            className="flex items-center justify-center min-w-0 flex-1 text-left focus-visible:outline-offset-4 lg:justify-start"
          >
            {sidebarCollapsed ? (
              <span className="inline-flex items-center justify-center rounded-lg overflow-hidden w-11 h-11 bg-white dark:bg-white shrink-0">
                <img
                  src="/assets/aistudio/URLVault_Vault_and_Chain_Logo_48bcef14.png"
                  alt={appName}
                  className="h-10 w-auto max-w-none object-cover object-left"
                />
              </span>
            ) : (
              <span className="inline-flex items-center justify-start rounded-lg overflow-hidden dark:bg-white dark:px-2 dark:py-0.5 max-w-full">
                <img
                  src="/assets/aistudio/URLVault_Vault_and_Chain_Logo_48bcef14.png"
                  alt={appName}
                  className="h-14 w-auto max-w-[216px] object-contain"
                />
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={sidebarCollapsed ? item.label : undefined}
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-slate-100 text-blue-700 dark:bg-slate-800 dark:text-blue-400'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2 shrink-0">
          <button
            type="button"
            onClick={() => setSidebarCollapsed((p) => !p)}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden lg:flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-slate-500 hover:bg-slate-50 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100 transition-colors"
          >
            {sidebarCollapsed ? <PanelLeftOpen className="w-4 h-4 shrink-0" /> : <PanelLeftClose className="w-4 h-4 shrink-0" />}
            {!sidebarCollapsed && <span>Collapse sidebar</span>}
          </button>

          {user ? (
            <div className={`flex items-center gap-2.5 px-2 py-1.5 ${sidebarCollapsed ? 'justify-center' : ''}`}>
              {!sidebarCollapsed && (
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {user.fullName}
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    {user.role === 'super_admin' ? 'Super Admin' : 'Admin'}
                  </p>
                </div>
              )}
              <button
                type="button"
                onClick={() => void handleLogout()}
                title="Sign out"
                aria-label="Sign out"
                className="rounded-md p-1.5 text-slate-500 hover:text-red-600 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setAuthModalOpen(true)}
              className="w-full flex items-center justify-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
            >
              <LogIn className="w-3.5 h-3.5 shrink-0" />
              {!sidebarCollapsed && <span>Admin sign in</span>}
            </button>
          )}
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-16 sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/90 backdrop-blur px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden rounded-lg p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="hidden sm:inline text-slate-400 dark:text-slate-500">{appName}</span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700">/</span>
              <h1 className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {currentTitle}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {user?.mfaUnlocked && (
              <button
                type="button"
                onClick={() => void handleLockVault()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors whitespace-nowrap"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Lock Vault</span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {countdownText}
                </span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setDarkMode((p) => !p)}
              aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
              className="rounded-lg border border-slate-200 dark:border-slate-700 p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {user ? (
              <button
                type="button"
                onClick={() => {
                  setEditingUrl(null);
                  setUrlModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 px-3.5 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Add URL</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setAuthModalOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 px-3.5 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Sign in</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Content */}
        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto space-y-6">
          {/* Quiet Environment Setup Banner when secrets aren't configured or invalid */}
          {!sessionLoading && !configured && (
            <div className="rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/80 dark:bg-amber-950/30 px-5 py-4 text-xs text-amber-900 dark:text-amber-200 space-y-2">
              <p className="font-semibold">Environment configuration needs attention</p>
              {configIssues.length > 0 ? (
                <ul className="list-disc pl-5 space-y-1 text-amber-800 dark:text-amber-300 leading-relaxed">
                  {configIssues.map((issue) => (
                    <li key={issue}>{issue}</li>
                  ))}
                </ul>
              ) : (
                <p className="leading-relaxed text-amber-800 dark:text-amber-300">
                  Update the required environment variables in your host secrets panel (or <code className="font-mono">.env</code> locally) to enable live persistence and email OTP sign-in.
                </p>
              )}
              {missingEnvVars.length > 0 && (
                <p className="font-mono text-[11px] text-amber-900 dark:text-amber-200 pt-1">
                  Missing: {missingEnvVars.join(', ')}
                </p>
              )}
            </div>
          )}

          {/* Dashboard View (Authenticated Admin only) */}
          {section === 'dashboard' && user && (
            <div className="space-y-6">
              {/* Metrics Row — private count strictly omitted unless MFA is unlocked */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {user?.mfaUnlocked ? 'Total URLs' : 'Public Directory'}
                  </p>
                  <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {dashboard?.totalUrls ?? 0}
                  </p>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Public URLs</p>
                  <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {dashboard?.publicUrls ?? 0}
                  </p>
                </div>

                {user?.mfaUnlocked ? (
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
                    <p className="text-xs text-slate-500 dark:text-slate-400">Private Vault</p>
                    <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {dashboard?.privateUrls ?? 0}
                    </p>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => navigate('private')}
                    className="text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
                  >
                    <p className="text-xs text-slate-500 dark:text-slate-400">Private Vault</p>
                    <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-slate-100 inline-flex items-center gap-1.5">
                      <Lock className="w-3.5 h-3.5 text-slate-500" />
                      Locked · Verify MFA
                    </p>
                  </button>
                )}

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Favourites</p>
                  <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {dashboard?.favouriteUrls ?? 0}
                  </p>
                </div>
              </div>

              {/* Action Strip for Admins */}
              {user && (
                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => {
                      setEditingUrl(null);
                      setUrlModalOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 px-4 py-2 text-xs font-medium text-white transition-colors"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Quick Add URL
                  </button>
                  {allowCsvImport && (
                    <button
                      type="button"
                      onClick={() => setCsvImportOpen(true)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      Import CSV
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleExportCsv(user.mfaUnlocked ? 'all' : 'public')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export CSV
                  </button>
                </div>
              )}

              {/* Split Panels */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Recently Added */}
                <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Recently added
                    </h2>
                    <button
                      type="button"
                      onClick={() => navigate('public')}
                      className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      Browse all
                    </button>
                  </div>
                  {(dashboard?.recentlyAdded.length ?? 0) === 0 ? (
                    <div className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                      No URLs added yet.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {dashboard?.recentlyAdded.map((item) => (
                        <div
                          key={item.id}
                          className="px-5 py-3 flex items-center justify-between gap-3 hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                        >
                          <div className="min-w-0">
                            <button
                              type="button"
                              onClick={() => void handleOpenUrl(item)}
                              className="text-sm font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 truncate block"
                            >
                              {item.title}
                            </button>
                            <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              {extractHostname(item.destinationUrl)}
                              {item.categoryName ? ` · ${item.categoryName}` : ''}
                            </p>
                          </div>
                          <span className="text-[11px] font-mono tabular-nums text-slate-400 shrink-0">
                            {formatRelativeDate(item.createdAt)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                {/* Recently Accessed */}
                <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Recently accessed
                    </h2>
                    <button
                      type="button"
                      onClick={() => navigate('recent')}
                      className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      View history
                    </button>
                  </div>
                  {(dashboard?.recentlyAccessed.length ?? 0) === 0 ? (
                    <div className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                      Opened URLs will appear here.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {dashboard?.recentlyAccessed.map((item) => (
                        <div
                          key={item.id}
                          className="px-5 py-3 flex items-center justify-between gap-3 hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                        >
                          <div className="min-w-0">
                            <button
                              type="button"
                              onClick={() => void handleOpenUrl(item)}
                              className="text-sm font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 truncate block"
                            >
                              {item.title}
                            </button>
                            <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              {extractHostname(item.destinationUrl)} · {item.accessCount} opens
                            </p>
                          </div>
                          <span className="text-[11px] font-mono tabular-nums text-slate-400 shrink-0">
                            {formatRelativeDate(item.lastAccessedAt)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            </div>
          )}

          {/* Private Vault locked screen */}
          {section === 'private' && !user?.mfaUnlocked && (
            <VaultLockScreen
              user={user}
              onRequestLogin={() => setAuthModalOpen(true)}
              onUnlocked={(expiresAt, minutes, enrolledNow) => {
                setUser((prev) =>
                  prev
                    ? {
                        ...prev,
                        mfaEnrolled: enrolledNow ? true : prev.mfaEnrolled,
                        mfaUnlocked: true,
                        mfaExpiresAt: expiresAt,
                        mfaSessionMinutes: minutes,
                      }
                    : null
                );
                void loadDashboard();
                void loadTaxonomy();
              }}
            />
          )}

          {/* URL Directory Views */}
          {(section === 'public' ||
            (Boolean(user) && ['favourites', 'recent', 'archived'].includes(section)) ||
            (section === 'private' && user?.mfaUnlocked)) && (
            <div className="space-y-4">
              {user && (
                <div className="flex flex-wrap items-center justify-end gap-2">
                  {allowCsvImport && (
                    <button
                      type="button"
                      onClick={() => setCsvImportOpen(true)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      Import CSV
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      void handleExportCsv(section === 'private' ? 'private' : 'public')
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export CSV
                  </button>
                </div>
              )}

              <UrlDirectory
                items={urls}
                loading={urlsLoading}
                categories={
                  section === 'private'
                    ? categories.filter((c) => c.visibility === 'private')
                    : section === 'public'
                      ? categories.filter((c) => c.visibility === 'public')
                      : categories
                }
                tags={
                  section === 'private'
                    ? tags.filter((t) => t.visibility === 'private')
                    : section === 'public'
                      ? tags.filter((t) => t.visibility === 'public')
                      : tags
                }
                canManage={canManageCurrent}
                isPrivateScope={section === 'private'}
                searchQuery={searchQuery}
                selectedCategoryId={selectedCategoryId}
                selectedTag={selectedTag}
                sortBy={sortBy}
                onSearchChange={setSearchQuery}
                onCategoryChange={setSelectedCategoryId}
                onTagChange={setSelectedTag}
                onSortChange={setSortBy}
                onOpenUrl={(item) => void handleOpenUrl(item)}
                onCopyUrl={(item) => void handleCopyUrl(item)}
                onEdit={(item) => {
                  setEditingUrl(item);
                  setUrlModalOpen(true);
                }}
                onDelete={handleDeleteRequest}
                onToggleFavourite={(item) => void handleToggleFavourite(item)}
                onToggleArchive={(item) => void handleToggleArchive(item)}
                onAddNew={() => {
                  setEditingUrl(null);
                  setUrlModalOpen(true);
                }}
                searchInputRef={searchInputRef}
                emptyTitle={
                  section === 'private'
                    ? 'Private Vault is empty'
                    : section === 'archived'
                      ? 'No archived URLs'
                      : section === 'favourites'
                        ? 'No favourite URLs yet'
                        : 'No URLs found'
                }
              />
            </div>
          )}

          {/* Categories View (Authenticated Admin only) */}
          {section === 'categories' && user && (
            <CategoriesPanel
              categories={categories}
              user={user}
              onChanged={() => {
                void loadTaxonomy();
                void loadDashboard();
              }}
              onSelectCategory={(cat) => {
                setSection(cat.visibility === 'private' ? 'private' : 'public');
                setSelectedCategoryId(cat.id);
              }}
            />
          )}

          {/* Audit Logs */}
          {section === 'logs' && user && <AuditLogsPanel user={user} />}

          {/* User Management */}
          {section === 'users' && user?.role === 'super_admin' && (
            <UsersPanel currentUser={user} />
          )}

          {/* Settings */}
          {section === 'settings' && user && (
            <SettingsPanel
              user={user}
              onSettingsSaved={(s) => {
                setAppName(s.appName);
                setAllowCsvImport(s.allowCsvImport);
                setLoginMethod(s.loginMethod);
                setUser((prev) =>
                  prev ? { ...prev, mfaSessionMinutes: s.mfaSessionMinutes } : null
                );
              }}
            />
          )}
        </main>
      </div>

      {/* Modals */}
      <AuthModal
        open={authModalOpen}
        configured={configured}
        appName={appName}
        loginMethod={loginMethod}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={(authedUser) => {
          setUser(authedUser);
          setSection((prev) => (prev === 'private' ? 'private' : 'dashboard'));
          notify(`Signed in as ${authedUser.email}.`, 'success');
        }}
      />

      <UrlFormModal
        open={urlModalOpen}
        onClose={() => {
          setUrlModalOpen(false);
          setEditingUrl(null);
        }}
        editingUrl={editingUrl}
        defaultVisibility={section === 'private' && user?.mfaUnlocked ? 'private' : 'public'}
        categories={categories}
        mfaUnlocked={Boolean(user?.mfaUnlocked)}
        onSaved={() => {
          notify(editingUrl ? 'URL updated.' : 'URL saved.', 'success');
          void loadUrls();
          void loadDashboard();
          void loadTaxonomy();
        }}
      />

      <CsvImportModal
        open={csvImportOpen}
        onClose={() => setCsvImportOpen(false)}
        mfaUnlocked={Boolean(user?.mfaUnlocked)}
        onImported={({ imported }) => {
          notify(`Imported ${imported} URLs.`, 'success');
          void loadUrls();
          void loadDashboard();
          void loadTaxonomy();
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmPublicDelete}
        destructive
        title="Delete URL?"
        message={`Are you sure you want to permanently delete "${deleteTarget?.title || ''}"?`}
        confirmLabel="Delete URL"
      />

      <MfaStepUpModal
        open={Boolean(mfaActionTarget)}
        onClose={() => setMfaActionTarget(null)}
        title={mfaActionTarget?.title || 'Verify identity'}
        description={mfaActionTarget?.description || ''}
        actionLabel={mfaActionTarget?.actionLabel}
        destructive={mfaActionTarget?.destructive}
        onSubmit={async (codes) => {
          if (mfaActionTarget) await mfaActionTarget.run(codes);
        }}
      />
    </div>
  );
}
