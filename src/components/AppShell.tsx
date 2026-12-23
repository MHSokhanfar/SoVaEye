import { useEffect, useMemo, useRef, useState, type ComponentType, type ReactNode } from 'react';
import {
  Activity,
  AlertTriangle,
  Blocks,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  FileBarChart2,
  FlaskConical,
  Globe,
  HelpCircle,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Plug,
  ScrollText,
  Server,
  Settings,
  SlidersHorizontal,
  Sun,
  UserCheck,
  UserCog,
  X,
} from 'lucide-react';
import { SoVaEyeLogo } from './ui';
import type { NavTab } from '../types/sovaeye';
import { useTheme } from '../context/ThemeContext';
import { useAuth } from '../context/OperatorAuthContext';
import { ProfileModal } from './auth/ProfileModal';
import { HelpDocsModal } from './HelpDocsModal';

export type CanonicalWorkspaceId =
  | 'overview'
  | 'assessments'
  | 'web_api'
  | 'enterprise_modules'
  | 'infrastructure'
  | 'simulation'
  | 'findings'
  | 'reports'
  | 'audit'
  | 'integrations'
  | 'administration'
  | 'settings';

export interface NavItemDef {
  id: CanonicalWorkspaceId;
  label: string;
  icon: ComponentType<{ className?: string }>;
  group: 'Operations' | 'Security Catalogs' | 'Governance';
  requiredAnyPermissions: readonly string[];
}

export const SIDEBAR_NAV_ITEMS: readonly NavItemDef[] = [
  {
    id: 'overview',
    label: 'Overview',
    icon: LayoutDashboard,
    group: 'Operations',
    requiredAnyPermissions: [],
  },
  {
    id: 'assessments',
    label: 'Security Assessments',
    icon: Activity,
    group: 'Operations',
    requiredAnyPermissions: ['assessments.view'],
  },
  {
    id: 'findings',
    label: 'Findings',
    icon: AlertTriangle,
    group: 'Operations',
    requiredAnyPermissions: ['findings.view'],
  },
  {
    id: 'reports',
    label: 'Reports',
    icon: FileBarChart2,
    group: 'Operations',
    requiredAnyPermissions: ['reports.view'],
  },
  {
    id: 'web_api',
    label: 'Web & API Security',
    icon: Globe,
    group: 'Security Catalogs',
    requiredAnyPermissions: ['modules.view'],
  },
  {
    id: 'enterprise_modules',
    label: 'Enterprise Modules',
    icon: Blocks,
    group: 'Security Catalogs',
    requiredAnyPermissions: ['modules.view', 'infrastructure.view'],
  },
  {
    id: 'infrastructure',
    label: 'Infrastructure',
    icon: Server,
    group: 'Security Catalogs',
    requiredAnyPermissions: ['infrastructure.view'],
  },
  {
    id: 'simulation',
    label: 'Simulation Lab',
    icon: FlaskConical,
    group: 'Security Catalogs',
    requiredAnyPermissions: ['simulation.view'],
  },
  {
    id: 'audit',
    label: 'Audit Trail',
    icon: ScrollText,
    group: 'Governance',
    requiredAnyPermissions: ['audit.view'],
  },
  {
    id: 'integrations',
    label: 'Integrations',
    icon: Plug,
    group: 'Governance',
    requiredAnyPermissions: [
      'integrations.view',
      'splunk.manage',
      'splunk.cim_profile.manage',
      'splunk_es.view',
      'deliveries.view',
      'system.operations.manage',
    ],
  },
  {
    id: 'administration',
    label: 'Administration',
    icon: SlidersHorizontal,
    group: 'Governance',
    requiredAnyPermissions: [
      'users.view',
      'roles.view',
      'users.sessions.manage',
      'ai_providers.view',
      'settings.view',
      'settings.manage',
      'system.operations.view',
      'backups.view',
      'audit.view',
      'compliance.view',
      'risk_acceptance.request',
      'risk_acceptance.approve',
    ],
  },
  {
    id: 'settings',
    label: 'Settings',
    icon: Settings,
    group: 'Governance',
    requiredAnyPermissions: ['settings.view', 'settings.manage'],
  },
];

const NAV_GROUPS: readonly NavItemDef['group'][] = [
  'Operations',
  'Security Catalogs',
  'Governance',
];

const SIDEBAR_COLLAPSE_KEY = 'sovaeye_sidebar_collapsed_v1';

interface AppShellProps {
  activeWorkspace: CanonicalWorkspaceId;
  onSelectWorkspace: (tab: NavTab) => void;
  children: ReactNode;
}

export function AppShell({
  activeWorkspace,
  onSelectWorkspace,
  children,
}: AppShellProps) {
  const { theme, toggleTheme } = useTheme();
  const { user, hasAnyPermission, openProfileModal, signOut } = useAuth();
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SIDEBAR_COLLAPSE_KEY) === '1';
    } catch {
      return false;
    }
  });
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [helpOpen, setHelpOpen] = useState<boolean>(false);
  const [userMenuOpen, setUserMenuOpen] = useState<boolean>(false);
  const userMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_COLLAPSE_KEY, collapsed ? '1' : '0');
    } catch {
      // Ignore storage errors
    }
  }, [collapsed]);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  useEffect(() => {
    if (!userMenuOpen) return;
    const onClickOutside = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setUserMenuOpen(false);
    };
    window.addEventListener('mousedown', onClickOutside);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onClickOutside);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [userMenuOpen]);

  const visibleNavItems = useMemo(
    () => SIDEBAR_NAV_ITEMS.filter((item) => hasAnyPermission(item.requiredAnyPermissions)),
    [hasAnyPermission]
  );

  const activeDef =
    SIDEBAR_NAV_ITEMS.find((item) => item.id === activeWorkspace) ?? SIDEBAR_NAV_ITEMS[0];

  const primaryRoleName = user?.roles[0]?.name ?? 'Authenticated User';

  const handleNavClick = (id: CanonicalWorkspaceId) => {
    onSelectWorkspace(id);
    setMobileMenuOpen(false);
  };

  const renderSidebarNav = (isCollapsed: boolean) => (
    <nav aria-label="Primary workspace navigation" className="flex-1 overflow-y-auto px-2.5 py-3">
      {NAV_GROUPS.map((groupName) => {
        const items = visibleNavItems.filter((item) => item.group === groupName);
        if (items.length === 0) return null;
        return (
          <div key={groupName} className="mb-4 last:mb-0">
            {!isCollapsed && (
              <div className="mb-1.5 px-2.5 text-[11px] font-semibold tracking-wide text-slate-500 dark:text-slate-500">
                {groupName}
              </div>
            )}
            <ul className="space-y-0.5">
              {items.map((item) => {
                const Icon = item.icon;
                const isActive = item.id === activeWorkspace;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => handleNavClick(item.id)}
                      aria-current={isActive ? 'page' : undefined}
                      title={isCollapsed ? item.label : undefined}
                      data-testid={`nav-${item.id}`}
                      className={`group flex min-h-[38px] w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm font-medium transition-colors ${
                        isCollapsed ? 'justify-center px-0' : ''
                      } ${
                        isActive
                          ? 'bg-blue-600/10 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                          : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          isActive
                            ? 'text-blue-600 dark:text-blue-400'
                            : 'text-slate-400 group-hover:text-slate-700 dark:text-slate-500 dark:group-hover:text-slate-200'
                        }`}
                        aria-hidden="true"
                      />
                      {!isCollapsed && <span className="truncate">{item.label}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-[#0B1120] dark:text-slate-100">
      {/* Desktop Collapsible Sidebar */}
      <aside
        aria-label="SoVaEye Sidebar"
        className={`hidden shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-[#0D1424] lg:sticky lg:top-0 lg:flex lg:h-screen ${
          collapsed ? 'w-[68px]' : 'w-[252px]'
        } transition-[width] duration-150`}
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-200 px-3.5 dark:border-slate-800">
          <button
            type="button"
            onClick={() => handleNavClick('overview')}
            aria-label="SoVaEye Home"
            className={`flex min-w-0 items-center text-slate-900 dark:text-slate-50 ${
              collapsed ? 'mx-auto' : ''
            }`}
          >
            <SoVaEyeLogo variant={collapsed ? 'mark' : 'lockup'} size="sm" />
          </button>
          {!collapsed && (
            <button
              type="button"
              onClick={() => setCollapsed(true)}
              aria-label="Collapse sidebar"
              data-testid="sidebar-collapse-btn"
              className="rounded-md p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              <ChevronLeft className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </div>

        {renderSidebarNav(collapsed)}

        <div className="border-t border-slate-200 p-2.5 dark:border-slate-800">
          {collapsed ? (
            <button
              type="button"
              onClick={() => setCollapsed(false)}
              aria-label="Expand sidebar"
              data-testid="sidebar-expand-btn"
              className="flex min-h-[36px] w-full items-center justify-center rounded-md text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              <ChevronRight className="h-4 w-4" aria-hidden="true" />
            </button>
          ) : (
            <div className="px-2 py-1 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
              <div className="font-medium text-slate-700 dark:text-slate-300">
                Enterprise Pilot-Ready
              </div>
              <div>Single-Node · Vendor verified: 0/11</div>
            </div>
          )}
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation menu"
        >
          <div
            className="fixed inset-0 bg-slate-950/70 backdrop-blur-[1px]"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex h-full w-72 max-w-[85vw] flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-[#0D1424]">
            <div className="flex h-14 items-center justify-between border-b border-slate-200 px-4 dark:border-slate-800">
              <SoVaEyeLogo variant="lockup" size="sm" />
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="flex h-10 w-10 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            {renderSidebarNav(false)}
            <div className="border-t border-slate-200 px-4 py-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              Enterprise Pilot-Ready · Single-Node
            </div>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Application Bar */}
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white/95 px-4 backdrop-blur-sm dark:border-slate-800 dark:bg-[#0D1424]/95 lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              data-testid="mobile-nav-open-btn"
              className="flex h-10 w-10 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white lg:hidden"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>

            <div className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden text-slate-400 dark:text-slate-500 sm:inline">
                {activeDef.group}
              </span>
              <span
                aria-hidden="true"
                className="hidden text-slate-300 dark:text-slate-700 sm:inline"
              >
                /
              </span>
              <span
                data-testid="topbar-workspace-title"
                className="truncate font-semibold text-slate-900 dark:text-slate-100"
              >
                {activeDef.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Enterprise User Menu */}
            {user && (
              <div ref={userMenuRef} className="relative">
                <button
                  type="button"
                  onClick={() => setUserMenuOpen((prev) => !prev)}
                  aria-haspopup="menu"
                  aria-expanded={userMenuOpen}
                  data-testid="topbar-user-menu-btn"
                  className="inline-flex min-h-[36px] items-center gap-1.5 whitespace-nowrap rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-xs font-medium text-emerald-900 transition-colors hover:bg-emerald-100 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-200 dark:hover:bg-emerald-950/50 sm:gap-2 sm:px-3"
                >
                  <UserCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="hidden max-w-[140px] truncate sm:inline">
                    {user.displayName}
                  </span>
                  <span className="hidden rounded bg-emerald-600/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-800 dark:bg-emerald-400/15 dark:text-emerald-300 md:inline">
                    {primaryRoleName}
                  </span>
                  <ChevronDown className="h-3.5 w-3.5 opacity-70" aria-hidden="true" />
                </button>

                {userMenuOpen && (
                  <div
                    role="menu"
                    data-testid="topbar-user-menu-dropdown"
                    className="absolute right-0 z-40 mt-1.5 w-60 rounded-lg border border-slate-200 bg-white py-1.5 shadow-xl dark:border-slate-700 dark:bg-[#161F30]"
                  >
                    <div className="border-b border-slate-200 px-3.5 py-2.5 text-xs dark:border-slate-700">
                      <div className="truncate font-semibold text-slate-900 dark:text-slate-100">
                        {user.displayName}
                      </div>
                      <div className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        @{user.username}
                      </div>
                      <div className="mt-1 text-[11px] font-medium text-blue-700 dark:text-blue-400">
                        {user.roles.map((r) => r.name).join(', ')}
                      </div>
                    </div>

                    <button
                      type="button"
                      role="menuitem"
                      data-testid="user-menu-profile-btn"
                      onClick={() => {
                        setUserMenuOpen(false);
                        openProfileModal();
                      }}
                      className="flex w-full items-center gap-2 px-3.5 py-2 text-left text-xs font-medium text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      <UserCog className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Profile &amp; Security Settings</span>
                    </button>

                    <button
                      type="button"
                      role="menuitem"
                      data-testid="user-menu-signout-btn"
                      onClick={() => {
                        setUserMenuOpen(false);
                        void signOut();
                      }}
                      className="flex w-full items-center gap-2 px-3.5 py-2 text-left text-xs font-medium text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-950/40"
                    >
                      <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Sign Out</span>
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Theme Switcher */}
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              data-testid="theme-toggle-btn"
              className="flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
            >
              {theme === 'dark' ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            {/* Help & Documentation */}
            <button
              type="button"
              onClick={() => setHelpOpen(true)}
              aria-label="Open documentation and platform guardrails"
              data-testid="topbar-help-btn"
              className="flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
            >
              <HelpCircle className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </header>

        {/* Main Content Canvas */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>

      <ProfileModal />
      <HelpDocsModal
        open={helpOpen}
        onClose={() => setHelpOpen(false)}
        onNavigate={onSelectWorkspace}
      />
    </div>
  );
}
