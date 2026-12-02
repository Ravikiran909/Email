import React, { useState } from 'react';
import { User } from 'firebase/auth';
import {
  Shield,
  Menu,
  X,
  BarChart3,
  Mail,
  Link2,
  QrCode,
  Clock,
  LogIn,
  LogOut,
  Layers,
  TrendingUp,
  Bot,
  FileWarning,
  Settings,
  Sun,
  Moon,
  ShieldAlert,
  MessageSquare,
} from 'lucide-react';

export type ActiveTab =
  | 'dashboard'
  | 'detector'
  | 'sms'
  | 'url'
  | 'qr'
  | 'bulk'
  | 'emergency_alerts'
  | 'history'
  | 'analytics'
  | 'assistant'
  | 'reports'
  | 'settings';

interface NavbarProps {
  activeTab: ActiveTab;
  setActiveTab: (tab: ActiveTab) => void;
  user: User | null;
  authLoading: boolean;
  isSigningIn?: boolean;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onSignIn: () => void;
  onSignOut: () => void;
  pendingReportCount?: number;
}

interface NavGroup {
  label: string;
  items: Array<{
    id: ActiveTab;
    label: string;
    icon: React.ReactNode;
    badge?: number;
  }>;
}

export const TAB_TITLES: Record<ActiveTab, { title: string; subtitle: string }> = {
  dashboard: {
    title: 'Security Operations Dashboard',
    subtitle: 'Real-time threat metrics, daily scan volume, and active risk alerts',
  },
  detector: {
    title: 'Email Threat Analyzer',
    subtitle: 'Multi-category email classifier, impersonation guard, attachments, and embedded URL extraction',
  },
  sms: {
    title: 'SMS & Messenger Spam Detector',
    subtitle: 'Interactive messenger box to screen incoming SMS texts for smishing, OTP theft, and scam links',
  },
  url: {
    title: 'Malicious URL Scanner',
    subtitle: 'Domain reputation, typosquatting, homograph checks, and live threat intelligence',
  },
  qr: {
    title: 'QR Code Inspector',
    subtitle: 'Decode QR payloads locally and screen embedded destinations before opening',
  },
  bulk: {
    title: 'Bulk Email & URL Scanner',
    subtitle: 'Batch upload CSV, TXT, or EML files with live filtering and CSV export',
  },
  emergency_alerts: {
    title: 'Emergency Contact & Email Alerts',
    subtitle: 'Mobile call/SMS screening, verified trusted contacts, privacy consent, and alert history',
  },
  history: {
    title: 'Scan History Archive',
    subtitle: 'Search, filter, inspect Explainable AI breakdowns, and export saved records',
  },
  analytics: {
    title: 'Threat Analytics',
    subtitle: 'Trend charts, detection rates, top patterns, and distribution metrics from saved scans',
  },
  assistant: {
    title: 'CyberShield AI Assistant',
    subtitle: 'Interactive security guidance grounded in your scan results and threat signals',
  },
  reports: {
    title: 'Reports & Threat Moderation',
    subtitle: 'Generate executive PDF reports, submit suspicious threats, and review reported items',
  },
  settings: {
    title: 'Platform Settings',
    subtitle: 'Appearance theme, sensitivity defaults, daily email digests, and feed configuration status',
  },
};

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  setActiveTab,
  user,
  authLoading,
  isSigningIn = false,
  theme,
  onToggleTheme,
  onSignIn,
  onSignOut,
  pendingReportCount = 0,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleNavClick = (tab: ActiveTab) => {
    setActiveTab(tab);
    setMobileMenuOpen(false);
  };

  const userInitial =
    user?.displayName?.[0]?.toUpperCase() ||
    user?.email?.[0]?.toUpperCase() ||
    'U';

  const navGroups: NavGroup[] = [
    {
      label: 'Overview',
      items: [
        { id: 'dashboard', label: 'Dashboard', icon: <BarChart3 className="w-4 h-4 shrink-0" /> },
        { id: 'analytics', label: 'Threat Analytics', icon: <TrendingUp className="w-4 h-4 shrink-0" /> },
      ],
    },
    {
      label: 'Threat Scanners',
      items: [
        { id: 'detector', label: 'Scan Email', icon: <Mail className="w-4 h-4 shrink-0" /> },
        { id: 'sms', label: 'SMS Messenger', icon: <MessageSquare className="w-4 h-4 shrink-0" /> },
        { id: 'url', label: 'Scan URL', icon: <Link2 className="w-4 h-4 shrink-0" /> },
        { id: 'qr', label: 'QR Scanner', icon: <QrCode className="w-4 h-4 shrink-0" /> },
        { id: 'bulk', label: 'Bulk Scan', icon: <Layers className="w-4 h-4 shrink-0" /> },
      ],
    },
    {
      label: 'Workspace',
      items: [
        { id: 'emergency_alerts', label: 'Emergency Alerts', icon: <ShieldAlert className="w-4 h-4 shrink-0" /> },
        { id: 'history', label: 'Scan History', icon: <Clock className="w-4 h-4 shrink-0" /> },
        { id: 'assistant', label: 'CyberShield AI', icon: <Bot className="w-4 h-4 shrink-0" /> },
        {
          id: 'reports',
          label: 'Reports & Feed',
          icon: <FileWarning className="w-4 h-4 shrink-0" />,
          badge: pendingReportCount > 0 ? pendingReportCount : undefined,
        },
        { id: 'settings', label: 'Settings', icon: <Settings className="w-4 h-4 shrink-0" /> },
      ],
    },
  ];

  // Unauthenticated top bar follows clean 3-zone header
  if (!user) {
    return (
      <header className="sticky top-0 z-30 bg-white/95 dark:bg-slate-900/95 backdrop-blur-md border-b border-slate-200 dark:border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 shrink-0">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-blue-600 to-indigo-600 flex items-center justify-center text-white shadow-sm">
              <Shield className="w-5 h-5" />
            </div>
            <span className="text-base font-bold text-slate-900 dark:text-white tracking-tight whitespace-nowrap">
              Email Spam Detection
            </span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onToggleTheme}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors cursor-pointer"
              title={theme === 'dark' ? 'Switch to Light theme' : 'Switch to Dark theme'}
              aria-label={theme === 'dark' ? 'Switch to Light theme' : 'Switch to Dark theme'}
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {authLoading ? (
              <div className="h-9 w-28 rounded-lg bg-slate-100 dark:bg-slate-800 animate-pulse" />
            ) : (
              <button
                type="button"
                onClick={onSignIn}
                disabled={isSigningIn}
                className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white transition-colors text-xs font-semibold shadow-xs whitespace-nowrap cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed"
              >
                {isSigningIn ? (
                  <>
                    <div className="w-3.5 h-3.5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    <span>Signing In...</span>
                  </>
                ) : (
                  <>
                    <LogIn className="w-3.5 h-3.5" />
                    <span>Sign In with Google</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>
      </header>
    );
  }

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      {/* Brand Zone */}
      <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
        <button
          type="button"
          onClick={() => handleNavClick('dashboard')}
          className="flex items-center gap-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 rounded-md cursor-pointer min-w-0"
        >
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-600 to-indigo-600 flex items-center justify-center text-white shrink-0">
            <Shield className="w-4 h-4" />
          </div>
          <span className="text-sm font-bold text-slate-900 dark:text-white tracking-tight truncate">
            CyberShield Guard
          </span>
        </button>

        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-1.5 rounded-lg text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Navigation Links */}
      <nav aria-label="Primary sidebar navigation" className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {navGroups.map((group) => (
          <div key={group.label} className="space-y-1">
            <div className="px-3 pb-1 text-[11px] font-semibold text-slate-400 dark:text-slate-500">
              {group.label}
            </div>
            {group.items.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavClick(item.id)}
                  className={`w-full flex items-center justify-between gap-2.5 px-3 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                    isActive
                      ? 'bg-indigo-50 dark:bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 font-semibold'
                      : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-slate-800/80'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <span className={isActive ? 'text-indigo-600 dark:text-indigo-400' : 'text-slate-400 dark:text-slate-500'}>
                      {item.icon}
                    </span>
                    <span className="truncate">{item.label}</span>
                  </span>
                  {item.badge !== undefined && (
                    <span className="font-mono tabular-nums text-[11px] font-semibold text-amber-700 dark:text-amber-300">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {/* Bottom Theme & Account Footer */}
      <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5 shrink-0">
        <button
          type="button"
          onClick={onToggleTheme}
          className="w-full flex items-center justify-between px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors cursor-pointer"
        >
          <span className="flex items-center gap-2">
            {theme === 'dark' ? (
              <Moon className="w-3.5 h-3.5 text-indigo-400" />
            ) : (
              <Sun className="w-3.5 h-3.5 text-amber-500" />
            )}
            <span>{theme === 'dark' ? 'Dark Cybersecurity' : 'Light Workspace'}</span>
          </span>
          <span className="text-[11px] text-slate-400 dark:text-slate-400 font-mono">Switch</span>
        </button>

        <div className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
          <div className="flex items-center gap-2 min-w-0">
            {user.photoURL ? (
              <img
                src={user.photoURL}
                alt={user.displayName || 'User avatar'}
                className="w-7 h-7 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                referrerPolicy="no-referrer"
              />
            ) : (
              <div className="w-7 h-7 rounded-full bg-indigo-600 text-white text-xs font-bold flex items-center justify-center shrink-0">
                {userInitial}
              </div>
            )}
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                {user.displayName || 'Analyst'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {user.email}
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onSignOut}
            className="p-1.5 rounded-md text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition-colors shrink-0 cursor-pointer"
            title="Sign out"
            aria-label="Sign out"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Persistent Sidebar */}
      <aside className="hidden lg:block lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Top Bar (<=15% height) */}
      <header className="lg:hidden sticky top-0 z-30 bg-white/95 dark:bg-slate-900/95 backdrop-blur-md border-b border-slate-200 dark:border-slate-800 px-4 h-14 flex items-center justify-between gap-3">
        <button
          type="button"
          onClick={() => handleNavClick('dashboard')}
          className="flex items-center gap-2 text-left min-w-0 cursor-pointer"
        >
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-600 to-indigo-600 flex items-center justify-center text-white shrink-0">
            <Shield className="w-4 h-4" />
          </div>
          <span className="text-sm font-bold text-slate-900 dark:text-white truncate">
            {TAB_TITLES[activeTab].title}
          </span>
        </button>

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={onToggleTheme}
            className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            aria-label="Open navigation menu"
          >
            <Menu className="w-5 h-5" />
          </button>
        </div>
      </header>

      {/* Mobile Slide-Over Drawer */}
      {mobileMenuOpen && (
        <div
          className="lg:hidden fixed inset-0 z-50 flex"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation drawer"
        >
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative w-72 max-w-[85vw] h-full z-10 shadow-2xl">
            {sidebarContent}
          </div>
        </div>
      )}
    </>
  );
};
