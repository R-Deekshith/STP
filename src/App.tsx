import React, { useEffect, useState } from 'react';
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  Cloud,
  FileBarChart2,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api, setAuthToken } from './client/api';
import { AuthScreen } from './client/pages/AuthScreen';
import { ActivityLogsPage } from './client/pages/ActivityLogsPage';
import { FindingsPage } from './client/pages/FindingsPage';
import { IntegrationsPage } from './client/pages/IntegrationsPage';
import { OverviewPage, type NavSection } from './client/pages/OverviewPage';
import { ProjectsPage } from './client/pages/ProjectsPage';
import { ReportsPage } from './client/pages/ReportsPage';
import { ScannerCenterPage } from './client/pages/ScannerCenterPage';
import { ScansPage } from './client/pages/ScansPage';
import { SettingsPage } from './client/pages/SettingsPage';
import type { ActivityLogDTO, SeverityLevel, UserDTO, WorkspaceDTO } from './shared/types';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'projects', label: 'Projects', icon: FolderKanban },
  { id: 'scans', label: 'Scans / Assessments', icon: ScanSearch },
  { id: 'scanners', label: 'Scanner Center', icon: Radar },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'integrations', label: 'Integrations', icon: Cloud },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'activity', label: 'Activity Logs', icon: Activity },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [user, setUser] = useState<UserDTO | null>(null);
  const [workspace, setWorkspace] = useState<WorkspaceDTO | null>(null);

  const [section, setSection] = useState<NavSection>('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileDrawerOpen, setMobileDrawerOpen] = useState(false);

  // Cross-module context
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [findingsFilter, setFindingsFilter] = useState<{
    severity?: SeverityLevel;
    status?: string;
    assessmentId?: string;
  }>({});
  const [reportSelectedFindings, setReportSelectedFindings] = useState<string[] | undefined>(undefined);
  const [overviewKey, setOverviewKey] = useState(0);

  // Header menus
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [recentEvents, setRecentEvents] = useState<ActivityLogDTO[]>([]);

  useEffect(() => {
    if (!user) return;
    api
      .listActivity({ limit: 5 })
      .then((res) => setRecentEvents(res.items))
      .catch(() => {});
  }, [user, section, overviewKey]);

  const handleAuthenticated = (token: string, authedUser: UserDTO, authedWorkspace: WorkspaceDTO) => {
    setAuthToken(token);
    setUser(authedUser);
    setWorkspace(authedWorkspace);
    setSection('overview');
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setAuthToken(null);
    setUser(null);
    setWorkspace(null);
    setProfileOpen(false);
    setNotifOpen(false);
  };

  const handleTriggerDemoLoad = async () => {
    try {
      await api.loadDemoData();
      setOverviewKey((k) => k + 1);
    } catch {
      setSection('settings');
    }
  };

  if (!user || !workspace) {
    return <AuthScreen onAuthenticated={handleAuthenticated} />;
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === section) || NAV_ITEMS[0];

  const navigateTo = (next: NavSection) => {
    setSection(next);
    setMobileDrawerOpen(false);
    if (next !== 'reports') setReportSelectedFindings(undefined);
    if (next !== 'findings') setFindingsFilter({});
  };

  const renderSidebarContent = (isMobile = false) => (
    <div className="flex flex-col h-full bg-[#0B111E] border-r border-slate-800/90">
      <div className="h-14 px-4 flex items-center justify-between border-b border-slate-800/90">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 rounded bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
            <Shield className="w-4 h-4" />
          </div>
          {(!sidebarCollapsed || isMobile) && (
            <span className="font-bold text-sm tracking-tight text-white whitespace-nowrap truncate">STP Platform</span>
          )}
        </div>
        {isMobile ? (
          <button
            type="button"
            onClick={() => setMobileDrawerOpen(false)}
            aria-label="Close navigation menu"
            className="p-1 text-slate-400 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="p-1 text-slate-400 hover:text-white hidden lg:block"
          >
            {sidebarCollapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        )}
      </div>

      <nav className="flex-1 p-2.5 space-y-1 overflow-y-auto" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                if (item.id === 'projects') setSelectedProjectId(null);
                navigateTo(item.id);
              }}
              title={sidebarCollapsed && !isMobile ? item.label : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              {(!sidebarCollapsed || isMobile) && <span className="truncate">{item.label}</span>}
            </button>
          );
        })}
      </nav>

      {(!sidebarCollapsed || isMobile) && (
        <div className="p-3 border-t border-slate-800/90 text-xs text-slate-400">
          <div className="font-medium text-slate-200 truncate">{workspace.name}</div>
          <div className="mt-0.5 text-slate-500">
            {workspace.isGuest ? 'Guest Workspace' : 'Private Workspace'} · {workspace.role}
          </div>
        </div>
      )}
    </div>
  );

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 flex">
      {/* Desktop Persistent Sidebar */}
      <aside
        className={`hidden lg:block shrink-0 transition-all duration-200 ${
          sidebarCollapsed ? 'w-16' : 'w-60'
        }`}
      >
        <div className="sticky top-0 h-screen">{renderSidebarContent(false)}</div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileDrawerOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full">{renderSidebarContent(true)}</div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileDrawerOpen(false)} />
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 border-b border-slate-800/90 bg-[#0B111E] px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileDrawerOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 rounded border border-slate-800 text-slate-300"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <span className="truncate">{workspace.name}</span>
                <span aria-hidden="true">/</span>
                <span className="text-slate-200 font-medium truncate">{currentNav.label}</span>
              </div>
              <h1 className="text-sm font-semibold text-white truncate">{currentNav.label}</h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {/* Notifications Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setProfileOpen(false);
                }}
                aria-label="Recent notifications"
                className="p-2 rounded-md border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800/60"
              >
                <Bell className="w-4 h-4" />
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-lg border border-slate-700 bg-[#0F1623] p-4 shadow-xl z-40">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-semibold text-white">Recent Workspace Events</span>
                    <button
                      type="button"
                      onClick={() => {
                        setNotifOpen(false);
                        navigateTo('activity');
                      }}
                      className="text-xs text-cyan-400 hover:text-cyan-300"
                    >
                      View All
                    </button>
                  </div>
                  {recentEvents.length === 0 ? (
                    <p className="text-xs text-slate-400 py-2">No recent events recorded.</p>
                  ) : (
                    <div className="divide-y divide-slate-800 text-xs">
                      {recentEvents.map((ev) => (
                        <div key={ev.id} className="py-2">
                          <div className="text-slate-200 font-medium">{ev.action}</div>
                          <div className="text-slate-400 font-mono">
                            {ev.resourceType} · {ev.createdAt.slice(11, 19)}Z
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* User Profile Menu */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileOpen((v) => !v);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-2 px-3 py-1.5 rounded-md border border-slate-800 bg-[#090D16] text-xs text-slate-200 hover:border-slate-700 whitespace-nowrap"
              >
                <span className="w-5 h-5 rounded bg-cyan-500/20 text-cyan-300 font-semibold flex items-center justify-center">
                  {user.name.slice(0, 1).toUpperCase()}
                </span>
                <span className="hidden sm:inline max-w-[140px] truncate">{user.name}</span>
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-60 rounded-lg border border-slate-700 bg-[#0F1623] p-3 shadow-xl z-40 space-y-2 text-xs">
                  <div className="pb-2 border-b border-slate-800">
                    <div className="font-semibold text-white truncate">{user.name}</div>
                    <div className="text-slate-400 truncate">{user.email}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      navigateTo('settings');
                    }}
                    className="w-full text-left px-2.5 py-1.5 rounded text-slate-200 hover:bg-slate-800"
                  >
                    Profile & Workspace Settings
                  </button>
                  <button
                    type="button"
                    onClick={handleLogout}
                    className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded text-rose-300 hover:bg-rose-500/10"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    <span>Sign Out</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          {section === 'overview' && (
            <OverviewPage
              key={overviewKey}
              onNavigate={navigateTo}
              onFilterFindings={(f) => setFindingsFilter(f)}
              onSelectProject={(pid) => setSelectedProjectId(pid)}
              onTriggerDemoLoad={handleTriggerDemoLoad}
            />
          )}

          {section === 'projects' && (
            <ProjectsPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onStartScanForProject={(pid) => {
                setSelectedProjectId(pid);
                navigateTo('scans');
              }}
            />
          )}

          {section === 'scans' && (
            <ScansPage
              preselectedProjectId={selectedProjectId}
              onViewFindingsForAssessment={(asmtId) => {
                setFindingsFilter({ assessmentId: asmtId });
                setSection('findings');
              }}
            />
          )}

          {section === 'scanners' && <ScannerCenterPage onRunAssessment={() => navigateTo('scans')} />}

          {section === 'findings' && (
            <FindingsPage
              initialFilter={findingsFilter}
              onGenerateReportFromSelected={(ids) => {
                setReportSelectedFindings(ids);
                setSection('reports');
              }}
            />
          )}

          {section === 'integrations' && <IntegrationsPage />}

          {section === 'reports' && <ReportsPage preselectedFindingIds={reportSelectedFindings} />}

          {section === 'activity' && <ActivityLogsPage />}

          {section === 'settings' && (
            <SettingsPage
              user={user}
              workspace={workspace}
              onUserUpdated={setUser}
              onWorkspaceUpdated={setWorkspace}
            />
          )}
        </main>
      </div>
    </div>
  );
}
