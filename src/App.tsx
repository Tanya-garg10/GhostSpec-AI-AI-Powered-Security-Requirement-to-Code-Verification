/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  FileCheck2,
  FileDown,
  FolderPlus,
  GitBranch,
  GitCompareArrows,
  LayoutDashboard,
  LogOut,
  Menu,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { apiClient } from './api/client';
import { AssistantView } from './components/AssistantView';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { FindingsView } from './components/FindingsView';
import { LandingPage } from './components/LandingPage';
import { NewProjectView } from './components/NewProjectView';
import { ReportsView } from './components/ReportsView';
import { RequirementsView } from './components/RequirementsView';
import { TraceabilityGraphView } from './components/TraceabilityGraphView';
import { DriftImpactView } from './components/DriftImpactView';
import type { AuthUser, DashboardData, ProjectDetailResponse, ProjectSummary } from './types';

type AppRoute = 'landing' | 'auth' | 'workspace';
type WorkspaceTab =
  | 'dashboard'
  | 'new-project'
  | 'requirements'
  | 'traceability'
  | 'findings'
  | 'drift'
  | 'assistant'
  | 'reports';

export default function App() {
  const [route, setRoute] = useState<AppRoute>('landing');
  const [tab, setTab] = useState<WorkspaceTab>('dashboard');
  const [user, setUser] = useState<AuthUser | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [avatarFailed, setAvatarFailed] = useState(false);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string>('proj_demo_finvault');
  const [activeProjectDetail, setActiveProjectDetail] = useState<ProjectDetailResponse | null>(null);

  const [assistantInitPrompt, setAssistantInitPrompt] = useState<string | null>(null);
  const [assistantInitReq, setAssistantInitReq] = useState<string | null>(null);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);

  const loadWorkspaceData = useCallback(async (preferredProjectId?: string) => {
    setWorkspaceError(null);
    try {
      const [dashData, projList] = await Promise.all([
        apiClient.getDashboard(),
        apiClient.getProjects(),
      ]);
      setDashboard(dashData);
      setProjects(projList.projects);

      const targetId =
        preferredProjectId ||
        (projList.projects.some((p) => p.id === activeProjectId)
          ? activeProjectId
          : projList.projects[0]?.id);

      if (targetId) {
        setActiveProjectId(targetId);
        const detail = await apiClient.getProjectDetail(targetId);
        setActiveProjectDetail(detail);
      }
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : 'Failed to load workspace data.');
    }
  }, [activeProjectId]);

  useEffect(() => {
    if (route === 'workspace') {
      void loadWorkspaceData();
    }
  }, [route, loadWorkspaceData]);

  const handleSelectProject = async (projectId: string) => {
    setActiveProjectId(projectId);
    try {
      const detail = await apiClient.getProjectDetail(projectId);
      setActiveProjectDetail(detail);
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : 'Could not load selected project.');
    }
  };

  const handleAuthSuccess = (token: string, loggedUser: AuthUser) => {
    apiClient.setToken(token);
    setUser(loggedUser);
    setRoute('workspace');
    setTab('dashboard');
  };

  const handleLogout = () => {
    apiClient.setToken(null);
    setUser(null);
    setRoute('landing');
  };

  if (route === 'landing') {
    return (
      <LandingPage
        onExploreDemo={() => {
          setRoute('workspace');
          setTab('dashboard');
        }}
        onGetStarted={() => {
          setRoute('auth');
        }}
      />
    );
  }

  if (route === 'auth') {
    return (
      <AuthView
        onSuccess={handleAuthSuccess}
        onBack={() => setRoute('landing')}
        onExploreDemo={() => {
          setRoute('workspace');
          setTab('dashboard');
        }}
      />
    );
  }

  const navItems: Array<{ id: WorkspaceTab; label: string; Icon: typeof LayoutDashboard }> = [
    { id: 'dashboard', label: 'Overview', Icon: LayoutDashboard },
    { id: 'new-project', label: 'New Project Scan', Icon: FolderPlus },
    { id: 'requirements', label: 'Requirements', Icon: FileCheck2 },
    { id: 'traceability', label: 'Traceability Graph', Icon: GitBranch },
    { id: 'findings', label: 'Security Gaps', Icon: ShieldAlert },
    { id: 'drift', label: 'Drift & Impact', Icon: GitCompareArrows },
    { id: 'assistant', label: 'AI Assistant', Icon: Bot },
    { id: 'reports', label: 'Reports', Icon: FileDown },
  ];

  const activeTabLabel = navItems.find((n) => n.id === tab)?.label || 'Overview';

  return (
    <div className="min-h-screen bg-[#F9FAFB] text-[#0F172A] flex flex-col lg:flex-row">
      {/* Sidebar (Desktop) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:border-r lg:border-slate-200 lg:bg-white lg:shrink-0">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <button
            type="button"
            onClick={() => setRoute('landing')}
            className="flex items-center gap-2 text-base font-bold tracking-tight text-[#0F172A] cursor-pointer"
          >
            <Shield className="h-5 w-5 text-[#1D4ED8]" />
            <span>GhostSpec AI</span>
          </button>
        </div>

        {/* Project Switcher */}
        <div className="border-b border-slate-100 p-4">
          <label htmlFor="project-select" className="block text-[11px] font-semibold text-slate-500">
            Active Project
          </label>
          <select
            id="project-select"
            value={activeProjectId}
            onChange={(e) => void handleSelectProject(e.target.value)}
            className="mt-1.5 w-full rounded-lg border border-slate-300 bg-[#F9FAFB] px-2.5 py-2 text-xs font-semibold text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
          >
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} {p.is_demo ? '(Demo)' : ''}
              </option>
            ))}
          </select>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.Icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-blue-50 text-[#1D4ED8] font-semibold'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-[#0F172A]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* User Profile Footer */}
        <div className="border-t border-slate-200 p-4">
          {user ? (
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
                {!avatarFailed ? (
                  <img
                    src="/src/assets/images/avatar_security_lead_1797402199061.jpg"
                    alt={user.name}
                    referrerPolicy="no-referrer"
                    onError={() => setAvatarFailed(true)}
                    className="h-8 w-8 rounded-full object-cover border border-slate-200 shrink-0"
                  />
                ) : (
                  <div className="flex h-8 w-8 items-center justify-center rounded-full bg-blue-100 text-xs font-bold text-[#1D4ED8] shrink-0">
                    {user.name.slice(0, 2).toUpperCase()}
                  </div>
                )}
                <div className="min-w-0">
                  <p className="truncate text-xs font-semibold text-[#0F172A]">{user.name}</p>
                  <p className="truncate text-[11px] text-slate-500">{user.email}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                title="Sign out"
                className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-[#0F172A] cursor-pointer"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          ) : (
            <div className="space-y-2">
              <p className="text-xs text-slate-500">Viewing Demo Workspace</p>
              <button
                type="button"
                onClick={() => setRoute('auth')}
                className="w-full rounded-lg bg-[#1D4ED8] py-2 text-xs font-semibold text-white hover:bg-[#1E40AF] transition-colors cursor-pointer"
              >
                Sign In / Create Account
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Context Header */}
        <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-slate-200 bg-white px-5 py-3.5">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="rounded-lg border border-slate-200 p-2 text-slate-700 lg:hidden cursor-pointer"
              aria-label="Toggle navigation"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-500 truncate">
              <span>Projects</span>
              <span aria-hidden="true">/</span>
              <span className="font-semibold text-[#0F172A] truncate">
                {activeProjectDetail?.project.name || 'Loading...'}
              </span>
              <span aria-hidden="true">/</span>
              <span>{activeTabLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setTab('new-project')}
              className="whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#1E40AF] transition-colors cursor-pointer"
            >
              New Scan
            </button>
          </div>
        </header>

        {/* Mobile Drawer Nav */}
        {mobileMenuOpen && (
          <div className="border-b border-slate-200 bg-white p-4 lg:hidden space-y-3">
            <select
              value={activeProjectId}
              onChange={(e) => void handleSelectProject(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-[#F9FAFB] px-3 py-2 text-xs font-semibold text-[#0F172A]"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} {p.is_demo ? '(Demo)' : ''}
                </option>
              ))}
            </select>
            <div className="grid grid-cols-2 gap-2">
              {navItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setTab(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`rounded-lg px-3 py-2 text-left text-xs font-semibold ${
                    tab === item.id ? 'bg-blue-50 text-[#1D4ED8]' : 'bg-slate-50 text-slate-700'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>
        )}

        <main className="flex-1 p-5 sm:p-8">
          {workspaceError && (
            <div className="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700">
              {workspaceError}
            </div>
          )}

          {tab === 'dashboard' && (
            <DashboardView
              dashboard={dashboard}
              activeProject={activeProjectDetail}
              onOpenProject={(pid) => {
                void handleSelectProject(pid);
                setTab('requirements');
              }}
              onNewProject={() => setTab('new-project')}
              onNavigateTab={(nextTab) => setTab(nextTab)}
            />
          )}

          {tab === 'new-project' && (
            <NewProjectView
              isAuthenticated={Boolean(user)}
              onRequireAuth={() => setRoute('auth')}
              onAnalysisComplete={(newProjId) => {
                void loadWorkspaceData(newProjId).then(() => setTab('requirements'));
              }}
            />
          )}

          {tab === 'requirements' && (
            <RequirementsView
              requirements={activeProjectDetail?.requirements || []}
              evidence={activeProjectDetail?.evidence || []}
            />
          )}

          {tab === 'traceability' && (
            <TraceabilityGraphView traceability={activeProjectDetail?.traceability || []} />
          )}

          {tab === 'findings' && (
            <FindingsView
              findings={activeProjectDetail?.findings || []}
              onAskAssistantAboutFinding={(reqCode, findingCode) => {
                setAssistantInitReq(reqCode);
                setAssistantInitPrompt(
                  `Explain finding ${findingCode}${reqCode ? ` for ${reqCode}` : ''}, what code evidence exists, what needs to be changed, and how to validate the fix.`
                );
                setTab('assistant');
              }}
            />
          )}

          {tab === 'drift' && activeProjectDetail && (
            <DriftImpactView
              projectId={activeProjectDetail.project.id}
              projectName={activeProjectDetail.project.name}
              isDemo={activeProjectDetail.project.is_demo}
              isAuthenticated={Boolean(user)}
              onRequireAuth={() => setRoute('auth')}
              onSwitchToDriftDemo={() => {
                void handleSelectProject('proj_demo_finvault_drift');
              }}
              onProjectMutated={() => {
                void loadWorkspaceData(activeProjectDetail.project.id);
              }}
            />
          )}

          {tab === 'assistant' && activeProjectDetail && (
            <AssistantView
              projectId={activeProjectDetail.project.id}
              projectName={activeProjectDetail.project.name}
              requirements={activeProjectDetail.requirements}
              initialPrompt={assistantInitPrompt}
              initialRequirementCode={assistantInitReq}
            />
          )}

          {tab === 'reports' && <ReportsView projectDetail={activeProjectDetail} />}
        </main>
      </div>
    </div>
  );
}
