import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowUpRight, FolderPlus } from 'lucide-react';
import type { DashboardData, ProjectDetailResponse } from '../types';

interface DashboardViewProps {
  dashboard: DashboardData | null;
  activeProject: ProjectDetailResponse | null;
  onOpenProject: (projectId: string) => void;
  onNewProject: () => void;
  onNavigateTab: (tab: 'requirements' | 'traceability' | 'findings' | 'drift') => void;
}

export function DashboardView({
  dashboard,
  activeProject,
  onOpenProject,
  onNewProject,
  onNavigateTab,
}: DashboardViewProps) {
  if (!dashboard) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-6">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl border border-slate-200 bg-white p-4" />
          ))}
        </div>
        <div className="h-72 animate-pulse rounded-xl border border-slate-200 bg-white" />
      </div>
    );
  }

  const { totals, severityDistribution, recentScans } = dashboard;

  const statusChartData = [
    { name: 'Implemented', value: totals.implemented, color: '#16A34A' },
    { name: 'Partial', value: totals.partial, color: '#D97706' },
    { name: 'Missing Evidence', value: totals.missingEvidence, color: '#DC2626' },
    { name: 'Needs Review', value: totals.needsReview, color: '#0284C7' },
    { name: 'Revalidation Required', value: totals.revalidationRequired || 0, color: '#EA580C' },
  ].filter((d) => d.value > 0);

  const severityChartData = [
    { name: 'Critical', count: severityDistribution.CRITICAL || 0, color: '#DC2626' },
    { name: 'High', count: severityDistribution.HIGH || 0, color: '#EA580C' },
    { name: 'Medium', count: severityDistribution.MEDIUM || 0, color: '#D97706' },
    { name: 'Low', count: severityDistribution.LOW || 0, color: '#0284C7' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">Security Verification Overview</h1>
          <p className="mt-1 text-sm text-slate-600">
            Aggregated metrics computed strictly from stored SQLite analysis runs.
          </p>
        </div>
        <button
          type="button"
          onClick={onNewProject}
          className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-4 py-2 text-sm font-semibold text-white hover:bg-[#1E40AF] transition-colors cursor-pointer"
        >
          <FolderPlus className="h-4 w-4" />
          New Project Scan
        </button>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4 lg:grid-cols-7">
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Total Requirements</p>
          <p className="mt-2 text-2xl font-bold text-[#0F172A] tabular-nums">{totals.totalRequirements}</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Implemented</p>
          <p className="mt-2 text-2xl font-bold text-emerald-700 tabular-nums">{totals.implemented}</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Partial</p>
          <p className="mt-2 text-2xl font-bold text-amber-700 tabular-nums">{totals.partial}</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Missing Evidence</p>
          <p className="mt-2 text-2xl font-bold text-red-700 tabular-nums">{totals.missingEvidence}</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Needs Review</p>
          <p className="mt-2 text-2xl font-bold text-sky-700 tabular-nums">{totals.needsReview}</p>
        </div>
        <button
          type="button"
          onClick={() => onNavigateTab('drift')}
          className="rounded-xl border border-slate-200 bg-white p-4 text-left hover:border-orange-300 transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-slate-500">Pending Revalidation</p>
          <p className="mt-2 text-2xl font-bold text-orange-700 tabular-nums">
            {totals.revalidationRequired || 0}
          </p>
        </button>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Security Coverage</p>
          <p className="mt-2 text-2xl font-bold text-[#1D4ED8] tabular-nums">{totals.overallCoverage}%</p>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-slate-200 bg-white p-6 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#0F172A]">Risk Severity Distribution</h2>
            <button
              type="button"
              onClick={() => onNavigateTab('findings')}
              className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D4ED8] hover:underline cursor-pointer"
            >
              Inspect Findings
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="mt-4 h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis dataKey="name" tick={{ fontSize: 12, fill: '#475569' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                <Tooltip
                  contentStyle={{
                    borderRadius: '8px',
                    border: '1px solid #E2E8F0',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {severityChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#0F172A]">Requirement Verification Status</h2>
            <button
              type="button"
              onClick={() => onNavigateTab('requirements')}
              className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D4ED8] hover:underline cursor-pointer"
            >
              View Matrix
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {statusChartData.length > 0 ? (
            <div className="mt-4 grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={statusChartData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={48}
                      outerRadius={78}
                      paddingAngle={3}
                    >
                      {statusChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        borderRadius: '8px',
                        border: '1px solid #E2E8F0',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-3">
                {statusChartData.map((item) => (
                  <div key={item.name} className="flex items-center justify-between border-b border-slate-100 pb-2 text-sm">
                    <span className="font-medium text-slate-700">{item.name}</span>
                    <span className="font-mono font-semibold text-[#0F172A] tabular-nums">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="mt-6 flex h-48 items-center justify-center text-sm text-slate-500">
              No requirement verifications recorded yet.
            </div>
          )}
        </div>
      </div>

      {/* Active Project Snapshot */}
      {activeProject && activeProject.latest_run && (
        <div className="rounded-xl border border-slate-200 bg-white p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-xs font-medium text-slate-500">
                Active Workspace {activeProject.project.is_demo ? '· Demo Analysis' : ''}
              </p>
              <h2 className="mt-1 text-base font-bold text-[#0F172A]">{activeProject.project.name}</h2>
              <p className="mt-1 text-sm text-slate-600">{activeProject.project.description}</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('traceability')}
              className="whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 transition-colors cursor-pointer"
            >
              Inspect Traceability Graph
            </button>
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-4 border-t border-slate-100 pt-4 text-xs text-slate-600">
            <span className="tabular-nums">Files analyzed: {activeProject.latest_run.files_analyzed}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Duration: {activeProject.latest_run.duration_ms} ms</span>
            <span aria-hidden="true">·</span>
            <span>Requirement extraction: {activeProject.latest_run.ai_provider}</span>
            <span aria-hidden="true">·</span>
            <span>
              Semgrep CLI: {activeProject.latest_run.semgrep_available ? 'Active' : 'Fallback AST/Rules'}
            </span>
          </div>
        </div>
      )}

      {/* Recent Scans Table */}
      <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 className="text-sm font-semibold text-[#0F172A]">Recent Verification Runs</h2>
        </div>
        {recentScans.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-500">
            No scans executed yet. Create a project and upload an SRS + source ZIP to begin.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-[#F9FAFB] text-xs font-semibold text-slate-600">
                <tr>
                  <th className="px-6 py-3">Project</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Files</th>
                  <th className="px-6 py-3 text-right">Requirements</th>
                  <th className="px-6 py-3 text-right">Coverage</th>
                  <th className="px-6 py-3 text-right">Duration</th>
                  <th className="px-6 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {recentScans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-50/70">
                    <td className="px-6 py-3 font-medium text-[#0F172A]">
                      {scan.project_name}
                      {scan.is_demo === 1 && (
                        <span className="ml-2 text-xs font-normal text-slate-500">· Demo</span>
                      )}
                    </td>
                    <td className="px-6 py-3 text-xs font-semibold text-emerald-700">{scan.status}</td>
                    <td className="px-6 py-3 text-right font-mono text-xs tabular-nums text-slate-700">
                      {scan.files_analyzed}
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-xs tabular-nums text-slate-700">
                      {scan.total_requirements}
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-xs font-semibold tabular-nums text-[#1D4ED8]">
                      {scan.coverage_score}%
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-xs tabular-nums text-slate-600">
                      {scan.duration_ms} ms
                    </td>
                    <td className="px-6 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onOpenProject(scan.project_id)}
                        className="text-xs font-semibold text-[#1D4ED8] hover:underline cursor-pointer"
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
