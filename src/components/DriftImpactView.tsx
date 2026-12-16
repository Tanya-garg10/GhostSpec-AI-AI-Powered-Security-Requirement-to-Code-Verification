import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  FileDiff,
  GitCommitHorizontal,
  History,
  RefreshCw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { apiClient } from '../api/client';
import type { DriftDashboardResponse } from '../types';

interface DriftImpactViewProps {
  projectId: string;
  projectName: string;
  isDemo: boolean;
  isAuthenticated: boolean;
  onRequireAuth: () => void;
  onSwitchToDriftDemo: () => void;
  onProjectMutated: () => void;
}

type DriftSubTab = 'impact' | 'files' | 'before-after' | 'findings-delta' | 'history';

export function DriftImpactView({
  projectId,
  projectName,
  isDemo,
  isAuthenticated,
  onRequireAuth,
  onSwitchToDriftDemo,
  onProjectMutated,
}: DriftImpactViewProps) {
  const [data, setData] = useState<DriftDashboardResponse | null>(null);
  const [selectedDriftId, setSelectedDriftId] = useState<string | undefined>(undefined);
  const [subTab, setSubTab] = useState<DriftSubTab>('impact');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revalidatingId, setRevalidatingId] = useState<string | null>(null);
  const [revalMessage, setRevalMessage] = useState<string | null>(null);
  const [expandedFile, setExpandedFile] = useState<string | null>(null);

  // Quick re-scan upload state
  const [rescanZip, setRescanZip] = useState<File | null>(null);
  const [rescanning, setRescanning] = useState(false);

  const loadDrift = useCallback(
    async (driftId?: string) => {
      setLoading(true);
      setError(null);
      try {
        const res = await apiClient.getProjectDrift(projectId, driftId);
        setData(res);
        if (res.latest_drift && res.latest_drift.changed_files.length > 0 && !expandedFile) {
          setExpandedFile(res.latest_drift.changed_files[0].file_path);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load security drift data.');
      } finally {
        setLoading(false);
      }
    },
    [projectId, expandedFile]
  );

  useEffect(() => {
    setSelectedDriftId(undefined);
    setRevalMessage(null);
    void loadDrift();
  }, [projectId, loadDrift]);

  const handleRunTargetedRevalidation = async (requirementId?: string) => {
    if (!isAuthenticated) {
      onRequireAuth();
      return;
    }
    if (!data?.latest_drift) return;

    setError(null);
    setRevalMessage(null);
    setRevalidatingId(requirementId || 'ALL');
    try {
      const res = await apiClient.revalidateDrift(projectId, data.latest_drift.id, requirementId);
      const summaryText = res.updated
        .map((u) => `${u.req_code} → ${u.new_status.replace(/_/g, ' ')}`)
        .join(' · ');
      setRevalMessage(
        res.updated.length > 0
          ? `Targeted revalidation completed: ${summaryText}`
          : 'No pending requirements needed revalidation.'
      );
      await loadDrift(data.latest_drift.id);
      onProjectMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Targeted revalidation failed.');
    } finally {
      setRevalidatingId(null);
    }
  };

  const handleRescanSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAuthenticated) {
      onRequireAuth();
      return;
    }
    if (!rescanZip) {
      setError('Select an updated .zip repository archive to detect security drift.');
      return;
    }
    setError(null);
    setRevalMessage(null);
    setRescanning(true);
    try {
      const formData = new FormData();
      formData.append('sourceZip', rescanZip);
      formData.append('reuseStoredSrs', 'true');
      await apiClient.analyzeProject(projectId, formData);
      setRescanZip(null);
      setSelectedDriftId(undefined);
      await loadDrift();
      onProjectMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Re-scan failed.');
    } finally {
      setRescanning(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-4">
        <div className="h-24 animate-pulse rounded-xl border border-slate-200 bg-white" />
        <div className="h-64 animate-pulse rounded-xl border border-slate-200 bg-white" />
      </div>
    );
  }

  const drift = data?.latest_drift || null;
  const revalidationItems = data?.revalidation_items || [];
  const analysisHistory = data?.analysis_history || [];
  const auditTrail = data?.audit_trail || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">
            Security Drift Detection &amp; Change Impact Analysis
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Compares repository versions for <span className="font-semibold text-[#0F172A]">{projectName}</span>,
            identifies modified functions, flags affected requirements for revalidation, and tracks findings delta.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {data && data.drift_history.length > 1 && (
            <select
              value={drift?.id || ''}
              onChange={(e) => {
                const id = e.target.value;
                setSelectedDriftId(id);
                void loadDrift(id);
              }}
              aria-label="Select drift comparison run"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
            >
              {data.drift_history.map((dh, idx) => (
                <option key={dh.id} value={dh.id}>
                  Drift #{data.drift_history.length - idx} · {dh.changed_files_count} files ·{' '}
                  {new Date(dh.created_at).toLocaleString()}
                </option>
              ))}
            </select>
          )}

          <a
            href="/api/demo/assets/finvault_source_v1_1.zip"
            className="inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 transition-colors"
          >
            <Download className="h-3.5 w-3.5 text-[#0284C7]" />
            Sample v1.1 ZIP
          </a>
        </div>
      </div>

      {/* Re-scan form for non-demo projects */}
      {!isDemo && (
        <form
          onSubmit={handleRescanSubmit}
          className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white px-5 py-4"
        >
          <div className="min-w-0">
            <p className="text-xs font-semibold text-[#0F172A]">
              Upload Updated Repository Version (.zip)
            </p>
            <p className="mt-0.5 text-xs text-slate-500">
              Reuses stored SRS requirements and computes real file/AST diffs against the previous run.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-[#F9FAFB] px-3.5 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-100 cursor-pointer">
              <Upload className="h-3.5 w-3.5" />
              <span>{rescanZip ? rescanZip.name : 'Choose Updated ZIP'}</span>
              <input
                type="file"
                accept=".zip,application/zip"
                className="sr-only"
                onChange={(e) => setRescanZip(e.target.files?.[0] || null)}
              />
            </label>
            <button
              type="submit"
              disabled={rescanning || !rescanZip}
              className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-50 transition-colors cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              {rescanning ? 'Analyzing Drift...' : 'Run Drift Analysis'}
            </button>
          </div>
        </form>
      )}

      {error && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700">
          {error}
        </div>
      )}

      {revalMessage && (
        <div className="rounded-xl border border-blue-200 bg-blue-50 px-4 py-3 text-xs font-medium text-[#1D4ED8]">
          {revalMessage}
        </div>
      )}

      {/* Empty State when project only has 1 baseline run */}
      {!drift ? (
        <div className="rounded-xl border border-slate-200 bg-white p-8">
          <div className="max-w-2xl space-y-3">
            <h2 className="text-base font-bold text-[#0F172A]">
              Baseline Scan Recorded — No Previous Version Comparison Yet
            </h2>
            <p className="text-sm leading-relaxed text-slate-600">
              Security drift detection compares two completed analysis runs on the same project. Upload an
              updated source-code ZIP archive above to detect modified functions and impacted requirements, or
              inspect the pre-seeded two-release FinVault v1.1 Drift Demo.
            </p>
            {projectId !== 'proj_demo_finvault_drift' && (
              <button
                type="button"
                onClick={onSwitchToDriftDemo}
                className="mt-2 inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#0F172A] px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <FileDiff className="h-3.5 w-3.5" />
                Open FinVault v1.1 Drift Demo
              </button>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* 5-Card Drift KPI Strip */}
          <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium text-slate-500">Changed Files</p>
              <p className="mt-2 text-2xl font-bold text-[#0F172A] tabular-nums">
                {drift.changed_files_count}
              </p>
              <p className="mt-1 text-[11px] text-slate-500 tabular-nums">
                {drift.affected_functions_count} affected functions
              </p>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium text-slate-500">Impacted Requirements</p>
              <p className="mt-2 text-2xl font-bold text-[#1D4ED8] tabular-nums">
                {drift.impacted_requirements_count}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">Mapped via evidence &amp; findings</p>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium text-slate-500">New Findings</p>
              <p className="mt-2 text-2xl font-bold text-red-700 tabular-nums">
                {drift.new_findings_count}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">Introduced since previous run</p>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium text-slate-500">Resolved Findings</p>
              <p className="mt-2 text-2xl font-bold text-emerald-700 tabular-nums">
                {drift.resolved_findings_count}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">Fixed since previous run</p>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium text-slate-500">Pending Revalidation</p>
              <p className="mt-2 text-2xl font-bold text-orange-700 tabular-nums">
                {drift.pending_revalidation_count}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">Marked REVALIDATION REQUIRED</p>
            </div>
          </div>

          {/* Sub-Tab Navigation */}
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1">
              {(
                [
                  { id: 'impact', label: 'Impact & Revalidation' },
                  { id: 'files', label: 'Changed Files & Functions' },
                  { id: 'before-after', label: 'Before & After Evidence' },
                  { id: 'findings-delta', label: 'Findings Delta' },
                  { id: 'history', label: 'History & Audit Trail' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSubTab(item.id)}
                  className={`whitespace-nowrap shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                    subTab === item.id
                      ? 'bg-white text-[#0F172A] shadow-sm'
                      : 'text-slate-600 hover:text-[#0F172A]'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <p className="font-mono text-xs text-slate-500">
              Comparing {drift.previous_run_id.slice(0, 14)} → {drift.current_run_id.slice(0, 14)}
            </p>
          </div>

          {/* Sub-Tab 1: Impact & Revalidation */}
          {subTab === 'impact' && (
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 px-6 py-4">
                  <div>
                    <h2 className="text-sm font-bold text-[#0F172A]">
                      Impacted Security Requirements &amp; Revalidation Queue
                    </h2>
                    <p className="mt-0.5 text-xs text-slate-500">
                      Requirements linked to modified code are flagged REVALIDATION REQUIRED until targeted AST
                      and test checks complete without regressions.
                    </p>
                  </div>

                  {!isDemo && drift.pending_revalidation_count > 0 && (
                    <button
                      type="button"
                      disabled={revalidatingId !== null}
                      onClick={() => void handleRunTargetedRevalidation()}
                      className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-60 transition-colors cursor-pointer"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      {revalidatingId === 'ALL' ? 'Revalidating...' : 'Revalidate All Pending'}
                    </button>
                  )}
                </div>

                {revalidationItems.length === 0 ? (
                  <div className="px-6 py-8 text-center text-sm text-slate-500">
                    No previously linked security requirements were affected by this repository update.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {revalidationItems.map((item) => {
                      const isPending = item.revalidation_state === 'PENDING_REVALIDATION';
                      return (
                        <div key={item.id} className="p-6 space-y-3">
                          <div className="flex flex-wrap items-start justify-between gap-4">
                            <div>
                              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                                <span className="font-mono font-bold text-[#0F172A]">{item.req_code}</span>
                                <span aria-hidden="true">·</span>
                                <span>{item.category}</span>
                                <span aria-hidden="true">·</span>
                                <span>Previous: {item.previous_status.replace(/_/g, ' ')}</span>
                                <span aria-hidden="true">·</span>
                                <span
                                  className={`font-semibold ${
                                    isPending
                                      ? 'text-orange-700'
                                      : item.revalidation_state === 'REVALIDATED_PASS'
                                      ? 'text-emerald-700'
                                      : 'text-amber-700'
                                  }`}
                                >
                                  {item.current_requirement_status.replace(/_/g, ' ')}
                                </span>
                              </div>
                              <h3 className="mt-1.5 text-sm font-bold text-[#0F172A]">
                                {item.requirement_title}
                              </h3>
                              <p className="mt-1 font-mono text-xs text-slate-600">
                                Files: {item.affected_files.join(', ')}
                                {item.affected_functions.length > 0
                                  ? ` · Functions: ${item.affected_functions.join(', ')}`
                                  : ''}
                              </p>
                            </div>

                            {!isDemo && isPending && (
                              <button
                                type="button"
                                disabled={revalidatingId !== null}
                                onClick={() => void handleRunTargetedRevalidation(item.requirement_id)}
                                className="inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 disabled:opacity-60 transition-colors cursor-pointer"
                              >
                                <RefreshCw className="h-3.5 w-3.5 text-[#1D4ED8]" />
                                {revalidatingId === item.requirement_id
                                  ? 'Checking...'
                                  : 'Run Targeted Revalidation'}
                              </button>
                            )}
                          </div>

                          <div className="rounded-lg border border-slate-200 bg-[#F9FAFB] px-4 py-2.5 text-xs text-slate-700">
                            <span className="font-semibold text-[#0F172A]">Targeted Check Result: </span>
                            {item.targeted_check_summary}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Targeted Checks per Changed File */}
              <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
                <div className="border-b border-slate-200 px-6 py-4">
                  <h2 className="text-sm font-bold text-[#0F172A]">
                    Targeted Security Checks on Changed Components
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-200 bg-[#F9FAFB] text-xs font-semibold text-slate-600">
                      <tr>
                        <th className="px-6 py-3">File Path</th>
                        <th className="px-6 py-3 text-right">Symbols Scanned</th>
                        <th className="px-6 py-3 text-right">Findings</th>
                        <th className="px-6 py-3">Outcome</th>
                        <th className="px-6 py-3">Summary</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {drift.targeted_checks.map((tc) => (
                        <tr key={tc.file_path} className="hover:bg-slate-50/70">
                          <td className="px-6 py-3 font-mono text-xs font-semibold text-[#0F172A]">
                            {tc.file_path}
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs tabular-nums">
                            {tc.symbols_scanned}
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs tabular-nums">
                            {tc.findings_detected}
                          </td>
                          <td className="px-6 py-3 text-xs font-semibold whitespace-nowrap">
                            {tc.status === 'FINDINGS_DETECTED' ? (
                              <span className="text-red-700">Findings Detected</span>
                            ) : (
                              <span className="text-emerald-700">No Static Findings</span>
                            )}
                          </td>
                          <td className="px-6 py-3 text-xs text-slate-600">{tc.summary}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* Sub-Tab 2: Changed Files & Affected Functions */}
          {subTab === 'files' && (
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
                <div className="border-b border-slate-200 px-6 py-4">
                  <h2 className="text-sm font-bold text-[#0F172A]">
                    Modified, Added &amp; Removed Files ({drift.changed_files.length})
                  </h2>
                </div>
                <div className="divide-y divide-slate-100">
                  {drift.changed_files.map((cf) => {
                    const isOpen = expandedFile === cf.file_path;
                    return (
                      <div key={cf.file_path}>
                        <button
                          type="button"
                          onClick={() => setExpandedFile(isOpen ? null : cf.file_path)}
                          className="flex w-full items-center justify-between gap-4 px-6 py-3.5 text-left hover:bg-slate-50 transition-colors cursor-pointer"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            {isOpen ? (
                              <ChevronDown className="h-4 w-4 text-slate-400 shrink-0" />
                            ) : (
                              <ChevronRight className="h-4 w-4 text-slate-400 shrink-0" />
                            )}
                            <span className="font-mono text-xs font-semibold text-[#0F172A] truncate">
                              {cf.file_path}
                            </span>
                            <span className="text-xs font-semibold text-[#0284C7]">{cf.change_type}</span>
                          </div>
                          <div className="flex items-center gap-3 font-mono text-xs shrink-0 tabular-nums">
                            <span className="text-emerald-700">+{cf.lines_added}</span>
                            <span className="text-red-700">-{cf.lines_removed}</span>
                          </div>
                        </button>
                        {isOpen && (
                          <div className="border-t border-slate-100 bg-[#F9FAFB] px-6 py-4">
                            <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
                              {cf.diff_hunk}
                            </pre>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
                <div className="border-b border-slate-200 px-6 py-4">
                  <h2 className="text-sm font-bold text-[#0F172A]">
                    Affected AST Functions &amp; Routes ({drift.affected_functions.length})
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-200 bg-[#F9FAFB] text-xs font-semibold text-slate-600">
                      <tr>
                        <th className="px-6 py-3">Symbol</th>
                        <th className="px-6 py-3">File</th>
                        <th className="px-6 py-3">Change</th>
                        <th className="px-6 py-3">Lines</th>
                        <th className="px-6 py-3">Categories</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {drift.affected_functions.map((af, idx) => (
                        <tr key={`${af.file_path}:${af.symbol_name}:${idx}`} className="hover:bg-slate-50/70">
                          <td className="px-6 py-3 font-mono text-xs font-semibold text-[#0F172A]">
                            {af.symbol_name}
                            <span className="ml-2 font-sans font-normal text-slate-500">({af.symbol_kind})</span>
                          </td>
                          <td className="px-6 py-3 font-mono text-xs text-slate-600">{af.file_path}</td>
                          <td className="px-6 py-3 text-xs font-semibold text-[#1D4ED8]">{af.change_type}</td>
                          <td className="px-6 py-3 font-mono text-xs text-slate-600 tabular-nums">
                            {af.previous_lines || '—'} → {af.current_lines || '—'}
                          </td>
                          <td className="px-6 py-3 text-xs text-slate-600">
                            {af.categories.length ? af.categories.join(', ') : 'General'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* Sub-Tab 3: Before & After Evidence */}
          {subTab === 'before-after' && (
            <div className="space-y-4">
              {drift.before_after_evidence.length === 0 ? (
                <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
                  No before-and-after code snippet changes linked to requirements.
                </div>
              ) : (
                drift.before_after_evidence.map((pair, idx) => (
                  <div
                    key={`${pair.req_code}:${pair.file_path}:${pair.symbol_name}:${idx}`}
                    className="rounded-xl border border-slate-200 bg-white p-6 space-y-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-[#1D4ED8]">
                          {pair.req_code} · {pair.requirement_title}
                        </p>
                        <p className="mt-0.5 font-mono text-xs text-slate-600">
                          {pair.file_path} · {pair.symbol_name} · {pair.change_type}
                        </p>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-600">
                          Before (Previous Run {pair.before_lines ? `· ${pair.before_lines}` : ''})
                        </p>
                        <pre className="mt-1.5 max-h-64 overflow-auto rounded-lg bg-slate-900 p-3.5 font-mono text-[11px] leading-relaxed text-slate-200">
                          {pair.before_snippet || '// Symbol did not exist in previous version'}
                        </pre>
                      </div>
                      <div>
                        <p className="text-xs font-semibold text-slate-600">
                          After (Current Run {pair.after_lines ? `· ${pair.after_lines}` : ''})
                        </p>
                        <pre className="mt-1.5 max-h-64 overflow-auto rounded-lg bg-slate-900 p-3.5 font-mono text-[11px] leading-relaxed text-slate-100">
                          {pair.after_snippet || '// Symbol was removed in current version'}
                        </pre>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* Sub-Tab 4: Findings Delta */}
          {subTab === 'findings-delta' && (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-red-700" />
                  <h2 className="text-sm font-bold text-[#0F172A]">
                    New Findings ({drift.new_findings.length})
                  </h2>
                </div>
                {drift.new_findings.length === 0 ? (
                  <p className="text-xs text-slate-500">No new findings introduced in this version.</p>
                ) : (
                  <div className="space-y-3">
                    {drift.new_findings.map((nf, i) => (
                      <div key={`${nf.rule_id}:${i}`} className="rounded-lg border border-red-200 bg-red-50/40 p-4">
                        <div className="flex items-center gap-2 text-xs">
                          <span className="font-mono font-bold text-red-700">{nf.severity}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono text-[#0F172A]">{nf.rule_id}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono text-slate-600">
                            {nf.file_path}:{nf.line_start}
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs font-medium text-[#0F172A]">{nf.explanation}</p>
                        <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2.5 font-mono text-[11px] text-slate-100">
                          {nf.snippet}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 text-emerald-700" />
                  <h2 className="text-sm font-bold text-[#0F172A]">
                    Resolved Findings ({drift.resolved_findings.length})
                  </h2>
                </div>
                {drift.resolved_findings.length === 0 ? (
                  <p className="text-xs text-slate-500">No previously flagged findings were resolved in this update.</p>
                ) : (
                  <div className="space-y-3">
                    {drift.resolved_findings.map((rf, i) => (
                      <div
                        key={`${rf.rule_id}:${i}`}
                        className="rounded-lg border border-emerald-200 bg-emerald-50/40 p-4"
                      >
                        <div className="flex items-center gap-2 text-xs">
                          <span className="font-mono font-bold text-emerald-700">RESOLVED ({rf.severity})</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono text-[#0F172A]">{rf.rule_id}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono text-slate-600">
                            {rf.file_path}:{rf.line_start}
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs font-medium text-[#0F172A]">{rf.explanation}</p>
                        <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2.5 font-mono text-[11px] text-slate-200">
                          {rf.snippet}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Sub-Tab 5: History & Audit Trail */}
          {subTab === 'history' && (
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
                <div className="flex items-center gap-2 border-b border-slate-200 px-6 py-4">
                  <History className="h-4 w-4 text-[#1D4ED8]" />
                  <h2 className="text-sm font-bold text-[#0F172A]">Analysis Run History</h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-200 bg-[#F9FAFB] text-xs font-semibold text-slate-600">
                      <tr>
                        <th className="px-6 py-3">Run ID</th>
                        <th className="px-6 py-3">Timestamp</th>
                        <th className="px-6 py-3 text-right">Files</th>
                        <th className="px-6 py-3 text-right">Implemented</th>
                        <th className="px-6 py-3 text-right">Revalidation Req</th>
                        <th className="px-6 py-3 text-right">Coverage</th>
                        <th className="px-6 py-3 text-right">Duration</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {analysisHistory.map((run) => (
                        <tr key={run.id} className="hover:bg-slate-50/70">
                          <td className="px-6 py-3 font-mono text-xs text-[#0F172A]">{run.id}</td>
                          <td className="px-6 py-3 text-xs text-slate-600 tabular-nums">
                            {new Date(run.started_at).toLocaleString()}
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs tabular-nums">
                            {run.files_analyzed}
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs text-emerald-700 tabular-nums">
                            {run.implemented_count}
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs text-orange-700 tabular-nums">
                            {run.revalidation_count || 0}
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs font-semibold text-[#1D4ED8] tabular-nums">
                            {run.coverage_score}%
                          </td>
                          <td className="px-6 py-3 text-right font-mono text-xs text-slate-600 tabular-nums">
                            {run.duration_ms} ms
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
                <div className="flex items-center gap-2 border-b border-slate-200 px-6 py-4">
                  <ShieldCheck className="h-4 w-4 text-[#0284C7]" />
                  <h2 className="text-sm font-bold text-[#0F172A]">Security &amp; Revalidation Audit Trail</h2>
                </div>
                <div className="divide-y divide-slate-100">
                  {auditTrail.map((entry) => (
                    <div key={entry.id} className="flex flex-wrap items-start justify-between gap-4 px-6 py-3.5 text-xs">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <GitCommitHorizontal className="h-3.5 w-3.5 text-[#1D4ED8]" />
                          <span className="font-mono font-bold text-[#0F172A]">{entry.action}</span>
                          <span aria-hidden="true">·</span>
                          <span className="text-slate-500">
                            {entry.resource_type} ({entry.resource_id})
                          </span>
                        </div>
                        <p className="font-mono text-[11px] text-slate-600">
                          {JSON.stringify(entry.details)}
                        </p>
                      </div>
                      <span className="inline-flex items-center gap-1 text-slate-500 tabular-nums shrink-0">
                        <Clock className="h-3 w-3" />
                        {new Date(entry.created_at).toLocaleString()}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
