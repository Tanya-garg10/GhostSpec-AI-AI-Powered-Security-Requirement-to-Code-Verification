import { useState } from 'react';
import { Download, FileJson, FileText } from 'lucide-react';
import { apiClient } from '../api/client';
import type { ProjectDetailResponse } from '../types';

interface ReportsViewProps {
  projectDetail: ProjectDetailResponse | null;
}

export function ReportsView({ projectDetail }: ReportsViewProps) {
  const [downloading, setDownloading] = useState<'pdf' | 'json' | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!projectDetail || !projectDetail.latest_run) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-10 text-center">
        <p className="text-sm font-semibold text-[#0F172A]">No Report Available Yet</p>
        <p className="mt-1 text-sm text-slate-500">
          Complete a project security analysis to generate downloadable PDF and JSON verification reports.
        </p>
      </div>
    );
  }

  const { project, latest_run, requirements, findings, traceability } = projectDetail;

  const handleDownload = async (format: 'pdf' | 'json') => {
    setError(null);
    setDownloading(format);
    try {
      const { blob, filename } = await apiClient.downloadReport(project.id, format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report download failed.');
    } finally {
      setDownloading(null);
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">Security Verification Reports</h1>
          <p className="mt-1 text-sm text-slate-600">
            Export audit-ready PDF or structured JSON reports for {project.name}.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={downloading !== null}
            onClick={() => handleDownload('json')}
            className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 disabled:opacity-60 transition-colors cursor-pointer"
          >
            <FileJson className="h-4 w-4 text-[#0284C7]" />
            {downloading === 'json' ? 'Exporting JSON...' : 'Download JSON'}
          </button>
          <button
            type="button"
            disabled={downloading !== null}
            onClick={() => handleDownload('pdf')}
            className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-60 transition-colors cursor-pointer"
          >
            <Download className="h-4 w-4" />
            {downloading === 'pdf' ? 'Generating PDF...' : 'Download PDF Report'}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-700">{error}</div>
      )}

      {/* Report Preview Sheet */}
      <div className="rounded-xl border border-slate-200 bg-white p-8 space-y-6">
        <div className="border-b border-slate-200 pb-5">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#0284C7]">
            <FileText className="h-4 w-4" />
            <span>GhostSpec AI Audit Artifact</span>
            {project.is_demo && <span>· Demo Analysis</span>}
          </div>
          <h2 className="mt-2 text-lg font-bold text-[#0F172A]">{project.name}</h2>
          <p className="mt-1 text-sm text-slate-600">{project.description}</p>
          <p className="mt-2 font-mono text-xs text-slate-500">
            Run {latest_run.id} · Files: {latest_run.files_analyzed} · Duration: {latest_run.duration_ms} ms
          </p>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
          <div>
            <p className="text-xs text-slate-500">Coverage</p>
            <p className="mt-1 text-lg font-bold text-[#1D4ED8] tabular-nums">{latest_run.coverage_score}%</p>
          </div>
          <div>
            <p className="text-xs text-slate-500">Implemented</p>
            <p className="mt-1 text-lg font-bold text-emerald-700 tabular-nums">{latest_run.implemented_count}</p>
          </div>
          <div>
            <p className="text-xs text-slate-500">Partial</p>
            <p className="mt-1 text-lg font-bold text-amber-700 tabular-nums">{latest_run.partial_count}</p>
          </div>
          <div>
            <p className="text-xs text-slate-500">Missing</p>
            <p className="mt-1 text-lg font-bold text-red-700 tabular-nums">{latest_run.missing_count}</p>
          </div>
          <div>
            <p className="text-xs text-slate-500">Needs Review</p>
            <p className="mt-1 text-lg font-bold text-sky-700 tabular-nums">{latest_run.review_count}</p>
          </div>
        </div>

        <div className="border-t border-slate-100 pt-5">
          <h3 className="text-sm font-bold text-[#0F172A]">
            Included Report Sections ({requirements.length} Requirements · {traceability.length} Traceability Links ·{' '}
            {findings.length} Findings)
          </h3>
          <ul className="mt-3 space-y-1.5 text-xs text-slate-600">
            <li>1. Project Scope, Languages &amp; Run Telemetry</li>
            <li>2. Requirements Summary &amp; Verification Coverage</li>
            <li>3. Requirement-to-Control-to-Code Traceability Matrix</li>
            <li>4. Confirmed Scanner Findings vs. AI Hypotheses</li>
            <li>5. Severity Distribution, Remediation &amp; Validation Tests</li>
          </ul>
        </div>

        <div className="border-t border-slate-100 pt-5">
          <h3 className="text-sm font-bold text-[#0F172A]">Documented Analysis Limitations</h3>
          <ul className="mt-2 space-y-1.5 text-xs text-slate-600">
            {latest_run.limitations.map((lim, i) => (
              <li key={i}>• {lim}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
