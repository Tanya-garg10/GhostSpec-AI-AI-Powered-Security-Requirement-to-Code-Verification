import { useMemo, useState } from 'react';
import { AlertTriangle, Cpu, ShieldAlert } from 'lucide-react';
import type { SecurityFindingRow, Severity } from '../types';

interface FindingsViewProps {
  findings: SecurityFindingRow[];
  onAskAssistantAboutFinding: (reqCode: string | null, findingCode: string) => void;
}

const SEVERITY_TEXT: Record<Severity, string> = {
  CRITICAL: 'text-red-700',
  HIGH: 'text-orange-700',
  MEDIUM: 'text-amber-700',
  LOW: 'text-sky-700',
  INFO: 'text-slate-600',
};

export function FindingsView({ findings, onAskAssistantAboutFinding }: FindingsViewProps) {
  const [originTab, setOriginTab] = useState<'ALL' | 'CONFIRMED_SCANNER' | 'AI_HYPOTHESIS'>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  const confirmedCount = useMemo(
    () => findings.filter((f) => f.origin === 'CONFIRMED_SCANNER').length,
    [findings]
  );
  const hypothesisCount = useMemo(
    () => findings.filter((f) => f.origin === 'AI_HYPOTHESIS').length,
    [findings]
  );

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (originTab !== 'ALL' && f.origin !== originTab) return false;
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      return true;
    });
  }, [findings, originTab, severityFilter]);

  if (findings.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-10 text-center">
        <p className="text-sm font-semibold text-[#0F172A]">No Security Gaps Detected</p>
        <p className="mt-1 text-sm text-slate-500">
          All analyzed requirements matched implementation evidence without confirmed static vulnerabilities.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">Security Gap Analysis</h1>
          <p className="mt-1 text-sm text-slate-600">
            Confirmed AST/scanner findings are strictly separated from AI-generated architectural hypotheses.
          </p>
        </div>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Filter by severity"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      {/* Origin Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-lg bg-slate-100 p-1 w-fit">
        <button
          type="button"
          onClick={() => setOriginTab('ALL')}
          className={`whitespace-nowrap shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
            originTab === 'ALL' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-slate-600 hover:text-[#0F172A]'
          }`}
        >
          All Findings ({findings.length})
        </button>
        <button
          type="button"
          onClick={() => setOriginTab('CONFIRMED_SCANNER')}
          className={`whitespace-nowrap shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
            originTab === 'CONFIRMED_SCANNER'
              ? 'bg-white text-[#0F172A] shadow-sm'
              : 'text-slate-600 hover:text-[#0F172A]'
          }`}
        >
          Confirmed Scanner ({confirmedCount})
        </button>
        <button
          type="button"
          onClick={() => setOriginTab('AI_HYPOTHESIS')}
          className={`whitespace-nowrap shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
            originTab === 'AI_HYPOTHESIS'
              ? 'bg-white text-[#0F172A] shadow-sm'
              : 'text-slate-600 hover:text-[#0F172A]'
          }`}
        >
          AI Hypotheses ({hypothesisCount})
        </button>
      </div>

      <div className="space-y-4">
        {filtered.map((finding) => {
          const isScanner = finding.origin === 'CONFIRMED_SCANNER';
          return (
            <div key={finding.id} className="rounded-xl border border-slate-200 bg-white p-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <span className="font-mono font-semibold text-[#0F172A]">{finding.finding_code}</span>
                    <span aria-hidden="true">·</span>
                    <span className={`inline-flex items-center gap-1 font-semibold ${SEVERITY_TEXT[finding.severity]}`}>
                      <AlertTriangle className="h-3.5 w-3.5" />
                      {finding.severity}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="inline-flex items-center gap-1 font-semibold text-slate-700">
                      {isScanner ? <ShieldAlert className="h-3.5 w-3.5 text-[#1D4ED8]" /> : <Cpu className="h-3.5 w-3.5 text-[#0284C7]" />}
                      {isScanner ? 'Confirmed Scanner Finding' : 'AI Hypothesis (Requires Review)'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{finding.category}</span>
                    {finding.requirement_code && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-[#1D4ED8]">{finding.requirement_code}</span>
                      </>
                    )}
                  </div>
                  <h2 className="mt-2 text-base font-bold text-[#0F172A]">{finding.explanation}</h2>
                  <p className="mt-1 font-mono text-xs text-slate-600">
                    {finding.file_path}
                    {finding.line_start > 0 ? `:${finding.line_start}–${finding.line_end}` : ''} · Rule:{' '}
                    {finding.rule_id} · Confidence: {finding.confidence}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => onAskAssistantAboutFinding(finding.requirement_code, finding.finding_code)}
                  className="whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 transition-colors cursor-pointer"
                >
                  Explain in Assistant
                </button>
              </div>

              <pre className="mt-4 overflow-x-auto rounded-lg bg-slate-900 p-3.5 font-mono text-xs leading-relaxed text-slate-100">
                {finding.snippet}
              </pre>

              <div className="mt-4 grid grid-cols-1 gap-4 border-t border-slate-100 pt-4 md:grid-cols-2">
                <div>
                  <p className="text-xs font-semibold text-slate-500">Recommended Remediation</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-700">{finding.remediation}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-slate-500">Validation Test Suggestion</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-700">{finding.validation_test}</p>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
