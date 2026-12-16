import { useMemo, useState } from 'react';
import { AlertCircle, CheckCircle2, HelpCircle, RefreshCw, Search, XCircle } from 'lucide-react';
import type { CodeEvidenceRow, RequirementRow, RequirementStatus } from '../types';

interface RequirementsViewProps {
  requirements: RequirementRow[];
  evidence: CodeEvidenceRow[];
}

const STATUS_META: Record<
  RequirementStatus,
  { label: string; colorClass: string; Icon: typeof CheckCircle2 }
> = {
  IMPLEMENTED: { label: 'Implemented', colorClass: 'text-emerald-700', Icon: CheckCircle2 },
  PARTIAL: { label: 'Partial', colorClass: 'text-amber-700', Icon: AlertCircle },
  MISSING_EVIDENCE: { label: 'Missing Evidence', colorClass: 'text-red-700', Icon: XCircle },
  NEEDS_REVIEW: { label: 'Needs Review', colorClass: 'text-sky-700', Icon: HelpCircle },
  REVALIDATION_REQUIRED: { label: 'Revalidation Required', colorClass: 'text-orange-700', Icon: RefreshCw },
};

export function RequirementsView({ requirements, evidence }: RequirementsViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(requirements[0]?.id ?? null);

  const categories = useMemo(
    () => Array.from(new Set(requirements.map((r) => r.category))),
    [requirements]
  );

  const filtered = useMemo(() => {
    return requirements.filter((r) => {
      if (statusFilter !== 'ALL' && r.status !== statusFilter) return false;
      if (categoryFilter !== 'ALL' && r.category !== categoryFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          r.req_code.toLowerCase().includes(q) ||
          r.title.toLowerCase().includes(q) ||
          r.description.toLowerCase().includes(q) ||
          r.category.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [requirements, statusFilter, categoryFilter, search]);

  const selectedReq =
    filtered.find((r) => r.id === selectedId) || filtered[0] || null;

  const selectedEvidence = useMemo(() => {
    if (!selectedReq) return [];
    return evidence.filter((e) => e.requirement_id === selectedReq.id);
  }, [selectedReq, evidence]);

  if (requirements.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-10 text-center">
        <p className="text-sm font-semibold text-[#0F172A]">No Security Requirements Extracted Yet</p>
        <p className="mt-1 text-sm text-slate-500">
          Upload an SRS document and source-code archive in New Project Scan to populate requirement intelligence.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">Requirement Intelligence</h1>
          <p className="mt-1 text-sm text-slate-600">
            Extracted security requirements mapped to verification criteria and parsed code evidence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search requirements..."
              className="w-56 rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-3 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
            />
          </div>

          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            aria-label="Filter by category"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
          >
            <option value="ALL">All Categories</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Status Segmented Filter */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-lg bg-slate-100 p-1 w-fit">
        {(['ALL', 'IMPLEMENTED', 'PARTIAL', 'MISSING_EVIDENCE', 'NEEDS_REVIEW', 'REVALIDATION_REQUIRED'] as const).map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`whitespace-nowrap shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
              statusFilter === st ? 'bg-white text-[#0F172A] shadow-sm' : 'text-slate-600 hover:text-[#0F172A]'
            }`}
          >
            {st === 'ALL' ? 'All Statuses' : STATUS_META[st].label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Table */}
        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden lg:col-span-7">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-[#F9FAFB] text-xs font-semibold text-slate-600">
                <tr>
                  <th className="px-4 py-3">ID</th>
                  <th className="px-4 py-3">Requirement &amp; Category</th>
                  <th className="px-4 py-3">Priority</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((req) => {
                  const meta = STATUS_META[req.status] || STATUS_META.NEEDS_REVIEW;
                  const Icon = meta.Icon;
                  const active = selectedReq?.id === req.id;
                  return (
                    <tr
                      key={req.id}
                      onClick={() => setSelectedId(req.id)}
                      className={`cursor-pointer transition-colors ${
                        active ? 'bg-blue-50/60' : 'hover:bg-slate-50/70'
                      }`}
                    >
                      <td className="px-4 py-3 font-mono text-xs font-semibold text-[#0F172A] whitespace-nowrap">
                        {req.req_code}
                      </td>
                      <td className="px-4 py-3">
                        <p className="font-medium text-[#0F172A] line-clamp-1">{req.title}</p>
                        <p className="mt-0.5 text-xs text-slate-500">
                          {req.category} · {req.source_reference}
                        </p>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700 whitespace-nowrap">
                        {req.priority}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${meta.colorClass}`}>
                          <Icon className="h-3.5 w-3.5 shrink-0" />
                          <span>{meta.label}</span>
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Evidence Detail Inspector */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 lg:col-span-5">
          {selectedReq ? (
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-[#1D4ED8]">{selectedReq.req_code}</span>
                <span className="text-xs text-slate-500">
                  {selectedReq.category} · Confidence: {selectedReq.confidence}
                </span>
              </div>

              <h2 className="text-base font-bold text-[#0F172A]">{selectedReq.title}</h2>
              <p className="text-sm leading-relaxed text-slate-700">{selectedReq.description}</p>

              <div className="border-t border-slate-100 pt-4">
                <p className="text-xs font-semibold text-slate-500">Verification Criteria</p>
                <p className="mt-1 text-xs leading-relaxed text-slate-700">
                  {selectedReq.verification_criteria}
                </p>
              </div>

              <div className="border-t border-slate-100 pt-4">
                <p className="text-xs font-semibold text-slate-500">Analysis Rationale</p>
                <p className="mt-1 text-xs leading-relaxed text-slate-700">{selectedReq.rationale}</p>
              </div>

              <div className="border-t border-slate-100 pt-4">
                <p className="text-xs font-semibold text-slate-500">
                  Linked Code &amp; Test Evidence ({selectedEvidence.length})
                </p>
                {selectedEvidence.length === 0 ? (
                  <p className="mt-2 text-xs text-slate-500">
                    No matching implementation symbols or test assertions found in source archive.
                  </p>
                ) : (
                  <div className="mt-2.5 space-y-3">
                    {selectedEvidence.map((ev) => (
                      <div key={ev.id} className="rounded-lg border border-slate-200 bg-[#F9FAFB] p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-mono font-semibold text-[#0F172A]">
                            {ev.file_path}:{ev.line_start}–{ev.line_end}
                          </span>
                          <span className="text-slate-500">
                            {ev.symbol_name} · {ev.evidence_type}
                          </span>
                        </div>
                        <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2.5 font-mono text-[11px] leading-relaxed text-slate-100">
                          {ev.snippet}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-500">Select a requirement row to inspect its details.</p>
          )}
        </div>
      </div>
    </div>
  );
}
