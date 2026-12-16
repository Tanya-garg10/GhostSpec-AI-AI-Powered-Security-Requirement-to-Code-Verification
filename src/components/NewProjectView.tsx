import { useState } from 'react';
import { CheckCircle2, Download, FileCode2, FileText, Play, Upload } from 'lucide-react';
import { apiClient } from '../api/client';

interface NewProjectViewProps {
  isAuthenticated: boolean;
  onRequireAuth: () => void;
  onAnalysisComplete: (projectId: string) => void;
}

const SUPPORTED_LANGUAGES = [
  { id: 'python', label: 'Python (AST Analyzer)' },
  { id: 'typescript', label: 'TypeScript (Structural Rules)' },
  { id: 'javascript', label: 'JavaScript (Structural Rules)' },
];

export function NewProjectView({
  isAuthenticated,
  onRequireAuth,
  onAnalysisComplete,
}: NewProjectViewProps) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [languages, setLanguages] = useState<string[]>(['python']);
  const [srsFile, setSrsFile] = useState<File | null>(null);
  const [srsText, setSrsText] = useState('');
  const [zipFile, setZipFile] = useState<File | null>(null);

  const [stage, setStage] = useState<'idle' | 'creating' | 'analyzing' | 'done'>('idle');
  const [error, setError] = useState<string | null>(null);
  const [loadingSample, setLoadingSample] = useState(false);

  const toggleLang = (langId: string) => {
    setLanguages((prev) =>
      prev.includes(langId) ? (prev.length > 1 ? prev.filter((l) => l !== langId) : prev) : [...prev, langId]
    );
  };

  const handleLoadSampleBundle = async () => {
    setError(null);
    setLoadingSample(true);
    try {
      const [srsRes, zipRes] = await Promise.all([
        fetch('/api/demo/assets/sample_srs.txt'),
        fetch('/api/demo/assets/finvault_source.zip'),
      ]);
      if (!srsRes.ok || !zipRes.ok) {
        throw new Error('Could not fetch sample assets.');
      }
      const srsTxt = await srsRes.text();
      const zipBlob = await zipRes.blob();
      const srsObj = new File([srsTxt], 'sample_srs.txt', { type: 'text/plain' });
      const zipObj = new File([zipBlob], 'finvault_source.zip', { type: 'application/zip' });

      setSrsFile(srsObj);
      setSrsText(srsTxt);
      setZipFile(zipObj);
      if (!name.trim()) setName('FinVault Verification Copy');
      if (!description.trim()) {
        setDescription('Verification scan of FinVault payment service SRS and Python repository.');
      }
      setLanguages(['python']);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sample bundle.');
    } finally {
      setLoadingSample(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAuthenticated) {
      onRequireAuth();
      return;
    }

    setError(null);
    if (!zipFile) {
      setError('Please select a source-code .zip archive.');
      return;
    }
    if (!zipFile.name.toLowerCase().endsWith('.zip')) {
      setError('Source repository upload must be a .zip file.');
      return;
    }
    if (zipFile.size > 25 * 1024 * 1024) {
      setError('Source ZIP file exceeds the 25 MB upload limit.');
      return;
    }
    if (!srsFile && srsText.trim().length < 20) {
      setError('Please upload an SRS document (.txt or .pdf) or paste requirements text.');
      return;
    }

    try {
      setStage('creating');
      const created = await apiClient.createProject({
        name: name.trim(),
        description: description.trim(),
        languages,
      });

      setStage('analyzing');
      const formData = new FormData();
      if (srsFile) {
        formData.append('srsFile', srsFile);
      } else {
        formData.append('srsText', srsText.trim());
      }
      formData.append('sourceZip', zipFile);
      formData.append('languages', JSON.stringify(languages));

      await apiClient.analyzeProject(created.project.id, formData);
      setStage('done');
      onAnalysisComplete(created.project.id);
    } catch (err) {
      setStage('idle');
      setError(err instanceof Error ? err.message : 'Failed to run security analysis.');
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">New Project &amp; Security Scan</h1>
          <p className="mt-1 text-sm text-slate-600">
            Upload your requirements specification and source repository ZIP to verify implemented controls.
          </p>
        </div>

        <button
          type="button"
          onClick={handleLoadSampleBundle}
          disabled={loadingSample || stage === 'creating' || stage === 'analyzing'}
          className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 transition-colors cursor-pointer"
        >
          <Download className="h-3.5 w-3.5 text-[#0284C7]" />
          {loadingSample ? 'Loading Sample...' : 'Load Sample SRS + ZIP'}
        </button>
      </div>

      {!isAuthenticated && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-200 bg-amber-50 px-5 py-4">
          <p className="text-sm font-medium text-amber-900">
            Sign in or create an engineering account to store projects and run custom scans.
          </p>
          <button
            type="button"
            onClick={onRequireAuth}
            className="whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1E40AF] transition-colors cursor-pointer"
          >
            Sign In / Register
          </button>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 sm:p-8">
        <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <label htmlFor="proj-name" className="block text-xs font-semibold text-slate-700">
              Project Name
            </label>
            <input
              id="proj-name"
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., Core Billing Service"
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
            />
          </div>

          <div className="sm:col-span-2">
            <label htmlFor="proj-desc" className="block text-xs font-semibold text-slate-700">
              Architecture &amp; Scope Description
            </label>
            <textarea
              id="proj-desc"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the application scope, trust boundaries, and compliance target..."
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
            />
          </div>
        </div>

        {/* Target Languages */}
        <div>
          <p className="text-xs font-semibold text-slate-700">Target Source Languages</p>
          <div className="mt-2 flex flex-wrap gap-2.5">
            {SUPPORTED_LANGUAGES.map((lang) => {
              const active = languages.includes(lang.id);
              return (
                <button
                  key={lang.id}
                  type="button"
                  onClick={() => toggleLang(lang.id)}
                  className={`rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors cursor-pointer ${
                    active
                      ? 'border-[#1D4ED8] bg-blue-50 text-[#1D4ED8]'
                      : 'border-slate-200 bg-[#F9FAFB] text-slate-600 hover:text-[#0F172A]'
                  }`}
                >
                  {lang.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* File Uploads */}
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <div className="rounded-xl border border-dashed border-slate-300 bg-[#F9FAFB] p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#0F172A]">
              <FileText className="h-4 w-4 text-[#1D4ED8]" />
              <span>1. Security Requirements (PDF or TXT)</span>
            </div>
            <p className="mt-1 text-xs text-slate-500">Max 10 MB · .txt, .md, or text-based .pdf</p>

            <label className="mt-4 inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 cursor-pointer">
              <Upload className="h-3.5 w-3.5" />
              <span>{srsFile ? 'Replace SRS File' : 'Select SRS File'}</span>
              <input
                type="file"
                accept=".txt,.md,.pdf,text/plain,application/pdf"
                className="sr-only"
                onChange={(e) => {
                  const f = e.target.files?.[0] || null;
                  setSrsFile(f);
                }}
              />
            </label>

            {srsFile && (
              <p className="mt-2.5 text-xs font-medium text-emerald-700">
                Selected: {srsFile.name} ({Math.max(1, Math.round(srsFile.size / 1024))} KB)
              </p>
            )}

            <div className="mt-4">
              <label htmlFor="srs-paste" className="block text-xs font-medium text-slate-600">
                Or paste specification requirements directly
              </label>
              <textarea
                id="srs-paste"
                rows={4}
                value={srsText}
                onChange={(e) => {
                  setSrsText(e.target.value);
                  if (srsFile && e.target.value !== srsText) {
                    setSrsFile(null);
                  }
                }}
                placeholder="REQ-01: User passwords must be hashed using bcrypt or argon2..."
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white p-2.5 font-mono text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
              />
            </div>
          </div>

          <div className="rounded-xl border border-dashed border-slate-300 bg-[#F9FAFB] p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold text-[#0F172A]">
                <FileCode2 className="h-4 w-4 text-[#0284C7]" />
                <span>2. Source Code Repository (.zip)</span>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                Max 25 MB · Path-traversal protected extraction · Ignores node_modules, .git, venv, binaries
              </p>

              <label className="mt-4 inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-[#0F172A] hover:bg-slate-50 cursor-pointer">
                <Upload className="h-3.5 w-3.5" />
                <span>{zipFile ? 'Replace Source ZIP' : 'Select Source ZIP'}</span>
                <input
                  type="file"
                  accept=".zip,application/zip"
                  className="sr-only"
                  onChange={(e) => {
                    const f = e.target.files?.[0] || null;
                    setZipFile(f);
                  }}
                />
              </label>

              {zipFile && (
                <p className="mt-2.5 text-xs font-medium text-emerald-700">
                  Selected: {zipFile.name} ({Math.max(1, Math.round(zipFile.size / 1024))} KB)
                </p>
              )}
            </div>

            <div className="mt-6 rounded-lg border border-slate-200 bg-white p-3.5 text-xs text-slate-600">
              <p className="font-semibold text-[#0F172A]">Static Execution Guarantee</p>
              <p className="mt-1">
                Uploaded source archives are inspected strictly via Python AST and structural parsers. Code
                is never executed or imported.
              </p>
            </div>
          </div>
        </div>

        {/* Progress Indicator */}
        {(stage === 'creating' || stage === 'analyzing' || stage === 'done') && (
          <div className="rounded-xl border border-blue-200 bg-blue-50/70 p-4">
            <div className="flex items-center gap-2.5 text-sm font-semibold text-[#1D4ED8]">
              <CheckCircle2 className="h-4 w-4" />
              <span>
                {stage === 'creating'
                  ? 'Creating workspace record in SQLite...'
                  : stage === 'analyzing'
                  ? 'Extracting ZIP safely, parsing Python AST, mapping controls & constructing traceability graph...'
                  : 'Verification complete! Opening results...'}
              </span>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700">
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-3 border-t border-slate-100 pt-5">
          <button
            type="submit"
            disabled={stage === 'creating' || stage === 'analyzing'}
            className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-5 py-2.5 text-sm font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-60 transition-colors cursor-pointer"
          >
            <Play className="h-4 w-4" />
            {stage === 'analyzing' || stage === 'creating' ? 'Running Security Analysis...' : 'Start Security Analysis'}
          </button>
        </div>
      </form>
    </div>
  );
}
