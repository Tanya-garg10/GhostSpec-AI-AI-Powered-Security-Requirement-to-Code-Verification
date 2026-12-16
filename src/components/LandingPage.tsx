import { useState } from 'react';
import { ArrowRight, CheckCircle2, FileSearch, GitBranch, ShieldCheck } from 'lucide-react';

interface LandingPageProps {
  onExploreDemo: () => void;
  onGetStarted: () => void;
}

export function LandingPage({ onExploreDemo, onGetStarted }: LandingPageProps) {
  const [heroImgFailed, setHeroImgFailed] = useState(false);

  return (
    <div className="min-h-screen bg-[#F9FAFB] text-[#0F172A]">
      {/* Strict 3-zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-slate-200/80 bg-white/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-8 px-6 py-4">
          <a
            href="#top"
            className="whitespace-nowrap shrink-0 text-lg font-bold tracking-tight text-[#0F172A]"
          >
            GhostSpec AI
          </a>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600">
            <a
              href="#how-it-works"
              className="whitespace-nowrap shrink-0 hover:text-[#0F172A] transition-colors"
            >
              How It Works
            </a>
            <a
              href="#capabilities"
              className="whitespace-nowrap shrink-0 hover:text-[#0F172A] transition-colors"
            >
              Capabilities
            </a>
            <a
              href="#workflow"
              className="whitespace-nowrap shrink-0 hover:text-[#0F172A] transition-colors"
            >
              Traceability
            </a>
            <button
              type="button"
              onClick={onExploreDemo}
              className="whitespace-nowrap shrink-0 hover:text-[#0F172A] transition-colors cursor-pointer"
            >
              Live Demo
            </button>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={onGetStarted}
              className="whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-4 py-2 text-sm font-semibold text-white hover:bg-[#1E40AF] transition-colors cursor-pointer"
            >
              Get Started
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {/* Hero Section */}
        <section className="mx-auto max-w-6xl px-6 pt-16 pb-20 lg:pt-20 lg:pb-24">
          <div className="grid grid-cols-1 items-stretch gap-12 lg:grid-cols-12">
            <div className="flex flex-col justify-center lg:col-span-6">
              <p className="text-xs font-semibold tracking-wide text-[#0284C7]">
                Secure SDLC Verification Platform
              </p>
              <h1
                className="mt-3 font-bold tracking-tight text-[#0F172A]"
                style={{ fontSize: 'clamp(2.25rem, 4vw, 3.35rem)', lineHeight: 1.1, textWrap: 'balance' }}
              >
                Build What You Promise. Secure What You Build.
              </h1>
              <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-600">
                GhostSpec AI verifies whether the security controls promised in your software requirement
                specifications actually exist in your source code—mapping every requirement to AST-verified
                implementation evidence, test coverage, and actionable security gaps.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={onGetStarted}
                  className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-5 py-3 text-sm font-semibold text-white hover:bg-[#1E40AF] transition-colors cursor-pointer"
                >
                  Start Verification Workspace
                  <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  onClick={onExploreDemo}
                  className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-5 py-3 text-sm font-semibold text-[#0F172A] hover:bg-slate-50 transition-colors cursor-pointer"
                >
                  Explore Demo Scan
                </button>
              </div>

              <div className="mt-8 flex flex-wrap items-center gap-3 text-xs text-slate-500">
                <span>Python AST &amp; Structural Scanners</span>
                <span aria-hidden="true">·</span>
                <span>Requirement-to-Code Traceability Graph</span>
                <span aria-hidden="true">·</span>
                <span>PDF &amp; JSON Audit Reports</span>
              </div>
            </div>

            <div className="lg:col-span-6 flex items-stretch">
              <div className="relative w-full overflow-hidden rounded-xl border border-slate-200 bg-white">
                {!heroImgFailed ? (
                  <img
                    src="/src/assets/images/hero_ghostspec_architecture_1797402196318.jpg"
                    alt="Architectural visualization linking security specification blueprints to source code modules"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="h-full w-full min-h-[280px] object-cover"
                  />
                ) : (
                  <div className="flex h-full min-h-[300px] flex-col items-center justify-center bg-gradient-to-br from-slate-50 to-blue-50/60 p-8 text-center">
                    <ShieldCheck className="h-12 w-12 text-[#1D4ED8]" />
                    <p className="mt-3 text-sm font-semibold text-[#0F172A]">
                      Requirement-to-Code Verification Engine
                    </p>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* How It Works */}
        <section id="how-it-works" className="border-t border-slate-200 bg-white py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <h2 className="text-2xl font-bold tracking-tight text-[#0F172A] sm:text-3xl">
                Three-Layer Verification Pipeline
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-slate-600">
                Instead of relying on superficial keyword matching or ungrounded AI summaries, GhostSpec AI
                connects what your specifications commit to, what your architecture enforces, and what your
                parsed AST actually implements.
              </p>
            </div>

            <div className="mt-12 grid grid-cols-1 gap-8 md:grid-cols-3">
              <div className="rounded-xl border border-slate-200 bg-[#F9FAFB] p-6">
                <p className="text-xs font-semibold text-[#0284C7]">01. Specification Intelligence</p>
                <h3 className="mt-2 text-lg font-semibold text-[#0F172A]">Extract Security Commitments</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600">
                  Ingest PDF or TXT Software Requirements Specifications, classify each requirement across nine
                  security domains, and establish concrete verification criteria.
                </p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-[#F9FAFB] p-6">
                <p className="text-xs font-semibold text-[#0284C7]">02. Static Code Inspection</p>
                <h3 className="mt-2 text-lg font-semibold text-[#0F172A]">Parse AST &amp; Detect Gaps</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600">
                  Safely extract ZIP repositories with path-traversal protection, parse Python AST and TS/JS
                  structures without executing untrusted code, and surface confirmed vulnerabilities.
                </p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-[#F9FAFB] p-6">
                <p className="text-xs font-semibold text-[#0284C7]">03. Traceability &amp; Reporting</p>
                <h3 className="mt-2 text-lg font-semibold text-[#0F172A]">Prove Compliance or Flag Risk</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600">
                  Construct an interactive graph from Requirement to Control, File, Code Evidence, and Test
                  assertions—classifying every promise as Implemented, Partial, Missing, or Needs Review.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Core Capabilities Asymmetric Bento */}
        <section id="capabilities" className="border-t border-slate-200 bg-[#F9FAFB] py-20">
          <div className="mx-auto max-w-6xl px-6">
            <h2 className="text-2xl font-bold tracking-tight text-[#0F172A] sm:text-3xl">
              Built for Security Engineering Teams
            </h2>

            <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="rounded-xl border border-slate-200 bg-white p-7 lg:col-span-7">
                <div className="flex items-center gap-3">
                  <GitBranch className="h-5 w-5 text-[#1D4ED8]" />
                  <h3 className="text-lg font-semibold text-[#0F172A]">
                    Evidence-First Traceability Graph
                  </h3>
                </div>
                <p className="mt-3 text-sm leading-relaxed text-slate-600">
                  Every node in the traceability graph maps directly to parsed symbols, line ranges, and
                  static scanner outputs. Selecting any node inspects the exact source snippet and test
                  coverage backing that security requirement.
                </p>
                <div className="mt-6 grid grid-cols-2 gap-4 border-t border-slate-100 pt-5 sm:grid-cols-4">
                  <div>
                    <p className="text-xs text-slate-500">Status</p>
                    <p className="mt-1 text-sm font-semibold text-emerald-700">Implemented</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Status</p>
                    <p className="mt-1 text-sm font-semibold text-amber-700">Partial</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Status</p>
                    <p className="mt-1 text-sm font-semibold text-red-700">Missing Evidence</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Status</p>
                    <p className="mt-1 text-sm font-semibold text-sky-700">Needs Review</p>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-7 lg:col-span-5">
                <div className="flex items-center gap-3">
                  <FileSearch className="h-5 w-5 text-[#0284C7]" />
                  <h3 className="text-lg font-semibold text-[#0F172A]">
                    Confirmed Findings vs. Hypotheses
                  </h3>
                </div>
                <p className="mt-3 text-sm leading-relaxed text-slate-600">
                  GhostSpec AI separates deterministic AST/static findings from AI-assisted architectural
                  hypotheses so engineers always know what was proven in code versus inferred for review.
                </p>
                <ul className="mt-5 space-y-2.5 text-sm text-slate-700">
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-[#1D4ED8]" />
                    <span>Zero fabrication of file paths or line numbers</span>
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-[#1D4ED8]" />
                    <span>Deterministic fallback when AI API is offline</span>
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-[#1D4ED8]" />
                    <span>Downloadable PDF and JSON compliance artifacts</span>
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </section>

        {/* Workflow Banner */}
        <section id="workflow" className="border-t border-slate-200 bg-white py-20">
          <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-8 px-6 lg:flex-row lg:items-center">
            <div className="max-w-2xl">
              <h2 className="text-2xl font-bold tracking-tight text-[#0F172A]">
                Inspect the FinVault Payment Gateway Demo Scan
              </h2>
              <p className="mt-2 text-sm leading-relaxed text-slate-600">
                Explore a live analysis run with real Python AST evidence—featuring implemented bcrypt and
                JWT controls, a partial RBAC gap, SQL injection risk, missing encryption at rest, and a
                manual SIEM logging review.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={onExploreDemo}
                className="whitespace-nowrap shrink-0 rounded-lg bg-[#0F172A] px-5 py-3 text-sm font-semibold text-white hover:bg-slate-800 transition-colors cursor-pointer"
              >
                Open Demo Analysis
              </button>
              <button
                type="button"
                onClick={onGetStarted}
                className="whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-5 py-3 text-sm font-semibold text-[#0F172A] hover:bg-slate-50 transition-colors cursor-pointer"
              >
                Create Account
              </button>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-200 bg-[#F9FAFB] py-8">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-4 px-6 text-xs text-slate-500 sm:flex-row sm:items-center">
          <span>GhostSpec AI · Secure SDLC Verification Platform</span>
          <span>Static AST analysis does not replace manual penetration testing or runtime controls.</span>
        </div>
      </footer>
    </div>
  );
}
