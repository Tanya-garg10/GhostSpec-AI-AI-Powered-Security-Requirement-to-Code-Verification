import { Fragment, useEffect, useState, type ReactNode } from 'react';
import { Send } from 'lucide-react';
import { apiClient } from '../api/client';
import type { RequirementRow } from '../types';

interface AssistantViewProps {
  projectId: string;
  projectName: string;
  requirements: RequirementRow[];
  initialPrompt?: string | null;
  initialRequirementCode?: string | null;
}

interface Message {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  provider?: 'gemini' | 'deterministic';
  refs?: Array<{ type: string; label: string }>;
}

function renderInlineFormatting(text: string): ReactNode[] {
  // Parse **bold**, __bold__, `code`, and single *italic* safely into React nodes
  const tokenRegex = /(\*\*[^*]+\*\*|__[^_]+__|`[^`]+`|\*[^*\n]+\*)/g;
  const parts = text.split(tokenRegex);
  return parts.filter(Boolean).map((part, idx) => {
    if ((part.startsWith('**') && part.endsWith('**')) || (part.startsWith('__') && part.endsWith('__'))) {
      return (
        <strong key={idx} className="font-semibold text-[#0F172A]">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith('`') && part.endsWith('`')) {
      return (
        <code
          key={idx}
          className="rounded bg-slate-200/75 px-1.5 py-0.5 font-mono text-[12px] font-medium text-[#0F172A]"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('*') && part.endsWith('*') && part.length > 2) {
      return (
        <em key={idx} className="italic text-slate-800">
          {part.slice(1, -1)}
        </em>
      );
    }
    // Strip any stray unclosed ** markers so raw asterisks never appear
    return <Fragment key={idx}>{part.replace(/\*\*/g, '')}</Fragment>;
  });
}

function FormattedAssistantMessage({ content }: { content: string }) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;
  let keyCounter = 0;

  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block ```...```
    if (trimmed.startsWith('```')) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        <pre
          key={`code-${keyCounter++}`}
          className="my-2 overflow-x-auto rounded-lg bg-[#0F172A] p-3 font-mono text-xs leading-relaxed text-slate-100"
        >
          <code>{codeLines.join('\n')}</code>
        </pre>
      );
      continue;
    }

    // Headings (#, ##, ###, ####)
    const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      const cleanHeading = headingMatch[2].replace(/\*\*/g, '').trim();
      blocks.push(
        <h4
          key={`h-${keyCounter++}`}
          className="border-b border-slate-200 pb-1.5 text-sm font-bold text-[#0F172A]"
        >
          {renderInlineFormatting(cleanHeading)}
        </h4>
      );
      i++;
      continue;
    }

    // Bullet list (-, *, •)
    if (/^[-*•]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*•]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*•]\s+/, ''));
        i++;
      }
      blocks.push(
        <ul key={`ul-${keyCounter++}`} className="space-y-1.5 pl-4 text-sm text-slate-700 list-disc marker:text-[#1D4ED8]">
          {items.map((item, idx) => (
            <li key={idx} className="leading-relaxed">
              {renderInlineFormatting(item)}
            </li>
          ))}
        </ul>
      );
      continue;
    }

    // Numbered list (1. , 2. )
    if (/^\d+[.)]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+[.)]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+[.)]\s+/, ''));
        i++;
      }
      blocks.push(
        <ol key={`ol-${keyCounter++}`} className="space-y-1.5 pl-5 text-sm text-slate-700 list-decimal marker:font-semibold marker:text-[#1D4ED8]">
          {items.map((item, idx) => (
            <li key={idx} className="leading-relaxed">
              {renderInlineFormatting(item)}
            </li>
          ))}
        </ol>
      );
      continue;
    }

    // Key-value section lines like "Why: ...", "**What Must Change:** ..." or "**How to Validate**: ..."
    const labelMatch = trimmed.match(/^(\*\*)?([A-Za-z][A-Za-z0-9 /&()-]{1,36})(\*\*)?:(\*\*)?(?:\s+(.*))?$/);
    if (labelMatch) {
      const label = labelMatch[2].trim();
      const rest = (labelMatch[5] || '').trim();
      blocks.push(
        <div key={`kv-${keyCounter++}`} className="text-sm leading-relaxed text-slate-700">
          <span className="font-semibold text-[#0F172A]">{label}:</span>
          {rest ? <> {renderInlineFormatting(rest)}</> : null}
        </div>
      );
      i++;
      continue;
    }

    // Standard paragraph
    blocks.push(
      <p key={`p-${keyCounter++}`} className="text-sm leading-relaxed text-slate-700">
        {renderInlineFormatting(trimmed)}
      </p>
    );
    i++;
  }

  return <div className="mt-2.5 space-y-2.5">{blocks}</div>;
}

export function AssistantView({
  projectId,
  projectName,
  requirements,
  initialPrompt,
  initialRequirementCode,
}: AssistantViewProps) {
  const [question, setQuestion] = useState(initialPrompt || '');
  const [reqCode, setReqCode] = useState(initialRequirementCode || '');
  const [messages, setMessages] = useState<Message[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialPrompt) setQuestion(initialPrompt);
    if (initialRequirementCode) setReqCode(initialRequirementCode);
  }, [initialPrompt, initialRequirementCode]);

  const ask = async (customQuestion?: string, customReq?: string) => {
    const q = (customQuestion ?? question).trim();
    if (!q) return;
    setError(null);
    setLoading(true);

    const userMsg: Message = {
      id: `u_${Date.now()}`,
      role: 'user',
      content: q,
    };
    setMessages((prev) => [...prev, userMsg]);
    if (!customQuestion) setQuestion('');

    try {
      const res = await apiClient.askAssistant(projectId, q, (customReq ?? reqCode) || undefined);
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: 'assistant',
          content: res.answer,
          provider: res.provider,
          refs: res.grounded_references,
        },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assistant request failed.');
    } finally {
      setLoading(false);
    }
  };

  const quickPrompts = [
    {
      label: 'Explain incomplete requirements',
      q: 'Why are the incomplete or partial requirements failing full verification, and what needs to change?',
    },
    {
      label: 'Inspect highest-severity gap',
      q: 'Which confirmed finding poses the highest risk, where is it located, and how do I validate the fix?',
    },
    {
      label: 'Review implemented evidence',
      q: 'Which requirements have verified code evidence and supporting test coverage?',
    },
  ];

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A]">AI Security Assistant</h1>
        <p className="mt-1 text-sm text-slate-600">
          Grounded strictly in stored analysis data for <span className="font-semibold text-[#0F172A]">{projectName}</span>.
          Never fabricates file paths or line numbers.
        </p>
      </div>

      {/* Controls */}
      <div className="flex flex-wrap items-center gap-3">
        <select
          value={reqCode}
          onChange={(e) => setReqCode(e.target.value)}
          aria-label="Focus requirement"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
        >
          <option value="">All Project Requirements</option>
          {requirements.map((r) => (
            <option key={r.id} value={r.req_code}>
              {r.req_code} · {r.category} ({r.status.replace(/_/g, ' ')})
            </option>
          ))}
        </select>

        {quickPrompts.map((item) => (
          <button
            key={item.label}
            type="button"
            disabled={loading}
            onClick={() => ask(item.q, reqCode)}
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Conversation */}
      <div className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="min-h-[300px] max-h-[460px] space-y-4 overflow-y-auto pr-1">
          {messages.length === 0 ? (
            <div className="flex h-64 flex-col items-center justify-center text-center">
              <p className="text-sm font-semibold text-[#0F172A]">Ask About Verified Evidence or Security Gaps</p>
              <p className="mt-1 max-w-md text-xs text-slate-500">
                Select a requirement or click a quick prompt above to inspect why a control is partial or missing,
                which source lines were matched, and how to validate remediation.
              </p>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-xl p-4 ${
                  msg.role === 'user'
                    ? 'ml-auto max-w-2xl bg-[#1D4ED8] text-white'
                    : 'border border-slate-200 bg-[#F9FAFB] text-[#0F172A]'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] opacity-80">
                  <span className="font-semibold">
                    {msg.role === 'user' ? 'Security Engineer' : 'GhostSpec Security Assistant'}
                  </span>
                  {msg.provider && <span>Grounded mode: {msg.provider}</span>}
                </div>
                {msg.role === 'user' ? (
                  <div className="mt-2 whitespace-pre-wrap text-sm leading-relaxed">{msg.content}</div>
                ) : (
                  <FormattedAssistantMessage content={msg.content} />
                )}
                {msg.refs && msg.refs.length > 0 && (
                  <div className="mt-3 border-t border-slate-200 pt-2 text-xs text-slate-600">
                    <span className="font-semibold">Referenced Artifacts: </span>
                    {msg.refs.map((r) => r.label).join(' · ')}
                  </div>
                )}
              </div>
            ))
          )}
          {loading && (
            <div className="rounded-xl border border-slate-200 bg-[#F9FAFB] p-4 text-xs text-slate-500">
              Querying stored requirement evidence and AST findings...
            </div>
          )}
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-xs text-red-700">
            {error}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            ask();
          }}
          className="mt-4 flex items-center gap-3 border-t border-slate-100 pt-4"
        >
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask why a requirement failed, what evidence exists, or how to test a fix..."
            className="flex-1 rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading || !question.trim()}
            className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-lg bg-[#1D4ED8] px-4 py-2.5 text-sm font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-60 transition-colors cursor-pointer"
          >
            <Send className="h-4 w-4" />
            Ask
          </button>
        </form>
      </div>
    </div>
  );
}
