import { GoogleGenAI } from '@google/genai';
import type Database from 'better-sqlite3';

export interface AssistantResponse {
  answer: string;
  provider: 'gemini' | 'deterministic';
  grounded_references: Array<{
    type: 'requirement' | 'file' | 'finding';
    label: string;
  }>;
}

export async function answerSecurityQuestion(
  db: Database.Database,
  projectId: string,
  question: string,
  requirementCode?: string
): Promise<AssistantResponse> {
  const project = db.prepare('SELECT id, name, description FROM projects WHERE id = ?').get(projectId) as
    | { id: string; name: string; description: string }
    | undefined;
  if (!project) {
    throw new Error('Project not found.');
  }

  const run = db
    .prepare('SELECT * FROM analysis_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT 1')
    .get(projectId) as Record<string, unknown> | undefined;

  if (!run) {
    return {
      answer:
        'This project has not been analyzed yet. Upload a requirements document and source-code ZIP archive, then start an analysis to inspect code evidence.',
      provider: 'deterministic',
      grounded_references: [],
    };
  }

  const reqs = db
    .prepare('SELECT * FROM requirements WHERE run_id = ? ORDER BY req_code ASC')
    .all(String(run.id)) as Array<Record<string, unknown>>;

  const evidence = db
    .prepare('SELECT * FROM code_evidence WHERE run_id = ?')
    .all(String(run.id)) as Array<Record<string, unknown>>;

  const findings = db
    .prepare('SELECT * FROM security_findings WHERE run_id = ?')
    .all(String(run.id)) as Array<Record<string, unknown>>;

  const latestDrift = db
    .prepare('SELECT id, changed_files_count, impacted_requirements_count, new_findings_count, resolved_findings_count, created_at FROM drift_reports WHERE project_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(projectId) as Record<string, unknown> | undefined;

  const targetReq = requirementCode
    ? reqs.find((r) => String(r.req_code).toLowerCase() === requirementCode.toLowerCase())
    : reqs.find((r) => question.toLowerCase().includes(String(r.req_code).toLowerCase()));

  const groundedContext = {
    project_name: project.name,
    coverage_score: run.coverage_score,
    files_analyzed: run.files_analyzed,
    latest_drift: latestDrift || null,
    focused_requirement: targetReq
      ? {
          req_code: targetReq.req_code,
          title: targetReq.title,
          category: targetReq.category,
          status: targetReq.status,
          rationale: targetReq.rationale,
          verification_criteria: targetReq.verification_criteria,
          evidence: evidence
            .filter((e) => e.requirement_id === targetReq.id)
            .map((e) => ({
              file_path: e.file_path,
              symbol_name: e.symbol_name,
              lines: `${e.line_start}-${e.line_end}`,
              snippet: String(e.snippet).slice(0, 350),
            })),
        }
      : null,
    all_requirements: reqs.map((r) => ({
      req_code: r.req_code,
      title: r.title,
      category: r.category,
      status: r.status,
      rationale: r.rationale,
    })),
    findings: findings.map((f) => ({
      finding_code: f.finding_code,
      rule_id: f.rule_id,
      severity: f.severity,
      origin: f.origin,
      file_path: f.file_path,
      lines: `${f.line_start}-${f.line_end}`,
      explanation: f.explanation,
      remediation: f.remediation,
      validation_test: f.validation_test,
    })),
  };

  const refs: AssistantResponse['grounded_references'] = [];
  if (targetReq) {
    refs.push({ type: 'requirement', label: `${targetReq.req_code} (${targetReq.status})` });
    for (const ev of evidence.filter((e) => e.requirement_id === targetReq.id).slice(0, 4)) {
      refs.push({ type: 'file', label: `${ev.file_path}:${ev.line_start}-${ev.line_end}` });
    }
  } else {
    for (const f of findings.slice(0, 4)) {
      refs.push({ type: 'finding', label: `${f.finding_code} · ${f.file_path}:${f.line_start}` });
    }
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (apiKey && apiKey !== 'MY_GEMINI_API_KEY') {
    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        system_instruction:
          'You are the GhostSpec AI Security Assistant. Answer concisely and technically using ONLY the provided grounded project analysis JSON. Structure your response cleanly into clear labeled sections (Summary:, Why:, Code Evidence:, What Must Change:, How to Validate:) and bullet items rather than wrapping text in raw **asterisks**. NEVER fabricate file paths, symbols, or line numbers absent from the JSON.',
        input: `Question: ${question}\n\nGrounded Project Context:\n${JSON.stringify(groundedContext)}`,
        generation_config: { thinking_level: 'low' },
        store: false,
      });

      if (interaction.output_text?.trim()) {
        return {
          answer: interaction.output_text.trim(),
          provider: 'gemini',
          grounded_references: refs,
        };
      }
    } catch {
      // Fall through to deterministic grounded answer
    }
  }

  // Deterministic grounded fallback using exact stored records
  const lines: string[] = [];
  if (targetReq) {
    const reqEv = evidence.filter((e) => e.requirement_id === targetReq.id);
    const reqFindings = findings.filter((f) => f.requirement_id === targetReq.id);

    lines.push(
      `### ${targetReq.req_code} (${targetReq.category}) — Status: ${String(targetReq.status).replace(/_/g, ' ')}`
    );
    lines.push(`Why: ${targetReq.rationale}`);
    if (reqEv.length > 0) {
      lines.push(
        `Code Evidence Found:\n${reqEv
          .map((e) => `- ${e.file_path}:${e.line_start}-${e.line_end} (\`${e.symbol_name}\`)`)
          .join('\n')}`
      );
    } else {
      lines.push('Code Evidence Found: None detected across the analyzed source files.');
    }
    if (reqFindings.length > 0) {
      const primary = reqFindings[0];
      lines.push(`What Must Change: ${primary.remediation}`);
      lines.push(`How to Validate: ${primary.validation_test}`);
    } else {
      lines.push(`Verification Criteria: ${targetReq.verification_criteria}`);
    }
  } else {
    lines.push(
      `### ${project.name} Security Posture (${run.coverage_score}% coverage across ${run.total_requirements} requirements)`
    );
    const incomplete = reqs.filter((r) => r.status !== 'IMPLEMENTED');
    if (incomplete.length > 0) {
      lines.push(
        `Incomplete / Flagged Requirements:\n${incomplete
          .map((r) => `- ${r.req_code} (${r.category}): ${String(r.status).replace(/_/g, ' ')}`)
          .join('\n')}`
      );
    }
    if (latestDrift) {
      lines.push(
        `Latest Drift Impact: ${latestDrift.changed_files_count} changed file(s), ${latestDrift.impacted_requirements_count} impacted requirement(s), ${latestDrift.new_findings_count} new finding(s), and ${latestDrift.resolved_findings_count} resolved finding(s).`
      );
    }
    if (findings.length > 0) {
      const top = findings[0];
      lines.push(
        `Highest-Priority Finding: ${top.finding_code} [${top.severity}] in \`${top.file_path}:${top.line_start}\` — ${top.explanation}`
      );
      lines.push(`Recommended Fix: ${top.remediation}`);
      lines.push(`Validation Test: ${top.validation_test}`);
    }
  }

  return {
    answer: lines.join('\n\n'),
    provider: 'deterministic',
    grounded_references: refs,
  };
}
