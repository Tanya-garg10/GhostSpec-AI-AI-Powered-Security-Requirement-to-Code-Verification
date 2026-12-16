import PDFDocument from 'pdfkit';
import type Database from 'better-sqlite3';

export interface FullReportPayload {
  generated_at: string;
  platform: string;
  project: {
    id: string;
    name: string;
    description: string;
    languages: string[];
    is_demo: boolean;
  };
  analysis_run: {
    id: string;
    status: string;
    started_at: string;
    completed_at: string | null;
    duration_ms: number;
    files_analyzed: number;
    ai_provider: string;
    semgrep_available: boolean;
  };
  requirements_summary: {
    total: number;
    implemented: number;
    partial: number;
    missing_evidence: number;
    needs_review: number;
    revalidation_required: number;
    coverage_score: number;
  };
  severity_distribution: Record<string, number>;
  requirements: Array<{
    req_code: string;
    title: string;
    description: string;
    category: string;
    priority: string;
    status: string;
    confidence: string;
    source_reference: string;
    verification_criteria: string;
    rationale: string;
    evidence: Array<{
      file_path: string;
      symbol_name: string;
      line_start: number;
      line_end: number;
      evidence_type: string;
    }>;
  }>;
  traceability_results: Array<{
    source_label: string;
    source_type: string;
    relationship: string;
    target_label: string;
    target_type: string;
  }>;
  security_findings: Array<{
    finding_code: string;
    origin: string;
    severity: string;
    category: string;
    rule_id: string;
    file_path: string;
    line_start: number;
    line_end: number;
    explanation: string;
    confidence: string;
    remediation: string;
    validation_test: string;
  }>;
  remediation_recommendations: Array<{
    finding_code: string;
    severity: string;
    remediation: string;
    validation_test: string;
  }>;
  analysis_limitations: string[];
}

export function buildJsonReport(db: Database.Database, projectId: string, runId?: string): FullReportPayload | null {
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId) as
    | {
        id: string;
        name: string;
        description: string;
        languages_json: string;
        is_demo: number;
      }
    | undefined;
  if (!project) return null;

  const run = (
    runId
      ? db.prepare('SELECT * FROM analysis_runs WHERE id = ? AND project_id = ?').get(runId, projectId)
      : db
          .prepare('SELECT * FROM analysis_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT 1')
          .get(projectId)
  ) as
    | {
        id: string;
        status: string;
        started_at: string;
        completed_at: string | null;
        duration_ms: number;
        files_analyzed: number;
        total_requirements: number;
        implemented_count: number;
        partial_count: number;
        missing_count: number;
        review_count: number;
        revalidation_count?: number;
        coverage_score: number;
        ai_provider: string;
        semgrep_available: number;
        limitations_json: string;
        summary_json: string;
      }
    | undefined;

  if (!run) return null;

  const reqRows = db
    .prepare('SELECT * FROM requirements WHERE run_id = ? ORDER BY req_code ASC')
    .all(run.id) as Array<Record<string, unknown>>;

  const evRows = db
    .prepare('SELECT * FROM code_evidence WHERE run_id = ?')
    .all(run.id) as Array<Record<string, unknown>>;

  const findingRows = db
    .prepare('SELECT * FROM security_findings WHERE run_id = ? ORDER BY severity ASC, finding_code ASC')
    .all(run.id) as Array<Record<string, unknown>>;

  const traceRows = db
    .prepare('SELECT * FROM traceability_relationships WHERE run_id = ?')
    .all(run.id) as Array<Record<string, unknown>>;

  const summaryParsed = JSON.parse(run.summary_json || '{}') as {
    severityDistribution?: Record<string, number>;
  };

  const requirements = reqRows.map((r) => ({
    req_code: String(r.req_code),
    title: String(r.title),
    description: String(r.description),
    category: String(r.category),
    priority: String(r.priority),
    status: String(r.status),
    confidence: String(r.confidence),
    source_reference: String(r.source_reference),
    verification_criteria: String(r.verification_criteria),
    rationale: String(r.rationale),
    evidence: evRows
      .filter((e) => e.requirement_id === r.id)
      .map((e) => ({
        file_path: String(e.file_path),
        symbol_name: String(e.symbol_name),
        line_start: Number(e.line_start),
        line_end: Number(e.line_end),
        evidence_type: String(e.evidence_type),
      })),
  }));

  const security_findings = findingRows.map((f) => ({
    finding_code: String(f.finding_code),
    origin: String(f.origin),
    severity: String(f.severity),
    category: String(f.category),
    rule_id: String(f.rule_id),
    file_path: String(f.file_path),
    line_start: Number(f.line_start),
    line_end: Number(f.line_end),
    explanation: String(f.explanation),
    confidence: String(f.confidence),
    remediation: String(f.remediation),
    validation_test: String(f.validation_test),
  }));

  return {
    generated_at: new Date().toISOString(),
    platform: 'GhostSpec AI — Secure SDLC Verification',
    project: {
      id: project.id,
      name: project.name,
      description: project.description,
      languages: JSON.parse(project.languages_json || '["python"]'),
      is_demo: Boolean(project.is_demo),
    },
    analysis_run: {
      id: run.id,
      status: run.status,
      started_at: run.started_at,
      completed_at: run.completed_at,
      duration_ms: run.duration_ms,
      files_analyzed: run.files_analyzed,
      ai_provider: run.ai_provider,
      semgrep_available: Boolean(run.semgrep_available),
    },
    requirements_summary: {
      total: run.total_requirements,
      implemented: run.implemented_count,
      partial: run.partial_count,
      missing_evidence: run.missing_count,
      needs_review: run.review_count,
      revalidation_required: run.revalidation_count || 0,
      coverage_score: run.coverage_score,
    },
    severity_distribution: summaryParsed.severityDistribution || {},
    requirements,
    traceability_results: traceRows.map((t) => ({
      source_label: String(t.source_label),
      source_type: String(t.source_type),
      relationship: String(t.relationship),
      target_label: String(t.target_label),
      target_type: String(t.target_type),
    })),
    security_findings,
    remediation_recommendations: security_findings.map((f) => ({
      finding_code: f.finding_code,
      severity: f.severity,
      remediation: f.remediation,
      validation_test: f.validation_test,
    })),
    analysis_limitations: JSON.parse(run.limitations_json || '[]'),
  };
}

export async function generatePdfReport(payload: FullReportPayload): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 48, size: 'A4' });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header
    doc.fillColor('#0F172A').fontSize(20).text('GhostSpec AI — Security Verification Report');
    doc.fontSize(10).fillColor('#475569').text('Build What You Promise. Secure What You Build.');
    doc.moveDown(0.8);

    // Project Meta
    doc
      .fontSize(12)
      .fillColor('#0F172A')
      .text(`Project: ${payload.project.name}${payload.project.is_demo ? ' (Demo Analysis)' : ''}`);
    doc.fontSize(10).fillColor('#334155').text(payload.project.description || 'No description provided.');
    doc.text(
      `Run ID: ${payload.analysis_run.id} · Files Analyzed: ${payload.analysis_run.files_analyzed} · Duration: ${payload.analysis_run.duration_ms} ms · Generated: ${payload.generated_at}`
    );
    doc.moveDown(1);

    // Summary Box
    doc.fontSize(13).fillColor('#0F172A').text('1. Executive Summary & Coverage');
    doc.moveDown(0.3);
    const s = payload.requirements_summary;
    doc
      .fontSize(10)
      .fillColor('#1E293B')
      .text(
        `Overall Coverage: ${s.coverage_score}% | Total Requirements: ${s.total} | Implemented: ${s.implemented} | Partial: ${s.partial} | Missing Evidence: ${s.missing_evidence} | Needs Review: ${s.needs_review} | Revalidation Required: ${s.revalidation_required}`
      );
    doc.text(
      `Severity Distribution: CRITICAL=${payload.severity_distribution.CRITICAL || 0}, HIGH=${payload.severity_distribution.HIGH || 0}, MEDIUM=${payload.severity_distribution.MEDIUM || 0}, LOW=${payload.severity_distribution.LOW || 0}`
    );
    doc.moveDown(1);

    // Requirements Traceability
    doc.fontSize(13).fillColor('#0F172A').text('2. Requirement-to-Code Verification');
    doc.moveDown(0.4);
    for (const req of payload.requirements) {
      doc
        .fontSize(10)
        .fillColor('#0F172A')
        .text(`[${req.status}] ${req.req_code} — ${req.title} (${req.category}, ${req.priority})`);
      doc.fontSize(9).fillColor('#475569').text(`Rationale: ${req.rationale}`);
      if (req.evidence.length > 0) {
        doc.text(
          `Evidence: ${req.evidence
            .map((e) => `${e.file_path}:${e.line_start}-${e.line_end} (${e.symbol_name})`)
            .join(', ')}`
        );
      }
      doc.moveDown(0.4);
    }
    doc.moveDown(0.6);

    // Findings
    doc.fontSize(13).fillColor('#0F172A').text('3. Security Gap Findings & Remediation');
    doc.moveDown(0.4);
    if (payload.security_findings.length === 0) {
      doc.fontSize(10).fillColor('#334155').text('No security gaps detected.');
    } else {
      for (const f of payload.security_findings) {
        const originLabel = f.origin === 'CONFIRMED_SCANNER' ? 'Confirmed Scanner' : 'AI Hypothesis';
        doc
          .fontSize(10)
          .fillColor('#0F172A')
          .text(`${f.finding_code} [${f.severity} · ${originLabel}] ${f.rule_id} — ${f.file_path}:${f.line_start}`);
        doc.fontSize(9).fillColor('#334155').text(`Finding: ${f.explanation}`);
        doc.text(`Remediation: ${f.remediation}`);
        doc.text(`Validation Test: ${f.validation_test}`);
        doc.moveDown(0.5);
      }
    }

    // Limitations
    doc.moveDown(0.6);
    doc.fontSize(13).fillColor('#0F172A').text('4. Analysis Scope & Limitations');
    doc.moveDown(0.3);
    for (const lim of payload.analysis_limitations) {
      doc.fontSize(9).fillColor('#475569').text(`• ${lim}`);
    }

    doc.end();
  });
}
