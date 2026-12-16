import { EventEmitter } from 'events';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type Database from 'better-sqlite3';
import { recordAuditLog } from '../db/database.ts';
import { safeExtractZipToWorkspace } from '../security/zipSafe.ts';
import { ControlMapperEngine } from './controlMapper.ts';
import { GapDetector } from './gapDetector.ts';
import { analyzeRepository } from './repositoryAnalyzer.ts';
import { extractRequirementsWithFallback } from './requirementExtractor.ts';
import { RiskAnalyzer } from './riskAnalyzer.ts';
import { TraceabilityEngine } from './traceabilityEngine.ts';
import {
  detectSecurityDriftAndImpact,
  saveRepositorySnapshots,
  type DriftDetectionSummary,
} from './driftAnalyzer.ts';

export interface AnalysisStageEvent {
  runId: string;
  projectId: string;
  stage: 'PARSING' | 'ANALYZING' | 'MAPPING' | 'COMPLETED' | 'FAILED';
  message: string;
  timestamp: string;
}

export class AnalysisObserver extends EventEmitter {
  emitStage(event: AnalysisStageEvent): void {
    this.emit('stage', event);
  }
}

export interface RunAnalysisInput {
  db: Database.Database;
  projectId: string;
  userId: string;
  srsText: string;
  srsFilename: string;
  zipBuffer: Buffer;
  languages?: string[];
  observer?: AnalysisObserver;
}

export async function runAnalysisPipeline(input: RunAnalysisInput): Promise<{
  runId: string;
  durationMs: number;
  filesAnalyzed: number;
  totalRequirements: number;
  coverageScore: number;
  driftSummary: DriftDetectionSummary | null;
}> {
  const { db, projectId, userId, srsText, srsFilename, zipBuffer, languages, observer } = input;
  const startedAt = Date.now();
  const runId = `run_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO analysis_runs (id, project_id, status, started_at) VALUES (?, ?, ?, ?)`
  ).run(runId, projectId, 'PARSING', nowIso);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghostspec-scan-'));

  try {
    observer?.emitStage({
      runId,
      projectId,
      stage: 'PARSING',
      message: 'Extracting requirements and validating source ZIP archive...',
      timestamp: new Date().toISOString(),
    });

    const extraction = safeExtractZipToWorkspace(zipBuffer, tempDir, languages);
    const reqResult = await extractRequirementsWithFallback(srsText, srsFilename);

    db.prepare(`UPDATE analysis_runs SET status = ? WHERE id = ?`).run('ANALYZING', runId);
    observer?.emitStage({
      runId,
      projectId,
      stage: 'ANALYZING',
      message: `Analyzing ${extraction.safeFiles.length} source files with AST & structural rules...`,
      timestamp: new Date().toISOString(),
    });

    const repoAnalysis = await analyzeRepository(tempDir, extraction.safeFiles);

    db.prepare(`UPDATE analysis_runs SET status = ? WHERE id = ?`).run('MAPPING', runId);
    observer?.emitStage({
      runId,
      projectId,
      stage: 'MAPPING',
      message: 'Constructing requirement-to-code traceability graph and detecting gaps...',
      timestamp: new Date().toISOString(),
    });

    const controlMapper = new ControlMapperEngine();
    const mappings = controlMapper.mapRequirements(
      reqResult.requirements,
      repoAnalysis.symbols,
      repoAnalysis.staticFindings
    );

    const requirementIdsByCode = new Map<string, string>();
    const insertReqStmt = db.prepare(
      `INSERT INTO requirements (
        id, project_id, run_id, req_code, title, description, category, priority,
        source_reference, verification_criteria, status, confidence, rationale, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const insertEvStmt = db.prepare(
      `INSERT INTO code_evidence (
        id, project_id, run_id, requirement_id, file_path, symbol_name, symbol_type,
        line_start, line_end, snippet, evidence_type, control_name, confidence, explanation, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const reqCreatedAt = new Date().toISOString();
    for (const m of mappings) {
      const reqId = `req_${runId}_${m.requirement.req_code}_${Math.random().toString(36).slice(2, 6)}`;
      requirementIdsByCode.set(m.requirement.req_code, reqId);
      insertReqStmt.run(
        reqId,
        projectId,
        runId,
        m.requirement.req_code,
        m.requirement.title,
        m.requirement.description,
        m.requirement.category,
        m.requirement.priority,
        m.requirement.source_reference,
        m.requirement.verification_criteria,
        m.status,
        m.confidence,
        m.rationale,
        reqCreatedAt
      );

      for (const ev of m.evidence) {
        const evId = `ev_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
        insertEvStmt.run(
          evId,
          projectId,
          runId,
          reqId,
          ev.file_path,
          ev.symbol_name,
          ev.symbol_type,
          ev.line_start,
          ev.line_end,
          ev.snippet,
          ev.evidence_type,
          ev.control_name,
          ev.confidence,
          ev.explanation,
          reqCreatedAt
        );
      }
    }

    const traceabilityEngine = new TraceabilityEngine();
    const edges = traceabilityEngine.buildGraph(mappings, requirementIdsByCode);
    const insertEdgeStmt = db.prepare(
      `INSERT INTO traceability_relationships (
        id, project_id, run_id, source_node_id, source_type, source_label,
        target_node_id, target_type, target_label, relationship, metadata_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    for (const edge of edges) {
      insertEdgeStmt.run(
        edge.id,
        projectId,
        runId,
        edge.source_node_id,
        edge.source_type,
        edge.source_label,
        edge.target_node_id,
        edge.target_type,
        edge.target_label,
        edge.relationship,
        JSON.stringify(edge.metadata)
      );
    }

    const gapDetector = new GapDetector();
    const deterministicFindings = gapDetector.detectGaps(
      mappings,
      repoAnalysis.staticFindings,
      requirementIdsByCode
    );
    const aiHypotheses = await gapDetector.generateAiHypotheses(
      mappings,
      deterministicFindings,
      repoAnalysis.analyzedFiles
    );

    // Attach requirement_id to AI hypotheses if req code matches
    const allFindings = [...deterministicFindings, ...aiHypotheses].map((f) => ({
      ...f,
      requirement_id:
        f.requirement_id ??
        (f.requirement_code ? requirementIdsByCode.get(f.requirement_code) ?? null : null),
    }));

    const insertFindingStmt = db.prepare(
      `INSERT INTO security_findings (
        id, project_id, run_id, finding_code, requirement_id, category, severity, origin,
        rule_id, file_path, line_start, line_end, snippet, explanation, confidence,
        remediation, validation_test, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    for (const f of allFindings) {
      const fId = `fnd_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      insertFindingStmt.run(
        fId,
        projectId,
        runId,
        f.finding_code,
        f.requirement_id,
        f.category,
        f.severity,
        f.origin,
        f.rule_id,
        f.file_path,
        f.line_start,
        f.line_end,
        f.snippet,
        f.explanation,
        f.confidence,
        f.remediation,
        f.validation_test,
        reqCreatedAt
      );
    }

    const riskAnalyzer = new RiskAnalyzer();
    const summary = riskAnalyzer.summarize(mappings, allFindings);

    const limitations = [...repoAnalysis.limitations];
    if (reqResult.note) {
      limitations.push(reqResult.note);
    }
    if (extraction.ignoredCount > 0) {
      limitations.push(
        `Ignored ${extraction.ignoredCount} non-source, vendor, build, or binary entries (e.g. node_modules, .git, __pycache__).`
      );
    }

    const durationMs = Math.max(1, Date.now() - startedAt);
    const completedAt = new Date().toISOString();

    db.prepare(
      `UPDATE analysis_runs SET
        status = ?, completed_at = ?, duration_ms = ?, files_analyzed = ?,
        total_requirements = ?, implemented_count = ?, partial_count = ?,
        missing_count = ?, review_count = ?, coverage_score = ?,
        ai_provider = ?, semgrep_available = ?, limitations_json = ?, summary_json = ?
       WHERE id = ?`
    ).run(
      'COMPLETED',
      completedAt,
      durationMs,
      repoAnalysis.analyzedFiles.length,
      summary.totalRequirements,
      summary.implementedCount,
      summary.partialCount,
      summary.missingCount,
      summary.reviewCount,
      summary.coverageScore,
      reqResult.provider,
      repoAnalysis.semgrepAvailable ? 1 : 0,
      JSON.stringify(limitations),
      JSON.stringify({
        severityDistribution: summary.severityDistribution,
        categoryBreakdown: summary.categoryBreakdown,
        analyzedFiles: repoAnalysis.analyzedFiles,
      }),
      runId
    );

    saveRepositorySnapshots(db, projectId, runId, extraction.safeFiles, repoAnalysis.symbols);

    const driftSummary = await detectSecurityDriftAndImpact({
      db,
      projectId,
      userId,
      currentRunId: runId,
      currentFiles: extraction.safeFiles,
      currentSymbols: repoAnalysis.symbols,
      currentFindings: allFindings,
    });

    const finalRunRow = db
      .prepare('SELECT coverage_score FROM analysis_runs WHERE id = ?')
      .get(runId) as { coverage_score: number } | undefined;
    const finalCoverage = finalRunRow?.coverage_score ?? summary.coverageScore;

    db.prepare(`UPDATE projects SET updated_at = ? WHERE id = ?`).run(completedAt, projectId);

    recordAuditLog(db, {
      userId,
      action: 'ANALYSIS_COMPLETED',
      resourceType: 'analysis_run',
      resourceId: runId,
      details: {
        projectId,
        filesAnalyzed: repoAnalysis.analyzedFiles.length,
        totalRequirements: summary.totalRequirements,
        coverageScore: finalCoverage,
        durationMs,
        driftDetected: Boolean(driftSummary && driftSummary.changedFilesCount > 0),
      },
    });

    observer?.emitStage({
      runId,
      projectId,
      stage: 'COMPLETED',
      message: 'Security verification and traceability analysis complete.',
      timestamp: completedAt,
    });

    return {
      runId,
      durationMs,
      filesAnalyzed: repoAnalysis.analyzedFiles.length,
      totalRequirements: summary.totalRequirements,
      coverageScore: finalCoverage,
      driftSummary,
    };
  } catch (err) {
    db.prepare(`UPDATE analysis_runs SET status = ?, completed_at = ? WHERE id = ?`).run(
      'FAILED',
      new Date().toISOString(),
      runId
    );
    observer?.emitStage({
      runId,
      projectId,
      stage: 'FAILED',
      message: err instanceof Error ? err.message : 'Analysis pipeline failed.',
      timestamp: new Date().toISOString(),
    });
    throw err;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}
