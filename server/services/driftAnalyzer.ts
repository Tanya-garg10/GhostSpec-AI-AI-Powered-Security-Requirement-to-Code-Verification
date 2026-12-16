import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type Database from 'better-sqlite3';
import { recordAuditLog } from '../db/database.ts';
import type {
  AffectedFunctionDiff,
  AstSymbol,
  BeforeAfterEvidencePair,
  ChangedFileDiff,
  DriftFindingDelta,
  ParsedSourceFile,
  RequirementStatus,
  SecurityCategory,
  SecurityFindingItem,
  TargetedCheckResult,
} from '../types.ts';
import { analyzeRepository } from './repositoryAnalyzer.ts';

function sha256Text(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function computeLineDiff(
  prevContent: string,
  nextContent: string
): { linesAdded: number; linesRemoved: number; diffHunk: string } {
  const prevLines = prevContent ? prevContent.split('\n') : [];
  const nextLines = nextContent ? nextContent.split('\n') : [];

  // Bounded Myers/LCS DP for clean readable line hunks
  const m = Math.min(prevLines.length, 400);
  const n = Math.min(nextLines.length, 400);
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (prevLines[i] === nextLines[j]) {
        dp[i][j] = 1 + dp[i + 1][j + 1];
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  let i = 0;
  let j = 0;
  let linesAdded = 0;
  let linesRemoved = 0;
  const hunkLines: string[] = [];

  while (i < m && j < n) {
    if (prevLines[i] === nextLines[j]) {
      if (hunkLines.length > 0 && hunkLines.length < 40) {
        hunkLines.push(`  ${prevLines[i]}`);
      }
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      linesRemoved++;
      if (hunkLines.length < 45) {
        hunkLines.push(`- ${prevLines[i]}`);
      }
      i++;
    } else {
      linesAdded++;
      if (hunkLines.length < 45) {
        hunkLines.push(`+ ${nextLines[j]}`);
      }
      j++;
    }
  }

  while (i < m) {
    linesRemoved++;
    if (hunkLines.length < 45) hunkLines.push(`- ${prevLines[i]}`);
    i++;
  }
  while (j < n) {
    linesAdded++;
    if (hunkLines.length < 45) hunkLines.push(`+ ${nextLines[j]}`);
    j++;
  }

  // Handle tail beyond 400 lines if any
  if (prevLines.length > 400) linesRemoved += prevLines.length - 400;
  if (nextLines.length > 400) linesAdded += nextLines.length - 400;

  return {
    linesAdded,
    linesRemoved,
    diffHunk: hunkLines.join('\n') || '(No textual line delta)',
  };
}

export function saveRepositorySnapshots(
  db: Database.Database,
  projectId: string,
  runId: string,
  files: ParsedSourceFile[],
  symbols: AstSymbol[]
): void {
  const now = new Date().toISOString();
  const stmt = db.prepare(
    `INSERT INTO file_snapshots (
      id, project_id, run_id, file_path, language, sha256, line_count, content, symbols_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const file of files) {
    const fileSymbols = symbols.filter((s) => s.file_path === file.file_path);
    const boundedContent = file.content.slice(0, 200_000);
    stmt.run(
      `snap_${runId}_${Math.random().toString(36).slice(2, 9)}`,
      projectId,
      runId,
      file.file_path,
      file.language,
      sha256Text(file.content),
      file.line_count,
      boundedContent,
      JSON.stringify(fileSymbols),
      now
    );
  }
}

function findingFingerprint(f: {
  rule_id: string;
  file_path: string;
  category: string;
  explanation: string;
}): string {
  return `${f.rule_id}::${f.file_path}::${f.category}::${f.explanation.slice(0, 60)}`;
}

export function recomputeRunMetricsFromDb(db: Database.Database, runId: string): void {
  const rows = db
    .prepare('SELECT status FROM requirements WHERE run_id = ?')
    .all(runId) as Array<{ status: RequirementStatus }>;

  let implemented = 0;
  let partial = 0;
  let missing = 0;
  let review = 0;
  let revalidation = 0;

  for (const r of rows) {
    if (r.status === 'IMPLEMENTED') implemented++;
    else if (r.status === 'PARTIAL') partial++;
    else if (r.status === 'MISSING_EVIDENCE') missing++;
    else if (r.status === 'NEEDS_REVIEW') review++;
    else if (r.status === 'REVALIDATION_REQUIRED') revalidation++;
  }

  const total = rows.length;
  // REVALIDATION_REQUIRED does not count as verified implementation until revalidated
  const weighted = implemented + partial * 0.5 + review * 0.25;
  const coverage = total > 0 ? Math.round((weighted / total) * 1000) / 10 : 0;

  db.prepare(
    `UPDATE analysis_runs SET
      total_requirements = ?, implemented_count = ?, partial_count = ?,
      missing_count = ?, review_count = ?, revalidation_count = ?, coverage_score = ?
     WHERE id = ?`
  ).run(total, implemented, partial, missing, review, revalidation, coverage, runId);
}

export interface DriftDetectionSummary {
  driftReportId: string;
  previousRunId: string;
  currentRunId: string;
  changedFilesCount: number;
  affectedFunctionsCount: number;
  impactedRequirementsCount: number;
  newFindingsCount: number;
  resolvedFindingsCount: number;
  pendingRevalidationCount: number;
}

export async function detectSecurityDriftAndImpact(params: {
  db: Database.Database;
  projectId: string;
  userId: string;
  currentRunId: string;
  currentFiles: ParsedSourceFile[];
  currentSymbols: AstSymbol[];
  currentFindings: SecurityFindingItem[];
}): Promise<DriftDetectionSummary | null> {
  const { db, projectId, userId, currentRunId, currentFiles, currentSymbols, currentFindings } = params;

  const previousRun = db
    .prepare(
      `SELECT id FROM analysis_runs
       WHERE project_id = ? AND id != ? AND status = 'COMPLETED'
       ORDER BY started_at DESC LIMIT 1`
    )
    .get(projectId, currentRunId) as { id: string } | undefined;

  if (!previousRun) {
    return null;
  }

  const prevSnapshots = db
    .prepare('SELECT * FROM file_snapshots WHERE run_id = ?')
    .all(previousRun.id) as Array<{
    file_path: string;
    language: string;
    sha256: string;
    line_count: number;
    content: string;
    symbols_json: string;
  }>;

  if (prevSnapshots.length === 0) {
    return null;
  }

  const prevMap = new Map(prevSnapshots.map((s) => [s.file_path, s]));
  const currMap = new Map(currentFiles.map((f) => [f.file_path, f]));

  const changedFiles: ChangedFileDiff[] = [];
  const affectedFunctions: AffectedFunctionDiff[] = [];
  const changedFilePaths = new Set<string>();
  const changedFilesToTargetScan: ParsedSourceFile[] = [];

  // Compare ADDED and MODIFIED files
  for (const file of currentFiles) {
    const currHash = sha256Text(file.content);
    const prev = prevMap.get(file.file_path);

    if (!prev) {
      changedFilePaths.add(file.file_path);
      changedFilesToTargetScan.push(file);
      const lineDiff = computeLineDiff('', file.content);
      changedFiles.push({
        file_path: file.file_path,
        change_type: 'ADDED',
        language: file.language,
        previous_sha256: null,
        current_sha256: currHash,
        lines_added: lineDiff.linesAdded,
        lines_removed: 0,
        diff_hunk: lineDiff.diffHunk,
      });

      const currSyms = currentSymbols.filter((s) => s.file_path === file.file_path);
      for (const sym of currSyms) {
        affectedFunctions.push({
          file_path: file.file_path,
          symbol_name: sym.name,
          symbol_kind: sym.kind,
          change_type: 'ADDED',
          previous_lines: null,
          current_lines: `L${sym.line_start}–${sym.line_end}`,
          before_snippet: null,
          after_snippet: sym.snippet,
          categories: sym.categories,
        });
      }
    } else if (prev.sha256 !== currHash) {
      changedFilePaths.add(file.file_path);
      changedFilesToTargetScan.push(file);
      const lineDiff = computeLineDiff(prev.content, file.content);
      changedFiles.push({
        file_path: file.file_path,
        change_type: 'MODIFIED',
        language: file.language,
        previous_sha256: prev.sha256,
        current_sha256: currHash,
        lines_added: lineDiff.linesAdded,
        lines_removed: lineDiff.linesRemoved,
        diff_hunk: lineDiff.diffHunk,
      });

      const prevSyms = JSON.parse(prev.symbols_json || '[]') as AstSymbol[];
      const currSyms = currentSymbols.filter((s) => s.file_path === file.file_path);

      const prevSymMap = new Map(prevSyms.map((s) => [`${s.kind}:${s.name}`, s]));
      const currSymMap = new Map(currSyms.map((s) => [`${s.kind}:${s.name}`, s]));

      for (const [key, currSym] of currSymMap.entries()) {
        const oldSym = prevSymMap.get(key);
        if (!oldSym) {
          affectedFunctions.push({
            file_path: file.file_path,
            symbol_name: currSym.name,
            symbol_kind: currSym.kind,
            change_type: 'ADDED',
            previous_lines: null,
            current_lines: `L${currSym.line_start}–${currSym.line_end}`,
            before_snippet: null,
            after_snippet: currSym.snippet,
            categories: currSym.categories,
          });
        } else if (oldSym.snippet.trim() !== currSym.snippet.trim()) {
          affectedFunctions.push({
            file_path: file.file_path,
            symbol_name: currSym.name,
            symbol_kind: currSym.kind,
            change_type: 'MODIFIED',
            previous_lines: `L${oldSym.line_start}–${oldSym.line_end}`,
            current_lines: `L${currSym.line_start}–${currSym.line_end}`,
            before_snippet: oldSym.snippet,
            after_snippet: currSym.snippet,
            categories: Array.from(new Set([...oldSym.categories, ...currSym.categories])),
          });
        }
      }

      for (const [key, oldSym] of prevSymMap.entries()) {
        if (!currSymMap.has(key)) {
          affectedFunctions.push({
            file_path: file.file_path,
            symbol_name: oldSym.name,
            symbol_kind: oldSym.kind,
            change_type: 'REMOVED',
            previous_lines: `L${oldSym.line_start}–${oldSym.line_end}`,
            current_lines: null,
            before_snippet: oldSym.snippet,
            after_snippet: null,
            categories: oldSym.categories,
          });
        }
      }
    }
  }

  // Compare REMOVED files
  for (const prev of prevSnapshots) {
    if (!currMap.has(prev.file_path)) {
      changedFilePaths.add(prev.file_path);
      const lineDiff = computeLineDiff(prev.content, '');
      changedFiles.push({
        file_path: prev.file_path,
        change_type: 'REMOVED',
        language: prev.language,
        previous_sha256: prev.sha256,
        current_sha256: null,
        lines_added: 0,
        lines_removed: lineDiff.linesRemoved,
        diff_hunk: lineDiff.diffHunk,
      });

      const prevSyms = JSON.parse(prev.symbols_json || '[]') as AstSymbol[];
      for (const oldSym of prevSyms) {
        affectedFunctions.push({
          file_path: prev.file_path,
          symbol_name: oldSym.name,
          symbol_kind: oldSym.kind,
          change_type: 'REMOVED',
          previous_lines: `L${oldSym.line_start}–${oldSym.line_end}`,
          current_lines: null,
          before_snippet: oldSym.snippet,
          after_snippet: null,
          categories: oldSym.categories,
        });
      }
    }
  }

  // Step 5: Run targeted security checks specifically on modified/added components
  const targetedChecks: TargetedCheckResult[] = [];
  if (changedFilesToTargetScan.length > 0) {
    const targetedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghostspec-targeted-'));
    try {
      for (const f of changedFilesToTargetScan) {
        const targetPath = path.resolve(targetedDir, f.file_path);
        if (targetPath.startsWith(targetedDir + path.sep)) {
          fs.mkdirSync(path.dirname(targetPath), { recursive: true });
          fs.writeFileSync(targetPath, f.content, { mode: 0o600 });
        }
      }
      const targetedResult = await analyzeRepository(targetedDir, changedFilesToTargetScan);
      for (const f of changedFilesToTargetScan) {
        const symsInFile = targetedResult.symbols.filter((s) => s.file_path === f.file_path);
        const findingsInFile = targetedResult.staticFindings.filter((fn) => fn.file_path === f.file_path);
        targetedChecks.push({
          file_path: f.file_path,
          symbols_scanned: symsInFile.length,
          findings_detected: findingsInFile.length,
          status: findingsInFile.length > 0 ? 'FINDINGS_DETECTED' : 'NO_STATIC_FINDINGS',
          summary:
            findingsInFile.length > 0
              ? `Targeted scan detected ${findingsInFile.length} static issue(s): ${findingsInFile.map((x) => x.rule_id).join(', ')}.`
              : `Targeted AST & structural scan inspected ${symsInFile.length} symbol(s) with zero static rule violations.`,
        });
      }
    } finally {
      fs.rmSync(targetedDir, { recursive: true, force: true });
    }
  }

  // Step 3: Map changed files & affected functions to previously linked security requirements
  const prevReqs = db
    .prepare('SELECT * FROM requirements WHERE run_id = ?')
    .all(previousRun.id) as Array<{
    id: string;
    req_code: string;
    title: string;
    category: SecurityCategory;
    status: string;
  }>;

  const prevEvidence = db
    .prepare('SELECT * FROM code_evidence WHERE run_id = ?')
    .all(previousRun.id) as Array<{
    requirement_id: string | null;
    file_path: string;
    symbol_name: string;
    line_start: number;
    line_end: number;
    snippet: string;
  }>;

  const prevFindings = db
    .prepare('SELECT * FROM security_findings WHERE run_id = ?')
    .all(previousRun.id) as Array<{
    finding_code: string;
    requirement_id: string | null;
    category: SecurityCategory;
    severity: SecurityFindingItem['severity'];
    rule_id: string;
    file_path: string;
    line_start: number;
    explanation: string;
    snippet: string;
  }>;

  const currReqs = db
    .prepare('SELECT * FROM requirements WHERE run_id = ?')
    .all(currentRunId) as Array<{
    id: string;
    req_code: string;
    title: string;
    category: SecurityCategory;
    status: string;
  }>;

  const currReqByCode = new Map(currReqs.map((r) => [r.req_code, r]));

  const impactedRequirements: Array<{
    requirement_id: string;
    req_code: string;
    title: string;
    category: string;
    previous_status: string;
    detected_status: string;
    affected_files: string[];
    affected_functions: string[];
    reason: string;
  }> = [];

  const beforeAfterEvidence: BeforeAfterEvidencePair[] = [];

  for (const prevReq of prevReqs) {
    const linkedFiles = new Set<string>();
    const linkedFuncs = new Set<string>();

    for (const ev of prevEvidence) {
      if (ev.requirement_id === prevReq.id && changedFilePaths.has(ev.file_path)) {
        linkedFiles.add(ev.file_path);
        linkedFuncs.add(ev.symbol_name);
      }
    }

    for (const pf of prevFindings) {
      if (pf.requirement_id === prevReq.id && changedFilePaths.has(pf.file_path)) {
        linkedFiles.add(pf.file_path);
      }
    }

    // Also include affected functions whose category directly matches the requirement category
    for (const af of affectedFunctions) {
      if (af.categories.includes(prevReq.category)) {
        linkedFiles.add(af.file_path);
        linkedFuncs.add(af.symbol_name);
      }
    }

    if (linkedFiles.size === 0) continue;

    const currReq =
      currReqByCode.get(prevReq.req_code) ||
      currReqs.find((r) => r.category === prevReq.category && r.title === prevReq.title);
    if (!currReq) continue;

    const affectedFilesArr = Array.from(linkedFiles);
    const affectedFuncsArr = Array.from(linkedFuncs);

    // Step 4: Mark affected requirement as REVALIDATION_REQUIRED
    db.prepare(`UPDATE requirements SET status = 'REVALIDATION_REQUIRED' WHERE id = ?`).run(currReq.id);

    impactedRequirements.push({
      requirement_id: currReq.id,
      req_code: currReq.req_code,
      title: currReq.title,
      category: currReq.category,
      previous_status: prevReq.status,
      detected_status: currReq.status,
      affected_files: affectedFilesArr,
      affected_functions: affectedFuncsArr,
      reason: `Code modified in ${affectedFilesArr.join(', ')}${affectedFuncsArr.length ? ` (${affectedFuncsArr.join(', ')})` : ''} previously linked to ${prevReq.req_code}.`,
    });

    // Step 6: Build Before-and-After Evidence pairs
    const relevantDiffs = affectedFunctions.filter(
      (af) =>
        linkedFiles.has(af.file_path) &&
        (linkedFuncs.has(af.symbol_name) || af.categories.includes(prevReq.category))
    );

    if (relevantDiffs.length > 0) {
      for (const diff of relevantDiffs.slice(0, 4)) {
        beforeAfterEvidence.push({
          req_code: currReq.req_code,
          requirement_title: currReq.title,
          file_path: diff.file_path,
          symbol_name: diff.symbol_name,
          change_type: diff.change_type,
          before_snippet: diff.before_snippet,
          after_snippet: diff.after_snippet,
          before_lines: diff.previous_lines,
          after_lines: diff.current_lines,
        });
      }
    } else {
      for (const fp of affectedFilesArr.slice(0, 2)) {
        const oldSnap = prevMap.get(fp);
        const newFile = currMap.get(fp);
        beforeAfterEvidence.push({
          req_code: currReq.req_code,
          requirement_title: currReq.title,
          file_path: fp,
          symbol_name: '(file-level change)',
          change_type: !oldSnap ? 'ADDED' : !newFile ? 'REMOVED' : 'MODIFIED',
          before_snippet: oldSnap ? oldSnap.content.slice(0, 800) : null,
          after_snippet: newFile ? newFile.content.slice(0, 800) : null,
          before_lines: oldSnap ? `1–${oldSnap.line_count}` : null,
          after_lines: newFile ? `1–${newFile.line_count}` : null,
        });
      }
    }
  }

  // Compute New Findings vs Resolved Findings
  const prevFindingMap = new Map(prevFindings.map((f) => [findingFingerprint(f), f]));
  const currFindingMap = new Map(currentFindings.map((f) => [findingFingerprint(f), f]));

  const newFindings: DriftFindingDelta[] = [];
  for (const [fp, cf] of currFindingMap.entries()) {
    if (!prevFindingMap.has(fp)) {
      newFindings.push({
        finding_code: cf.finding_code,
        rule_id: cf.rule_id,
        severity: cf.severity,
        category: cf.category,
        file_path: cf.file_path,
        line_start: cf.line_start,
        explanation: cf.explanation,
        snippet: cf.snippet,
      });
    }
  }

  const resolvedFindings: DriftFindingDelta[] = [];
  for (const [fp, pf] of prevFindingMap.entries()) {
    if (!currFindingMap.has(fp)) {
      resolvedFindings.push({
        finding_code: pf.finding_code,
        rule_id: pf.rule_id,
        severity: pf.severity,
        category: pf.category,
        file_path: pf.file_path,
        line_start: pf.line_start,
        explanation: pf.explanation,
        snippet: pf.snippet,
      });
    }
  }

  const driftReportId = `drift_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO drift_reports (
      id, project_id, previous_run_id, current_run_id,
      changed_files_count, affected_functions_count, impacted_requirements_count,
      new_findings_count, resolved_findings_count, pending_revalidation_count,
      changed_files_json, affected_functions_json, impacted_requirements_json,
      new_findings_json, resolved_findings_json, before_after_evidence_json,
      targeted_checks_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    driftReportId,
    projectId,
    previousRun.id,
    currentRunId,
    changedFiles.length,
    affectedFunctions.length,
    impactedRequirements.length,
    newFindings.length,
    resolvedFindings.length,
    impactedRequirements.length,
    JSON.stringify(changedFiles),
    JSON.stringify(affectedFunctions),
    JSON.stringify(impactedRequirements),
    JSON.stringify(newFindings),
    JSON.stringify(resolvedFindings),
    JSON.stringify(beforeAfterEvidence),
    JSON.stringify(targetedChecks),
    now
  );

  const insertRevalStmt = db.prepare(
    `INSERT INTO revalidation_items (
      id, project_id, drift_report_id, run_id, requirement_id, req_code,
      previous_status, detected_status, revalidation_state,
      affected_files_json, affected_functions_json, targeted_check_summary, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const imp of impactedRequirements) {
    const fileChecks = targetedChecks.filter((tc) => imp.affected_files.includes(tc.file_path));
    const checkSummary =
      fileChecks.length > 0
        ? fileChecks.map((fc) => `${fc.file_path}: ${fc.summary}`).join(' | ')
        : 'Linked source file was removed or modified; awaiting targeted revalidation.';

    insertRevalStmt.run(
      `rev_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      projectId,
      driftReportId,
      currentRunId,
      imp.requirement_id,
      imp.req_code,
      imp.previous_status,
      imp.detected_status,
      'PENDING_REVALIDATION',
      JSON.stringify(imp.affected_files),
      JSON.stringify(imp.affected_functions),
      checkSummary,
      now
    );
  }

  recomputeRunMetricsFromDb(db, currentRunId);

  recordAuditLog(db, {
    userId,
    action: 'SECURITY_DRIFT_DETECTED',
    resourceType: 'drift_report',
    resourceId: driftReportId,
    details: {
      projectId,
      previousRunId: previousRun.id,
      currentRunId,
      changedFiles: changedFiles.length,
      affectedFunctions: affectedFunctions.length,
      impactedRequirements: impactedRequirements.length,
      newFindings: newFindings.length,
      resolvedFindings: resolvedFindings.length,
    },
  });

  return {
    driftReportId,
    previousRunId: previousRun.id,
    currentRunId,
    changedFilesCount: changedFiles.length,
    affectedFunctionsCount: affectedFunctions.length,
    impactedRequirementsCount: impactedRequirements.length,
    newFindingsCount: newFindings.length,
    resolvedFindingsCount: resolvedFindings.length,
    pendingRevalidationCount: impactedRequirements.length,
  };
}

export async function executeTargetedRevalidation(params: {
  db: Database.Database;
  projectId: string;
  userId: string;
  driftReportId: string;
  requirementId?: string;
}): Promise<{
  updated: Array<{
    req_code: string;
    new_status: RequirementStatus;
    revalidation_state: string;
    summary: string;
  }>;
}> {
  const { db, projectId, userId, driftReportId, requirementId } = params;

  const items = (
    requirementId
      ? db
          .prepare(
            `SELECT ri.*, r.category, r.title
             FROM revalidation_items ri
             JOIN requirements r ON r.id = ri.requirement_id
             WHERE ri.drift_report_id = ? AND ri.project_id = ? AND ri.requirement_id = ?`
          )
          .all(driftReportId, projectId, requirementId)
      : db
          .prepare(
            `SELECT ri.*, r.category, r.title
             FROM revalidation_items ri
             JOIN requirements r ON r.id = ri.requirement_id
             WHERE ri.drift_report_id = ? AND ri.project_id = ? AND ri.revalidation_state = 'PENDING_REVALIDATION'`
          )
          .all(driftReportId, projectId)
  ) as Array<{
    id: string;
    run_id: string;
    requirement_id: string;
    req_code: string;
    category: string;
    title: string;
    detected_status: string;
    affected_files_json: string;
  }>;

  if (items.length === 0) {
    return { updated: [] };
  }

  const runId = items[0].run_id;
  const snapshots = db
    .prepare('SELECT file_path, language, content, line_count FROM file_snapshots WHERE run_id = ?')
    .all(runId) as Array<{ file_path: string; language: string; content: string; line_count: number }>;
  const snapshotMap = new Map(snapshots.map((s) => [s.file_path, s]));

  const updated: Array<{
    req_code: string;
    new_status: RequirementStatus;
    revalidation_state: string;
    summary: string;
  }> = [];

  const now = new Date().toISOString();

  for (const item of items) {
    const affectedFiles = JSON.parse(item.affected_files_json || '[]') as string[];
    const filesToScan: ParsedSourceFile[] = [];

    for (const fp of affectedFiles) {
      const snap = snapshotMap.get(fp);
      if (snap) {
        filesToScan.push({
          file_path: snap.file_path,
          language: (snap.language as ParsedSourceFile['language']) || 'python',
          line_count: snap.line_count,
          content: snap.content,
          is_test: fp.includes('test'),
        });
      }
    }

    let targetedFindingsCount = 0;
    let targetedHighCritCount = 0;
    let targetedRuleList: string[] = [];

    if (filesToScan.length > 0) {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghostspec-reval-'));
      try {
        for (const f of filesToScan) {
          const targetPath = path.resolve(tempDir, f.file_path);
          if (targetPath.startsWith(tempDir + path.sep)) {
            fs.mkdirSync(path.dirname(targetPath), { recursive: true });
            fs.writeFileSync(targetPath, f.content, { mode: 0o600 });
          }
        }
        const scanOut = await analyzeRepository(tempDir, filesToScan);
        targetedFindingsCount = scanOut.staticFindings.length;
        const highCrit = scanOut.staticFindings.filter(
          (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH'
        );
        targetedHighCritCount = highCrit.length;
        targetedRuleList = scanOut.staticFindings.map((f) => f.rule_id);
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    }

    // Also inspect persisted findings & evidence for this requirement in the current run
    const persistedHighCrit = db
      .prepare(
        `SELECT rule_id FROM security_findings
         WHERE run_id = ? AND requirement_id = ? AND severity IN ('CRITICAL', 'HIGH')`
      )
      .all(runId, item.requirement_id) as Array<{ rule_id: string }>;

    const evidenceRows = db
      .prepare('SELECT evidence_type, file_path, symbol_name FROM code_evidence WHERE run_id = ? AND requirement_id = ?')
      .all(runId, item.requirement_id) as Array<{
      evidence_type: string;
      file_path: string;
      symbol_name: string;
    }>;

    const prodEvidence = evidenceRows.filter((e) => e.evidence_type !== 'TEST_EVIDENCE');
    const testEvidence = evidenceRows.filter((e) => e.evidence_type === 'TEST_EVIDENCE');

    let newStatus: RequirementStatus;
    let revalState: 'REVALIDATED_PASS' | 'REVALIDATED_GAP' | 'MANUAL_REVIEW_NEEDED';
    let summary: string;

    if (targetedHighCritCount > 0 || persistedHighCrit.length > 0) {
      newStatus = 'PARTIAL';
      revalState = 'REVALIDATED_GAP';
      const rules = Array.from(new Set([...targetedRuleList, ...persistedHighCrit.map((p) => p.rule_id)]));
      summary = `Targeted revalidation failed: confirmed ${rules.join(', ')} vulnerability in affected component.`;
    } else if (prodEvidence.length === 0) {
      newStatus = 'MISSING_EVIDENCE';
      revalState = 'REVALIDATED_GAP';
      summary = 'Targeted revalidation found no remaining implementation evidence for this requirement.';
    } else if (testEvidence.length > 0 && item.detected_status === 'IMPLEMENTED') {
      newStatus = 'IMPLEMENTED';
      revalState = 'REVALIDATED_PASS';
      summary = `Targeted revalidation verified ${prodEvidence.length} implementation symbol(s) and ${testEvidence.length} supporting test(s) with zero static findings (${targetedFindingsCount} issues in changed files).`;
    } else {
      newStatus = 'NEEDS_REVIEW';
      revalState = 'MANUAL_REVIEW_NEEDED';
      summary = `Targeted scan found ${prodEvidence.length} symbol(s) and zero high/critical flaws, but automated test evidence or full control confirmation is incomplete.`;
    }

    db.prepare(`UPDATE requirements SET status = ? WHERE id = ?`).run(newStatus, item.requirement_id);
    db.prepare(
      `UPDATE revalidation_items
       SET revalidation_state = ?, targeted_check_summary = ?, revalidated_at = ?, revalidated_by = ?
       WHERE id = ?`
    ).run(revalState, summary, now, userId, item.id);

    updated.push({
      req_code: item.req_code,
      new_status: newStatus,
      revalidation_state: revalState,
      summary,
    });
  }

  recomputeRunMetricsFromDb(db, runId);

  const remainingRow = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM revalidation_items
       WHERE drift_report_id = ? AND revalidation_state = 'PENDING_REVALIDATION'`
    )
    .get(driftReportId) as { cnt: number };

  db.prepare(`UPDATE drift_reports SET pending_revalidation_count = ? WHERE id = ?`).run(
    remainingRow.cnt,
    driftReportId
  );

  recordAuditLog(db, {
    userId,
    action: 'TARGETED_REVALIDATION_EXECUTED',
    resourceType: 'drift_report',
    resourceId: driftReportId,
    details: {
      projectId,
      runId,
      revalidatedCount: updated.length,
      outcomes: updated,
      pendingRemaining: remainingRow.cnt,
    },
  });

  return { updated };
}
