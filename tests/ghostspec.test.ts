import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import AdmZip from 'adm-zip';
import Database from 'better-sqlite3';
import { initSchema } from '../server/db/database.ts';
import {
  buildDemoSourceZipBuffer,
  buildDemoSourceZipV11Buffer,
  DEMO_DRIFT_PROJECT_ID,
  DEMO_PROJECT_ID,
  ensureDemoProjectSeeded,
} from '../server/demo/seedDemoProject.ts';
import { createApiRouter } from '../server/routes/api.ts';
import { hashPassword, signAuthToken, verifyAuthToken, verifyPassword } from '../server/security/auth.ts';
import { isUnsafeZipEntryPath, safeExtractZipToWorkspace, shouldIgnoreEntry } from '../server/security/zipSafe.ts';
import { answerSecurityQuestion } from '../server/services/aiAssistant.ts';
import { runAnalysisPipeline } from '../server/services/analysisPipeline.ts';
import { computeLineDiff, executeTargetedRevalidation } from '../server/services/driftAnalyzer.ts';
import { buildJsonReport, generatePdfReport } from '../server/services/reportGenerator.ts';
import { analyzeRepository } from '../server/services/repositoryAnalyzer.ts';
import { extractRequirementsDeterministic } from '../server/services/requirementExtractor.ts';
import express from 'express';
import http from 'node:http';

test('Requirement extractor parses structured SRS requirements and categories', () => {
  const srsText = fs.readFileSync(path.resolve(process.cwd(), 'demo', 'sample_srs.txt'), 'utf8');
  const reqs = extractRequirementsDeterministic(srsText, 'sample_srs.txt');

  assert.equal(reqs.length, 6);
  assert.equal(reqs[0].req_code, 'REQ-01');
  assert.equal(reqs[0].category, 'Password Security');
  assert.equal(reqs[1].category, 'Authentication');
  assert.equal(reqs[2].category, 'Authorization');
  assert.equal(reqs[3].category, 'Input Validation');
  assert.equal(reqs[4].category, 'Data Encryption');
  assert.equal(reqs[5].category, 'Logging and Monitoring');
});

test('ZIP upload security rejects path traversal and ignores vendor directories', () => {
  assert.equal(isUnsafeZipEntryPath('../etc/passwd'), true);
  assert.equal(isUnsafeZipEntryPath('/etc/shadow'), true);
  assert.equal(isUnsafeZipEntryPath('C:\\Windows\\System32\\cmd.exe'), true);
  assert.equal(isUnsafeZipEntryPath('app/routes/auth.py'), false);

  assert.equal(shouldIgnoreEntry('node_modules/lodash/index.js'), true);
  assert.equal(shouldIgnoreEntry('.git/config'), true);
  assert.equal(shouldIgnoreEntry('venv/lib/site.py'), true);
  assert.equal(shouldIgnoreEntry('assets/logo.png'), true);
  assert.equal(shouldIgnoreEntry('app/auth.py'), false);

  const maliciousZip = new AdmZip();
  maliciousZip.addFile('placeholder.py', Buffer.from('print("traversal")'));
  maliciousZip.getEntries()[0].entryName = '../../evil.py';
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghostspec-zip-test-'));

  try {
    assert.throws(
      () => safeExtractZipToWorkspace(maliciousZip.toBuffer(), tmpDir),
      /path traversal/i
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Python AST analyzer extracts security symbols and confirmed vulnerabilities without executing code', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghostspec-ast-test-'));
  try {
    const extraction = safeExtractZipToWorkspace(buildDemoSourceZipBuffer(), tmpDir, ['python']);
    assert.ok(extraction.safeFiles.length >= 6);

    const analysis = await analyzeRepository(tmpDir, extraction.safeFiles);
    const ruleIds = new Set(analysis.staticFindings.map((f) => f.rule_id));

    assert.ok(ruleIds.has('PY-AST-SEC-001'), 'Should detect hardcoded STRIPE_API_SECRET');
    assert.ok(ruleIds.has('PY-AST-AUTHZ-001'), 'Should detect unprotected admin route');
    assert.ok(ruleIds.has('PY-AST-SQLI-001'), 'Should detect f-string SQL injection');

    const symbolNames = new Set(analysis.symbols.map((s) => s.name));
    assert.ok(symbolNames.has('hash_password'));
    assert.ok(symbolNames.has('verify_token'));
    assert.ok(symbolNames.has('test_bcrypt_password_hashing'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Auth hashing and HMAC session tokens verify securely', () => {
  const hashed = hashPassword('StrongPass!2026');
  assert.equal(verifyPassword('StrongPass!2026', hashed), true);
  assert.equal(verifyPassword('WrongPass', hashed), false);

  const token = signAuthToken({
    id: 'usr_1',
    email: 'a@b.com',
    name: 'Test User',
    role: 'security_engineer',
  });
  const payload = verifyAuthToken(token);
  assert.ok(payload);
  assert.equal(payload.sub, 'usr_1');
  assert.equal(verifyAuthToken(`${token}tampered`), null);
});

test('End-to-end demo pipeline demonstrates all 4 requirement statuses, traceability, and PDF/JSON reports', async () => {
  const db = new Database(':memory:');
  initSchema(db);
  await ensureDemoProjectSeeded(db);

  const reqs = db
    .prepare('SELECT req_code, status FROM requirements WHERE project_id = ? ORDER BY req_code ASC')
    .all(DEMO_PROJECT_ID) as Array<{ req_code: string; status: string }>;

  const statusByCode = new Map(reqs.map((r) => [r.req_code, r.status]));
  assert.equal(statusByCode.get('REQ-01'), 'IMPLEMENTED');
  assert.equal(statusByCode.get('REQ-02'), 'IMPLEMENTED');
  assert.equal(statusByCode.get('REQ-03'), 'PARTIAL');
  assert.equal(statusByCode.get('REQ-04'), 'PARTIAL');
  assert.equal(statusByCode.get('REQ-05'), 'MISSING_EVIDENCE');
  assert.equal(statusByCode.get('REQ-06'), 'NEEDS_REVIEW');

  const traceRows = db
    .prepare('SELECT * FROM traceability_relationships WHERE project_id = ?')
    .all(DEMO_PROJECT_ID) as Array<{ source_type: string; target_type: string }>;
  assert.ok(traceRows.some((t) => t.source_type === 'REQUIREMENT' && t.target_type === 'CONTROL'));
  assert.ok(traceRows.some((t) => t.source_type === 'FILE' && t.target_type === 'EVIDENCE'));
  assert.ok(traceRows.some((t) => t.source_type === 'EVIDENCE' && t.target_type === 'TEST'));

  const assistantRes = await answerSecurityQuestion(db, DEMO_PROJECT_ID, 'Why is REQ-03 partial?', 'REQ-03');
  assert.ok(assistantRes.answer.includes('REQ-03'));
  assert.ok(assistantRes.grounded_references.length > 0);

  const jsonReport = buildJsonReport(db, DEMO_PROJECT_ID);
  assert.ok(jsonReport);
  assert.equal(jsonReport.requirements_summary.total, 6);
  assert.ok(jsonReport.analysis_limitations.length >= 1);

  const pdfBuffer = await generatePdfReport(jsonReport);
  assert.equal(pdfBuffer.subarray(0, 4).toString('ascii'), '%PDF');

  db.close();
});

test('API integration: register, create project, run analysis, and download report over HTTP', async () => {
  const db = new Database(':memory:');
  initSchema(db);
  await ensureDemoProjectSeeded(db);

  const app = express();
  app.use(express.json());
  app.use('/api', createApiRouter(db));

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // Register
    const regRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'integration@ghostspec.dev',
        name: 'Integration Tester',
        password: 'TestPassword!123',
      }),
    });
    assert.equal(regRes.status, 201);
    const { token } = (await regRes.json()) as { token: string };
    assert.ok(token);

    // Create project
    const projRes = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        name: 'API Integration Service',
        description: 'Automated test scan',
        languages: ['python'],
      }),
    });
    assert.equal(projRes.status, 201);
    const { project } = (await projRes.json()) as { project: { id: string } };

    // Upload SRS + Source ZIP via multipart FormData
    const srsText = fs.readFileSync(path.resolve(process.cwd(), 'demo', 'sample_srs.txt'), 'utf8');
    const zipBuffer = buildDemoSourceZipBuffer();
    const form = new FormData();
    form.append('srsFile', new Blob([srsText], { type: 'text/plain' }), 'sample_srs.txt');
    form.append('sourceZip', new Blob([new Uint8Array(zipBuffer)], { type: 'application/zip' }), 'source.zip');

    const analyzeRes = await fetch(`${baseUrl}/api/projects/${project.id}/analyze`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    assert.equal(analyzeRes.status, 200);
    const analyzeJson = (await analyzeRes.json()) as { result: { totalRequirements: number; filesAnalyzed: number } };
    assert.equal(analyzeJson.result.totalRequirements, 6);
    assert.ok(analyzeJson.result.filesAnalyzed >= 6);

    // Download JSON report
    const reportRes = await fetch(`${baseUrl}/api/projects/${project.id}/report?format=json`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(reportRes.status, 200);
    const reportJson = (await reportRes.json()) as { project: { name: string } };
    assert.equal(reportJson.project.name, 'API Integration Service');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    db.close();
  }
});

test('Security Drift Detection compares v1.0 vs v1.1, flags REVALIDATION_REQUIRED, and never simulates validation', async () => {
  // 1. Verify line diff utility generates real +/- hunks
  const lineDiff = computeLineDiff('a\nb\nc', 'a\nx\nc\nd');
  assert.equal(lineDiff.linesRemoved, 1);
  assert.equal(lineDiff.linesAdded, 2);
  assert.ok(lineDiff.diffHunk.includes('- b'));
  assert.ok(lineDiff.diffHunk.includes('+ x'));

  // 2. Verify seeded Drift Demo project (v1.0 -> v1.1)
  const db = new Database(':memory:');
  initSchema(db);
  await ensureDemoProjectSeeded(db);

  const runs = db
    .prepare('SELECT id, revalidation_count FROM analysis_runs WHERE project_id = ? ORDER BY started_at DESC')
    .all(DEMO_DRIFT_PROJECT_ID) as Array<{ id: string; revalidation_count: number }>;
  assert.equal(runs.length, 2, 'Drift demo project must preserve 2 analysis runs in history');
  assert.ok(runs[0].revalidation_count >= 2, 'Latest drift run must mark impacted requirements as REVALIDATION_REQUIRED');

  const driftRow = db
    .prepare('SELECT * FROM drift_reports WHERE project_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(DEMO_DRIFT_PROJECT_ID) as Record<string, unknown>;
  assert.ok(driftRow, 'Drift report must be persisted');

  const changedFiles = JSON.parse(String(driftRow.changed_files_json)) as Array<{ file_path: string; change_type: string }>;
  const changedPaths = new Set(changedFiles.map((f) => f.file_path));
  assert.ok(changedPaths.has('app/config.py'));
  assert.ok(changedPaths.has('app/auth/tokens.py'));
  assert.ok(changedPaths.has('app/routes/users.py'));
  assert.equal(changedPaths.has('app/auth/passwords.py'), false, 'Unchanged files must not be flagged as modified');

  const affectedFunctions = JSON.parse(String(driftRow.affected_functions_json)) as Array<{ symbol_name: string; change_type: string }>;
  assert.ok(affectedFunctions.some((fn) => fn.symbol_name === 'verify_token' && fn.change_type === 'MODIFIED'));
  assert.ok(affectedFunctions.some((fn) => fn.symbol_name === 'export_user_directory' && fn.change_type === 'ADDED'));

  const newFindings = JSON.parse(String(driftRow.new_findings_json)) as Array<{ rule_id: string }>;
  const resolvedFindings = JSON.parse(String(driftRow.resolved_findings_json)) as Array<{ rule_id: string }>;
  assert.ok(newFindings.some((f) => f.rule_id === 'PY-AST-JWT-001'), 'New JWT signature bypass finding must appear');
  assert.ok(resolvedFindings.some((f) => f.rule_id === 'PY-AST-SEC-001'), 'Resolved secret finding must appear');

  const beforeAfter = JSON.parse(String(driftRow.before_after_evidence_json)) as Array<{
    req_code: string;
    symbol_name: string;
    before_snippet: string | null;
    after_snippet: string | null;
  }>;
  const jwtPair = beforeAfter.find((p) => p.symbol_name === 'verify_token');
  assert.ok(jwtPair);
  assert.ok(jwtPair.before_snippet && !jwtPair.before_snippet.includes('verify_signature'));
  assert.ok(jwtPair.after_snippet && jwtPair.after_snippet.includes('verify_signature'));

  const latestReqRows = db
    .prepare('SELECT id, req_code, status FROM requirements WHERE run_id = ?')
    .all(runs[0].id) as Array<{ id: string; req_code: string; status: string }>;
  const latestStatus = new Map(latestReqRows.map((r) => [r.req_code, r.status]));
  assert.equal(latestStatus.get('REQ-01'), 'IMPLEMENTED', 'Unchanged REQ-01 must remain IMPLEMENTED');
  assert.equal(latestStatus.get('REQ-02'), 'REVALIDATION_REQUIRED', 'REQ-02 must be marked REVALIDATION_REQUIRED');
  assert.equal(latestStatus.get('REQ-03'), 'REVALIDATION_REQUIRED', 'REQ-03 must be marked REVALIDATION_REQUIRED');

  // 3. Execute targeted revalidation on v1.1 — MUST NOT simulate a pass when real findings exist
  const revalResult = await executeTargetedRevalidation({
    db,
    projectId: DEMO_DRIFT_PROJECT_ID,
    userId: 'usr_demo_architect',
    driftReportId: String(driftRow.id),
  });
  const req02Outcome = revalResult.updated.find((u) => u.req_code === 'REQ-02');
  const req03Outcome = revalResult.updated.find((u) => u.req_code === 'REQ-03');
  assert.ok(req02Outcome && req02Outcome.new_status === 'PARTIAL' && req02Outcome.revalidation_state === 'REVALIDATED_GAP');
  assert.ok(req03Outcome && req03Outcome.new_status === 'PARTIAL' && req03Outcome.revalidation_state === 'REVALIDATED_GAP');

  // 4. Upload v1.2 where verify_token restores signature verification -> genuine REVALIDATED_PASS for REQ-02
  const zipV12 = new AdmZip(buildDemoSourceZipV11Buffer());
  zipV12.updateFile(
    'app/auth/tokens.py',
    Buffer.from(
      `import hmac
import jwt
import os
from datetime import datetime, timedelta, timezone


def create_access_token(user_id: str, role: str) -> str:
    secret = os.environ.get("JWT_SECRET", "ephemeral-dev-only")
    payload = {
        "sub": user_id,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_token(token: str) -> dict:
    secret = os.environ.get("JWT_SECRET", "ephemeral-dev-only")
    return jwt.decode(token, secret, algorithms=["HS256"])


def verify_webhook_signature(expected_sig: str, provided_sig: str) -> bool:
    return hmac.compare_digest(expected_sig, provided_sig)
`,
      'utf8'
    )
  );
  const srsText = fs.readFileSync(path.resolve(process.cwd(), 'demo', 'sample_srs.txt'), 'utf8');
  await new Promise((r) => setTimeout(r, 15));
  const v12Run = await runAnalysisPipeline({
    db,
    projectId: DEMO_DRIFT_PROJECT_ID,
    userId: 'usr_demo_architect',
    srsText,
    srsFilename: 'sample_srs.txt',
    zipBuffer: zipV12.toBuffer(),
    languages: ['python'],
  });
  assert.ok(v12Run.driftSummary);
  assert.equal(v12Run.driftSummary.changedFilesCount, 1);

  const req02V12 = db
    .prepare("SELECT id, status FROM requirements WHERE run_id = ? AND req_code = 'REQ-02'")
    .get(v12Run.runId) as { id: string; status: string };
  assert.equal(req02V12.status, 'REVALIDATION_REQUIRED');

  const revalPass = await executeTargetedRevalidation({
    db,
    projectId: DEMO_DRIFT_PROJECT_ID,
    userId: 'usr_demo_architect',
    driftReportId: v12Run.driftSummary.driftReportId,
    requirementId: req02V12.id,
  });
  assert.equal(revalPass.updated.length, 1);
  assert.equal(revalPass.updated[0].new_status, 'IMPLEMENTED');
  assert.equal(revalPass.updated[0].revalidation_state, 'REVALIDATED_PASS');

  const auditActions = (
    db
      .prepare('SELECT action FROM audit_logs WHERE resource_id IN (?, ?) ORDER BY created_at DESC')
      .all(driftRow.id, v12Run.driftSummary.driftReportId) as Array<{ action: string }>
  ).map((a) => a.action);
  assert.ok(auditActions.includes('SECURITY_DRIFT_DETECTED'));
  assert.ok(auditActions.includes('TARGETED_REVALIDATION_EXECUTED'));

  db.close();
});

test('API integration: drift comparison, reuseStoredSrs, targeted revalidation, and ownership enforcement', async () => {
  const db = new Database(':memory:');
  initSchema(db);
  await ensureDemoProjectSeeded(db);

  const app = express();
  app.use(express.json());
  app.use('/api', createApiRouter(db));

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // Register owner and second non-owner user
    const ownerRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'owner-drift@ghostspec.dev', name: 'Owner', password: 'Password!2026' }),
    });
    const { token: ownerToken } = (await ownerRes.json()) as { token: string };

    const otherRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'other-drift@ghostspec.dev', name: 'Other', password: 'Password!2026' }),
    });
    const { token: otherToken } = (await otherRes.json()) as { token: string };

    const projRes = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ name: 'HTTP Drift Test', description: 'Drift API test', languages: ['python'] }),
    });
    const { project } = (await projRes.json()) as { project: { id: string } };

    // Run 1: v1.0 + SRS
    const srsText = fs.readFileSync(path.resolve(process.cwd(), 'demo', 'sample_srs.txt'), 'utf8');
    const form1 = new FormData();
    form1.append('srsFile', new Blob([srsText], { type: 'text/plain' }), 'sample_srs.txt');
    form1.append('sourceZip', new Blob([new Uint8Array(buildDemoSourceZipBuffer())], { type: 'application/zip' }), 'v1.0.zip');
    const run1Res = await fetch(`${baseUrl}/api/projects/${project.id}/analyze`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ownerToken}` },
      body: form1,
    });
    assert.equal(run1Res.status, 200);

    await new Promise((r) => setTimeout(r, 15));

    // Run 2: v1.1 reusing stored SRS
    const form2 = new FormData();
    form2.append('reuseStoredSrs', 'true');
    form2.append('sourceZip', new Blob([new Uint8Array(buildDemoSourceZipV11Buffer())], { type: 'application/zip' }), 'v1.1.zip');
    const run2Res = await fetch(`${baseUrl}/api/projects/${project.id}/analyze`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ownerToken}` },
      body: form2,
    });
    assert.equal(run2Res.status, 200);
    const run2Json = (await run2Res.json()) as { result: { driftSummary: { changedFilesCount: number; driftReportId: string } } };
    assert.equal(run2Json.result.driftSummary.changedFilesCount, 3);

    // GET /api/projects/:id/drift
    const driftRes = await fetch(`${baseUrl}/api/projects/${project.id}/drift`, {
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    assert.equal(driftRes.status, 200);
    const driftData = (await driftRes.json()) as {
      latest_drift: { id: string; changed_files_count: number; new_findings_count: number; resolved_findings_count: number };
      revalidation_items: Array<{ req_code: string; revalidation_state: string }>;
      analysis_history: Array<{ id: string }>;
      audit_trail: Array<{ action: string }>;
    };
    assert.equal(driftData.analysis_history.length, 2);
    assert.equal(driftData.latest_drift.changed_files_count, 3);
    assert.ok(driftData.revalidation_items.some((r) => r.req_code === 'REQ-02' && r.revalidation_state === 'PENDING_REVALIDATION'));
    assert.ok(driftData.audit_trail.some((a) => a.action === 'SECURITY_DRIFT_DETECTED'));

    // Unauthenticated & wrong-user revalidation must be rejected
    const unauthReval = await fetch(`${baseUrl}/api/projects/${project.id}/drift/revalidate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ driftReportId: driftData.latest_drift.id }),
    });
    assert.equal(unauthReval.status, 401);

    const wrongUserReval = await fetch(`${baseUrl}/api/projects/${project.id}/drift/revalidate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${otherToken}` },
      body: JSON.stringify({ driftReportId: driftData.latest_drift.id }),
    });
    assert.equal(wrongUserReval.status, 403);

    // Owner triggers targeted revalidation
    const revalRes = await fetch(`${baseUrl}/api/projects/${project.id}/drift/revalidate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ driftReportId: driftData.latest_drift.id }),
    });
    assert.equal(revalRes.status, 200);
    const revalBody = (await revalRes.json()) as { updated: Array<{ req_code: string; revalidation_state: string }> };
    assert.ok(revalBody.updated.some((u) => u.req_code === 'REQ-02' && u.revalidation_state === 'REVALIDATED_GAP'));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    db.close();
  }
});
