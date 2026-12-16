import crypto from 'crypto';
import express from 'express';
import multer from 'multer';
import type Database from 'better-sqlite3';
import { recordAuditLog } from '../db/database.ts';
import {
  attachOptionalUser,
  hashPassword,
  requireAuth,
  signAuthToken,
  verifyPassword,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { MAX_ZIP_BYTES } from '../security/zipSafe.ts';
import { answerSecurityQuestion } from '../services/aiAssistant.ts';
import { AnalysisObserver, runAnalysisPipeline } from '../services/analysisPipeline.ts';
import { DocumentParserRegistry } from '../services/documentParser.ts';
import { buildJsonReport, generatePdfReport } from '../services/reportGenerator.ts';
import { executeTargetedRevalidation } from '../services/driftAnalyzer.ts';
import { buildDemoSourceZipBuffer, buildDemoSourceZipV11Buffer } from '../demo/seedDemoProject.ts';
import fs from 'fs';
import path from 'path';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_ZIP_BYTES,
    files: 2,
  },
});

function canAccessProject(project: { user_id: string; is_demo: number } | undefined, userId?: string): boolean {
  if (!project) return false;
  if (project.is_demo === 1) return true;
  return Boolean(userId && project.user_id === userId);
}

export function createApiRouter(db: Database.Database): express.Router {
  const router = express.Router();
  const parserRegistry = new DocumentParserRegistry();

  router.use(attachOptionalUser);

  router.get('/health', (_req, res) => {
    const aiConfigured = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');
    res.json({ status: 'ok', aiConfigured });
  });

  // Download sample SRS or sample ZIP for quick testing in New Project Workspace
  router.get('/demo/assets/:asset', (req, res) => {
    const asset = req.params.asset;
    if (asset === 'sample_srs.txt') {
      const srsPath = path.resolve(process.cwd(), 'demo', 'sample_srs.txt');
      const content = fs.readFileSync(srsPath, 'utf8');
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sample_srs.txt"');
      res.send(content);
      return;
    }
    if (asset === 'finvault_source.zip') {
      const buf = buildDemoSourceZipBuffer();
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="finvault_source.zip"');
      res.send(buf);
      return;
    }
    if (asset === 'finvault_source_v1_1.zip') {
      const buf = buildDemoSourceZipV11Buffer();
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="finvault_source_v1_1.zip"');
      res.send(buf);
      return;
    }
    res.status(404).json({ error: 'Sample asset not found.' });
  });

  // Authentication
  router.post('/auth/register', (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const name = String(req.body?.name || '').trim();
    const password = String(req.body?.password || '');

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }
    if (name.length < 2 || name.length > 80) {
      res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters long.' });
      return;
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const id = `usr_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const now = new Date().toISOString();
    const passwordHash = hashPassword(password);

    db.prepare(
      `INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, email, name, passwordHash, 'security_engineer', now);

    recordAuditLog(db, {
      userId: id,
      action: 'USER_REGISTERED',
      resourceType: 'user',
      resourceId: id,
      ipAddress: req.ip,
    });

    const user = { id, email, name, role: 'security_engineer' };
    const token = signAuthToken(user);
    res.status(201).json({ token, user });
  });

  router.post('/auth/login', (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const row = db
      .prepare('SELECT id, email, name, password_hash, role FROM users WHERE email = ?')
      .get(email) as
      | { id: string; email: string; name: string; password_hash: string; role: string }
      | undefined;

    if (!row || !verifyPassword(password, row.password_hash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    recordAuditLog(db, {
      userId: row.id,
      action: 'USER_LOGGED_IN',
      resourceType: 'user',
      resourceId: row.id,
      ipAddress: req.ip,
    });

    const user = { id: row.id, email: row.email, name: row.name, role: row.role };
    const token = signAuthToken(user);
    res.json({ token, user });
  });

  router.get('/auth/me', requireAuth(db), (req: AuthenticatedRequest, res) => {
    res.json({
      user: {
        id: req.user!.sub,
        email: req.user!.email,
        name: req.user!.name,
        role: req.user!.role,
      },
    });
  });

  // Dashboard metrics aggregated from real SQLite runs
  router.get('/dashboard', (req: AuthenticatedRequest, res) => {
    const userId = req.user?.sub;
    const projects = (
      userId
        ? db
            .prepare('SELECT * FROM projects WHERE user_id = ? OR is_demo = 1 ORDER BY updated_at DESC')
            .all(userId)
        : db.prepare('SELECT * FROM projects WHERE is_demo = 1 ORDER BY updated_at DESC').all()
    ) as Array<Record<string, unknown>>;

    const projectIds = projects.map((p) => String(p.id));
    if (projectIds.length === 0) {
      res.json({
        totals: {
          projects: 0,
          totalRequirements: 0,
          implemented: 0,
          partial: 0,
          missingEvidence: 0,
          needsReview: 0,
          overallCoverage: 0,
        },
        severityDistribution: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        recentScans: [],
      });
      return;
    }

    const placeholders = projectIds.map(() => '?').join(',');
    const latestRuns = db
      .prepare(
        `SELECT ar.*, p.name AS project_name, p.is_demo
         FROM analysis_runs ar
         JOIN projects p ON p.id = ar.project_id
         WHERE ar.project_id IN (${placeholders})
           AND ar.status = 'COMPLETED'
           AND ar.started_at = (
             SELECT MAX(ar2.started_at)
             FROM analysis_runs ar2
             WHERE ar2.project_id = ar.project_id AND ar2.status = 'COMPLETED'
           )
         ORDER BY ar.started_at DESC`
      )
      .all(...projectIds) as Array<Record<string, unknown>>;

    let totalRequirements = 0;
    let implemented = 0;
    let partial = 0;
    let missingEvidence = 0;
    let needsReview = 0;
    let revalidationRequired = 0;
    const severityDistribution = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

    for (const run of latestRuns) {
      totalRequirements += Number(run.total_requirements || 0);
      implemented += Number(run.implemented_count || 0);
      partial += Number(run.partial_count || 0);
      missingEvidence += Number(run.missing_count || 0);
      needsReview += Number(run.review_count || 0);
      revalidationRequired += Number(run.revalidation_count || 0);

      const summary = JSON.parse(String(run.summary_json || '{}')) as {
        severityDistribution?: Record<string, number>;
      };
      if (summary.severityDistribution) {
        for (const key of Object.keys(severityDistribution) as Array<keyof typeof severityDistribution>) {
          severityDistribution[key] += Number(summary.severityDistribution[key] || 0);
        }
      }
    }

    const weighted = implemented + partial * 0.5 + needsReview * 0.25;
    const overallCoverage = totalRequirements > 0 ? Math.round((weighted / totalRequirements) * 1000) / 10 : 0;

    const recentScans = db
      .prepare(
        `SELECT ar.id, ar.project_id, p.name AS project_name, p.is_demo, ar.status, ar.started_at,
                ar.duration_ms, ar.files_analyzed, ar.total_requirements, ar.revalidation_count, ar.coverage_score
         FROM analysis_runs ar
         JOIN projects p ON p.id = ar.project_id
         WHERE ar.project_id IN (${placeholders})
         ORDER BY ar.started_at DESC
         LIMIT 10`
      )
      .all(...projectIds);

    res.json({
      totals: {
        projects: projects.length,
        totalRequirements,
        implemented,
        partial,
        missingEvidence,
        needsReview,
        revalidationRequired,
        overallCoverage,
      },
      severityDistribution,
      recentScans,
    });
  });

  // List Projects
  router.get('/projects', (req: AuthenticatedRequest, res) => {
    const userId = req.user?.sub;
    const rows = (
      userId
        ? db
            .prepare('SELECT * FROM projects WHERE user_id = ? OR is_demo = 1 ORDER BY is_demo ASC, updated_at DESC')
            .all(userId)
        : db.prepare('SELECT * FROM projects WHERE is_demo = 1 ORDER BY updated_at DESC').all()
    ) as Array<Record<string, unknown>>;

    const enriched = rows.map((p) => {
      const latestRun = db
        .prepare(
          `SELECT id, status, started_at, completed_at, duration_ms, files_analyzed,
                  total_requirements, implemented_count, partial_count, missing_count,
                  review_count, revalidation_count, coverage_score
           FROM analysis_runs
           WHERE project_id = ?
           ORDER BY started_at DESC LIMIT 1`
        )
        .get(String(p.id));
      return {
        id: p.id,
        name: p.name,
        description: p.description,
        languages: JSON.parse(String(p.languages_json || '["python"]')),
        is_demo: Boolean(p.is_demo),
        created_at: p.created_at,
        updated_at: p.updated_at,
        latest_run: latestRun || null,
      };
    });

    res.json({ projects: enriched });
  });

  // Create Project (authenticated)
  router.post('/projects', requireAuth(db), (req: AuthenticatedRequest, res) => {
    const name = String(req.body?.name || '').trim();
    const description = String(req.body?.description || '').trim();
    const languagesRaw = Array.isArray(req.body?.languages) ? req.body.languages : ['python'];
    const languages = languagesRaw
      .map((l: unknown) => String(l).trim().toLowerCase())
      .filter((l: string) => ['python', 'typescript', 'javascript'].includes(l));

    if (name.length < 2 || name.length > 100) {
      res.status(400).json({ error: 'Project name must be between 2 and 100 characters.' });
      return;
    }

    const id = `proj_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO projects (id, user_id, name, description, languages_json, is_demo, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 0, ?, ?)`
    ).run(id, req.user!.sub, name, description, JSON.stringify(languages.length ? languages : ['python']), now, now);

    recordAuditLog(db, {
      userId: req.user!.sub,
      action: 'PROJECT_CREATED',
      resourceType: 'project',
      resourceId: id,
      details: { name, languages },
      ipAddress: req.ip,
    });

    res.status(201).json({
      project: {
        id,
        name,
        description,
        languages: languages.length ? languages : ['python'],
        is_demo: false,
        created_at: now,
        updated_at: now,
      },
    });
  });

  // Get full project details + latest analysis run + requirements + evidence + findings + graph
  router.get('/projects/:id', (req: AuthenticatedRequest, res) => {
    const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(req.params.id) as
      | {
          id: string;
          user_id: string;
          name: string;
          description: string;
          languages_json: string;
          is_demo: number;
          created_at: string;
          updated_at: string;
        }
      | undefined;

    if (!canAccessProject(project, req.user?.sub)) {
      res.status(project ? 403 : 404).json({ error: project ? 'Access denied.' : 'Project not found.' });
      return;
    }

    const docs = db
      .prepare('SELECT id, filename, file_type, size_bytes, sha256, created_at FROM documents WHERE project_id = ? ORDER BY created_at DESC')
      .all(project!.id);

    const latestRun = db
      .prepare('SELECT * FROM analysis_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT 1')
      .get(project!.id) as Record<string, unknown> | undefined;

    if (!latestRun) {
      res.json({
        project: {
          id: project!.id,
          name: project!.name,
          description: project!.description,
          languages: JSON.parse(project!.languages_json || '["python"]'),
          is_demo: Boolean(project!.is_demo),
          created_at: project!.created_at,
          updated_at: project!.updated_at,
        },
        documents: docs,
        latest_run: null,
        requirements: [],
        evidence: [],
        findings: [],
        traceability: [],
      });
      return;
    }

    const runId = String(latestRun.id);
    const requirements = db
      .prepare('SELECT * FROM requirements WHERE run_id = ? ORDER BY req_code ASC')
      .all(runId);
    const evidence = db.prepare('SELECT * FROM code_evidence WHERE run_id = ?').all(runId);
    const findings = db
      .prepare(
        `SELECT sf.*, r.req_code AS requirement_code
         FROM security_findings sf
         LEFT JOIN requirements r ON r.id = sf.requirement_id
         WHERE sf.run_id = ?
         ORDER BY CASE sf.severity
           WHEN 'CRITICAL' THEN 1
           WHEN 'HIGH' THEN 2
           WHEN 'MEDIUM' THEN 3
           WHEN 'LOW' THEN 4
           ELSE 5 END, sf.finding_code ASC`
      )
      .all(runId);
    const traceability = db
      .prepare('SELECT * FROM traceability_relationships WHERE run_id = ?')
      .all(runId)
      .map((row: unknown) => {
        const r = row as Record<string, unknown>;
        return {
          ...r,
          metadata: JSON.parse(String(r.metadata_json || '{}')),
        };
      });

    res.json({
      project: {
        id: project!.id,
        name: project!.name,
        description: project!.description,
        languages: JSON.parse(project!.languages_json || '["python"]'),
        is_demo: Boolean(project!.is_demo),
        created_at: project!.created_at,
        updated_at: project!.updated_at,
      },
      documents: docs,
      latest_run: {
        ...latestRun,
        semgrep_available: Boolean(latestRun.semgrep_available),
        limitations: JSON.parse(String(latestRun.limitations_json || '[]')),
        summary: JSON.parse(String(latestRun.summary_json || '{}')),
      },
      requirements,
      evidence,
      findings,
      traceability,
    });
  });

  // Upload SRS + Source ZIP & Execute Analysis Pipeline
  router.post(
    '/projects/:id/analyze',
    requireAuth(db),
    upload.fields([
      { name: 'srsFile', maxCount: 1 },
      { name: 'sourceZip', maxCount: 1 },
    ]),
    async (req: AuthenticatedRequest, res) => {
      const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(req.params.id) as
        | { id: string; user_id: string; languages_json: string; is_demo: number }
        | undefined;

      if (!project) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }
      if (project.user_id !== req.user!.sub) {
        res.status(403).json({ error: 'You do not have permission to analyze this project.' });
        return;
      }

      const files = req.files as Record<string, Express.Multer.File[]> | undefined;
      const srsUpload = files?.srsFile?.[0];
      const zipUpload = files?.sourceZip?.[0];
      const pastedSrs = typeof req.body?.srsText === 'string' ? req.body.srsText.trim() : '';

      if (!zipUpload) {
        res.status(400).json({ error: 'Source-code ZIP file (.zip) is required.' });
        return;
      }
      if (!zipUpload.originalname.toLowerCase().endsWith('.zip')) {
        res.status(400).json({ error: 'Source code upload must be a .zip archive.' });
        return;
      }

      try {
        let srsText = pastedSrs;
        let srsFilename = 'requirements_input.txt';
        let srsType: 'txt' | 'pdf' = 'txt';
        let srsSize = Buffer.byteLength(srsText, 'utf8');

        if (srsUpload) {
          if (srsUpload.size > 10 * 1024 * 1024) {
            res.status(400).json({ error: 'Requirements document must be 10 MB or smaller.' });
            return;
          }
          const parsedDoc = await parserRegistry.parseDocument(
            srsUpload.buffer,
            srsUpload.originalname,
            srsUpload.mimetype
          );
          srsText = parsedDoc.text;
          srsFilename = srsUpload.originalname;
          srsType = parsedDoc.fileType;
          srsSize = srsUpload.size;
        }

        let reusedStoredSrs = false;
        if (!srsText && !srsUpload && req.body?.reuseStoredSrs === 'true') {
          const prevSrs = db
            .prepare(
              `SELECT filename, file_type, size_bytes, raw_text FROM documents
               WHERE project_id = ? AND file_type IN ('txt', 'pdf') AND raw_text IS NOT NULL
               ORDER BY created_at DESC LIMIT 1`
            )
            .get(project.id) as
            | { filename: string; file_type: 'txt' | 'pdf'; size_bytes: number; raw_text: string }
            | undefined;
          if (prevSrs?.raw_text) {
            srsText = prevSrs.raw_text;
            srsFilename = prevSrs.filename;
            srsType = prevSrs.file_type;
            srsSize = prevSrs.size_bytes;
            reusedStoredSrs = true;
          }
        }

        if (!srsText || srsText.length < 20) {
          res.status(400).json({
            error: 'Please upload a valid SRS document (.txt or .pdf) with security requirements text.',
          });
          return;
        }

        const now = new Date().toISOString();
        if (!reusedStoredSrs) {
          db.prepare(
            `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            `doc_${Date.now()}_srs`,
            project.id,
            srsFilename,
            srsType,
            srsSize,
            crypto.createHash('sha256').update(srsText).digest('hex'),
            srsText,
            now
          );
        }

        db.prepare(
          `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          `doc_${Date.now()}_zip`,
          project.id,
          zipUpload.originalname,
          'zip',
          zipUpload.size,
          crypto.createHash('sha256').update(zipUpload.buffer).digest('hex'),
          null,
          now
        );

        let languages: string[] = JSON.parse(project.languages_json || '["python"]');
        if (typeof req.body?.languages === 'string') {
          try {
            const parsedLangs = JSON.parse(req.body.languages);
            if (Array.isArray(parsedLangs) && parsedLangs.length > 0) {
              languages = parsedLangs.map((l: unknown) => String(l).toLowerCase());
            }
          } catch {
            // Keep existing languages
          }
        }

        const observer = new AnalysisObserver();
        const result = await runAnalysisPipeline({
          db,
          projectId: project.id,
          userId: req.user!.sub,
          srsText,
          srsFilename,
          zipBuffer: zipUpload.buffer,
          languages,
          observer,
        });

        res.json({ result });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to process uploaded files.',
        });
      }
    }
  );

  // Download PDF or JSON Report
  router.get('/projects/:id/report', async (req: AuthenticatedRequest, res) => {
    const project = db.prepare('SELECT id, user_id, is_demo, name FROM projects WHERE id = ?').get(req.params.id) as
      | { id: string; user_id: string; is_demo: number; name: string }
      | undefined;

    if (!canAccessProject(project, req.user?.sub)) {
      res.status(project ? 403 : 404).json({ error: project ? 'Access denied.' : 'Project not found.' });
      return;
    }

    const format = String(req.query.format || 'json').toLowerCase();
    const payload = buildJsonReport(db, project!.id);
    if (!payload) {
      res.status(404).json({ error: 'No completed analysis run available for report generation.' });
      return;
    }

    const slug = project!.name.toLowerCase().replace(/[^a-z0-9]+/g, '_');

    if (format === 'pdf') {
      const pdfBuffer = await generatePdfReport(payload);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${slug}_security_report.pdf"`);
      res.send(pdfBuffer);
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${slug}_security_report.json"`);
    res.send(JSON.stringify(payload, null, 2));
  });

  // Grounded AI Security Assistant
  router.post('/projects/:id/assistant', async (req: AuthenticatedRequest, res) => {
    const project = db.prepare('SELECT id, user_id, is_demo FROM projects WHERE id = ?').get(req.params.id) as
      | { id: string; user_id: string; is_demo: number }
      | undefined;

    if (!canAccessProject(project, req.user?.sub)) {
      res.status(project ? 403 : 404).json({ error: project ? 'Access denied.' : 'Project not found.' });
      return;
    }

    const question = String(req.body?.question || '').trim();
    const requirementCode = req.body?.requirementCode ? String(req.body.requirementCode) : undefined;
    if (!question || question.length > 1000) {
      res.status(400).json({ error: 'Question must be between 1 and 1000 characters.' });
      return;
    }

    try {
      const answer = await answerSecurityQuestion(db, project!.id, question, requirementCode);
      res.json(answer);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Assistant could not process request.',
      });
    }
  });

  // Security Drift Detection & Change Impact Analysis
  router.get('/projects/:id/drift', (req: AuthenticatedRequest, res) => {
    const project = db.prepare('SELECT id, user_id, is_demo, name FROM projects WHERE id = ?').get(req.params.id) as
      | { id: string; user_id: string; is_demo: number; name: string }
      | undefined;

    if (!canAccessProject(project, req.user?.sub)) {
      res.status(project ? 403 : 404).json({ error: project ? 'Access denied.' : 'Project not found.' });
      return;
    }

    const driftRows = db
      .prepare('SELECT * FROM drift_reports WHERE project_id = ? ORDER BY created_at DESC')
      .all(project!.id) as Array<Record<string, unknown>>;

    const parseDrift = (row: Record<string, unknown>) => ({
      id: row.id,
      project_id: row.project_id,
      previous_run_id: row.previous_run_id,
      current_run_id: row.current_run_id,
      changed_files_count: Number(row.changed_files_count || 0),
      affected_functions_count: Number(row.affected_functions_count || 0),
      impacted_requirements_count: Number(row.impacted_requirements_count || 0),
      new_findings_count: Number(row.new_findings_count || 0),
      resolved_findings_count: Number(row.resolved_findings_count || 0),
      pending_revalidation_count: Number(row.pending_revalidation_count || 0),
      changed_files: JSON.parse(String(row.changed_files_json || '[]')),
      affected_functions: JSON.parse(String(row.affected_functions_json || '[]')),
      impacted_requirements: JSON.parse(String(row.impacted_requirements_json || '[]')),
      new_findings: JSON.parse(String(row.new_findings_json || '[]')),
      resolved_findings: JSON.parse(String(row.resolved_findings_json || '[]')),
      before_after_evidence: JSON.parse(String(row.before_after_evidence_json || '[]')),
      targeted_checks: JSON.parse(String(row.targeted_checks_json || '[]')),
      created_at: row.created_at,
    });

    const requestedDriftId = typeof req.query.driftId === 'string' ? req.query.driftId : null;
    const selectedRaw = requestedDriftId
      ? driftRows.find((r) => String(r.id) === requestedDriftId)
      : driftRows[0];

    const latestDrift = selectedRaw ? parseDrift(selectedRaw) : null;

    const revalidationItems = latestDrift
      ? db
          .prepare(
            `SELECT ri.*, r.title AS requirement_title, r.category, r.status AS current_requirement_status
             FROM revalidation_items ri
             JOIN requirements r ON r.id = ri.requirement_id
             WHERE ri.drift_report_id = ?
             ORDER BY ri.req_code ASC`
          )
          .all(String(latestDrift.id))
          .map((row: unknown) => {
            const r = row as Record<string, unknown>;
            return {
              ...r,
              affected_files: JSON.parse(String(r.affected_files_json || '[]')),
              affected_functions: JSON.parse(String(r.affected_functions_json || '[]')),
            };
          })
      : [];

    const analysisHistory = db
      .prepare(
        `SELECT id, status, started_at, completed_at, duration_ms, files_analyzed,
                total_requirements, implemented_count, partial_count, missing_count,
                review_count, revalidation_count, coverage_score
         FROM analysis_runs
         WHERE project_id = ?
         ORDER BY started_at DESC`
      )
      .all(project!.id);

    const runIds = analysisHistory.map((r) => String((r as Record<string, unknown>).id));
    const driftIds = driftRows.map((d) => String(d.id));
    const allRelatedIds = [project!.id, ...runIds, ...driftIds];
    const placeholders = allRelatedIds.map(() => '?').join(',');

    const auditTrail = allRelatedIds.length
      ? db
          .prepare(
            `SELECT * FROM audit_logs
             WHERE resource_id IN (${placeholders})
             ORDER BY created_at DESC LIMIT 40`
          )
          .all(...allRelatedIds)
          .map((row: unknown) => {
            const r = row as Record<string, unknown>;
            return {
              ...r,
              details: JSON.parse(String(r.details_json || '{}')),
            };
          })
      : [];

    res.json({
      latest_drift: latestDrift,
      revalidation_items: revalidationItems,
      drift_history: driftRows.map((r) => ({
        id: r.id,
        previous_run_id: r.previous_run_id,
        current_run_id: r.current_run_id,
        changed_files_count: Number(r.changed_files_count || 0),
        impacted_requirements_count: Number(r.impacted_requirements_count || 0),
        new_findings_count: Number(r.new_findings_count || 0),
        resolved_findings_count: Number(r.resolved_findings_count || 0),
        pending_revalidation_count: Number(r.pending_revalidation_count || 0),
        created_at: r.created_at,
      })),
      analysis_history: analysisHistory,
      audit_trail: auditTrail,
    });
  });

  // Execute Targeted Revalidation on Affected Requirements
  router.post('/projects/:id/drift/revalidate', requireAuth(db), async (req: AuthenticatedRequest, res) => {
    const project = db.prepare('SELECT id, user_id, is_demo FROM projects WHERE id = ?').get(req.params.id) as
      | { id: string; user_id: string; is_demo: number }
      | undefined;

    if (!project) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    if (project.user_id !== req.user!.sub) {
      res.status(403).json({ error: 'You do not have permission to revalidate this project.' });
      return;
    }

    const driftReportId = String(req.body?.driftReportId || '').trim();
    const requirementId = req.body?.requirementId ? String(req.body.requirementId).trim() : undefined;

    if (!driftReportId) {
      res.status(400).json({ error: 'driftReportId is required.' });
      return;
    }

    try {
      const result = await executeTargetedRevalidation({
        db,
        projectId: project.id,
        userId: req.user!.sub,
        driftReportId,
        requirementId,
      });
      res.json(result);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Targeted revalidation failed.',
      });
    }
  });

  return router;
}
