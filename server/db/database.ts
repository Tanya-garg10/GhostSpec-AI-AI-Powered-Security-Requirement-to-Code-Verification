import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';

let dbInstance: Database.Database | null = null;

export function getDb(customPath?: string): Database.Database {
  if (dbInstance && !customPath) {
    return dbInstance;
  }

  const dbPath = customPath || process.env.GHOSTSPEC_DB_PATH || path.resolve(process.cwd(), 'data', 'ghostspec.db');
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  initSchema(db);

  if (!customPath) {
    dbInstance = db;
  }
  return db;
}

export function initSchema(db: Database.Database): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'security_engineer',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      languages_json TEXT NOT NULL DEFAULT '["python"]',
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      filename TEXT NOT NULL,
      file_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      raw_text TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS analysis_runs (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      status TEXT NOT NULL,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      files_analyzed INTEGER NOT NULL DEFAULT 0,
      total_requirements INTEGER NOT NULL DEFAULT 0,
      implemented_count INTEGER NOT NULL DEFAULT 0,
      partial_count INTEGER NOT NULL DEFAULT 0,
      missing_count INTEGER NOT NULL DEFAULT 0,
      review_count INTEGER NOT NULL DEFAULT 0,
      coverage_score REAL NOT NULL DEFAULT 0,
      ai_provider TEXT NOT NULL DEFAULT 'deterministic',
      semgrep_available INTEGER NOT NULL DEFAULT 0,
      limitations_json TEXT NOT NULL DEFAULT '[]',
      summary_json TEXT NOT NULL DEFAULT '{}',
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS requirements (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      req_code TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      category TEXT NOT NULL,
      priority TEXT NOT NULL,
      source_reference TEXT NOT NULL,
      verification_criteria TEXT NOT NULL,
      status TEXT NOT NULL,
      confidence TEXT NOT NULL,
      rationale TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS code_evidence (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      requirement_id TEXT,
      file_path TEXT NOT NULL,
      symbol_name TEXT NOT NULL,
      symbol_type TEXT NOT NULL,
      line_start INTEGER NOT NULL,
      line_end INTEGER NOT NULL,
      snippet TEXT NOT NULL,
      evidence_type TEXT NOT NULL,
      control_name TEXT NOT NULL,
      confidence TEXT NOT NULL,
      explanation TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE,
      FOREIGN KEY (requirement_id) REFERENCES requirements(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS security_findings (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      finding_code TEXT NOT NULL,
      requirement_id TEXT,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      origin TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      file_path TEXT NOT NULL,
      line_start INTEGER NOT NULL,
      line_end INTEGER NOT NULL,
      snippet TEXT NOT NULL,
      explanation TEXT NOT NULL,
      confidence TEXT NOT NULL,
      remediation TEXT NOT NULL,
      validation_test TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE,
      FOREIGN KEY (requirement_id) REFERENCES requirements(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS traceability_relationships (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      source_node_id TEXT NOT NULL,
      source_type TEXT NOT NULL,
      source_label TEXT NOT NULL,
      target_node_id TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_label TEXT NOT NULL,
      relationship TEXT NOT NULL,
      metadata_json TEXT NOT NULL DEFAULT '{}',
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      details_json TEXT NOT NULL DEFAULT '{}',
      ip_address TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS file_snapshots (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      file_path TEXT NOT NULL,
      language TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      line_count INTEGER NOT NULL,
      content TEXT NOT NULL,
      symbols_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS drift_reports (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      previous_run_id TEXT NOT NULL,
      current_run_id TEXT NOT NULL,
      changed_files_count INTEGER NOT NULL DEFAULT 0,
      affected_functions_count INTEGER NOT NULL DEFAULT 0,
      impacted_requirements_count INTEGER NOT NULL DEFAULT 0,
      new_findings_count INTEGER NOT NULL DEFAULT 0,
      resolved_findings_count INTEGER NOT NULL DEFAULT 0,
      pending_revalidation_count INTEGER NOT NULL DEFAULT 0,
      changed_files_json TEXT NOT NULL DEFAULT '[]',
      affected_functions_json TEXT NOT NULL DEFAULT '[]',
      impacted_requirements_json TEXT NOT NULL DEFAULT '[]',
      new_findings_json TEXT NOT NULL DEFAULT '[]',
      resolved_findings_json TEXT NOT NULL DEFAULT '[]',
      before_after_evidence_json TEXT NOT NULL DEFAULT '[]',
      targeted_checks_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (previous_run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE,
      FOREIGN KEY (current_run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS revalidation_items (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      drift_report_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      requirement_id TEXT NOT NULL,
      req_code TEXT NOT NULL,
      previous_status TEXT NOT NULL,
      detected_status TEXT NOT NULL,
      revalidation_state TEXT NOT NULL,
      affected_files_json TEXT NOT NULL DEFAULT '[]',
      affected_functions_json TEXT NOT NULL DEFAULT '[]',
      targeted_check_summary TEXT NOT NULL DEFAULT '',
      revalidated_at TEXT,
      revalidated_by TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY (drift_report_id) REFERENCES drift_reports(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE,
      FOREIGN KEY (requirement_id) REFERENCES requirements(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_projects_user ON projects(user_id);
    CREATE INDEX IF NOT EXISTS idx_runs_project ON analysis_runs(project_id);
    CREATE INDEX IF NOT EXISTS idx_reqs_run ON requirements(run_id);
    CREATE INDEX IF NOT EXISTS idx_evidence_run ON code_evidence(run_id);
    CREATE INDEX IF NOT EXISTS idx_findings_run ON security_findings(run_id);
    CREATE INDEX IF NOT EXISTS idx_trace_run ON traceability_relationships(run_id);
    CREATE INDEX IF NOT EXISTS idx_snapshots_run ON file_snapshots(run_id);
    CREATE INDEX IF NOT EXISTS idx_drift_project ON drift_reports(project_id);
    CREATE INDEX IF NOT EXISTS idx_reval_drift ON revalidation_items(drift_report_id);
  `);

  const runCols = db.prepare("PRAGMA table_info('analysis_runs')").all() as Array<{ name: string }>;
  if (!runCols.some((c) => c.name === 'revalidation_count')) {
    db.exec('ALTER TABLE analysis_runs ADD COLUMN revalidation_count INTEGER NOT NULL DEFAULT 0');
  }
}

export function recordAuditLog(
  db: Database.Database,
  params: {
    userId: string | null;
    action: string;
    resourceType: string;
    resourceId?: string | null;
    details?: Record<string, unknown>;
    ipAddress?: string;
  }
): void {
  const id = `aud_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  db.prepare(
    `INSERT INTO audit_logs (id, user_id, action, resource_type, resource_id, details_json, ip_address, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    params.userId,
    params.action,
    params.resourceType,
    params.resourceId ?? null,
    JSON.stringify(params.details ?? {}),
    params.ipAddress ?? 'unknown',
    new Date().toISOString()
  );
}
