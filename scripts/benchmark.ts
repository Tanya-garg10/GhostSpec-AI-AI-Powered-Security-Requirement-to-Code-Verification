import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { initSchema } from '../server/db/database.ts';
import { buildDemoSourceZipBuffer } from '../server/demo/seedDemoProject.ts';
import { runAnalysisPipeline } from '../server/services/analysisPipeline.ts';

async function runBenchmark() {
  const db = new Database(':memory:');
  initSchema(db);

  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)`
  ).run('usr_bench', 'bench@ghostspec.dev', 'Benchmark Runner', 'hash', 'security_engineer', now);

  db.prepare(
    `INSERT INTO projects (id, user_id, name, description, languages_json, is_demo, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run('proj_bench', 'usr_bench', 'Benchmark FinVault', 'Reproducible benchmark run', '["python"]', 0, now, now);

  const srsText = fs.readFileSync(path.resolve(process.cwd(), 'demo', 'sample_srs.txt'), 'utf8');
  const zipBuffer = buildDemoSourceZipBuffer();

  const start = Date.now();
  const result = await runAnalysisPipeline({
    db,
    projectId: 'proj_bench',
    userId: 'usr_bench',
    srsText,
    srsFilename: 'sample_srs.txt',
    zipBuffer,
    languages: ['python'],
  });
  const wallMs = Date.now() - start;

  const reqs = db
    .prepare('SELECT status, COUNT(*) as count FROM requirements WHERE run_id = ? GROUP BY status')
    .all(result.runId) as Array<{ status: string; count: number }>;

  const findings = db
    .prepare('SELECT severity, origin, COUNT(*) as count FROM security_findings WHERE run_id = ? GROUP BY severity, origin')
    .all(result.runId) as Array<{ severity: string; origin: string; count: number }>;

  const report = {
    benchmark: 'GhostSpec AI Reproducible Pipeline Benchmark',
    timestamp: new Date().toISOString(),
    requirements_processed: result.totalRequirements,
    files_analyzed: result.filesAnalyzed,
    analysis_duration_ms: result.durationMs,
    wall_clock_ms: wallMs,
    coverage_score: result.coverageScore,
    requirement_status_distribution: Object.fromEntries(reqs.map((r) => [r.status, r.count])),
    scanner_findings: findings,
  };

  console.log(JSON.stringify(report, null, 2));
  db.close();
}

runBenchmark().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
