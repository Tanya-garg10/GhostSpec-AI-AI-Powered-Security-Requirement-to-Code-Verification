import { execFile } from 'child_process';
import { promisify } from 'util';
import type { ParsedSourceFile, StaticFindingRaw } from '../types.ts';

const execFileAsync = promisify(execFile);

export interface ScannerAdapter {
  name: string;
  isAvailable(): Promise<boolean>;
  scan(workspaceDir: string, files: ParsedSourceFile[]): Promise<StaticFindingRaw[]>;
}

export class SemgrepCliAdapter implements ScannerAdapter {
  name = 'semgrep';

  async isAvailable(): Promise<boolean> {
    try {
      await execFileAsync('semgrep', ['--version'], { timeout: 3000 });
      return true;
    } catch {
      return false;
    }
  }

  async scan(workspaceDir: string, _files?: ParsedSourceFile[]): Promise<StaticFindingRaw[]> {
    try {
      const { stdout } = await execFileAsync(
        'semgrep',
        ['--config', 'auto', '--json', '--no-git-ignore', '--quiet', workspaceDir],
        { timeout: 25000, maxBuffer: 8 * 1024 * 1024 }
      );
      const parsed = JSON.parse(stdout) as {
        results?: Array<{
          check_id: string;
          path: string;
          start: { line: number };
          end: { line: number };
          extra?: { message?: string; severity?: string; lines?: string };
        }>;
      };

      return (parsed.results || []).map((r) => {
        const sevRaw = (r.extra?.severity || 'MEDIUM').toUpperCase();
        const severity = sevRaw === 'ERROR' ? 'HIGH' : sevRaw === 'WARNING' ? 'MEDIUM' : 'LOW';
        return {
          rule_id: r.check_id,
          scanner: 'semgrep' as const,
          category: 'API Security' as const,
          severity,
          file_path: r.path.replace(workspaceDir + '/', ''),
          line_start: r.start.line,
          line_end: r.end.line,
          snippet: r.extra?.lines || '',
          message: r.extra?.message || `Semgrep rule ${r.check_id} triggered.`,
          remediation: 'Review flagged code path and apply secure coding remediation.',
          validation_test: `Re-run Semgrep rule ${r.check_id} after patching.`,
          confidence: 'HIGH' as const,
        };
      });
    } catch {
      return [];
    }
  }
}

export class TsJsStaticRuleScanner implements ScannerAdapter {
  name = 'ts-js-ast';

  async isAvailable(): Promise<boolean> {
    return true;
  }

  async scan(_workspaceDir: string, files: ParsedSourceFile[]): Promise<StaticFindingRaw[]> {
    const findings: StaticFindingRaw[] = [];
    const targetFiles = files.filter((f) => (f.language === 'typescript' || f.language === 'javascript') && !f.is_test);

    for (const file of targetFiles) {
      const lines = file.content.split('\n');
      lines.forEach((line, idx) => {
        const lineNum = idx + 1;

        // Hardcoded secret patterns
        if (/(?:secret|api_?key|jwt_?secret|password)\s*[:=]\s*['"][A-Za-z0-9_\-!@#$%^&*]{8,}['"]/i.test(line) && !/process\.env/.test(line)) {
          findings.push({
            rule_id: 'JS-SEC-001',
            scanner: 'ts-js-ast',
            category: 'Sensitive Data Protection',
            severity: 'CRITICAL',
            file_path: file.file_path,
            line_start: lineNum,
            line_end: lineNum,
            snippet: line.trim(),
            message: 'Hardcoded secret or credential literal detected in TypeScript/JavaScript source.',
            remediation: 'Read sensitive credentials from `process.env` instead of committing literals.',
            validation_test: `Verify ${file.file_path} uses process.env and contains no static secrets.`,
            confidence: 'HIGH',
          });
        }

        // Unsafe eval / Function
        if (/\b(?:eval|new Function)\s*\(/.test(line)) {
          findings.push({
            rule_id: 'JS-EXEC-001',
            scanner: 'ts-js-ast',
            category: 'Input Validation',
            severity: 'HIGH',
            file_path: file.file_path,
            line_start: lineNum,
            line_end: lineNum,
            snippet: line.trim(),
            message: 'Dynamic code evaluation (`eval` / `new Function`) detected.',
            remediation: 'Remove dynamic code evaluation and use structured parsers.',
            validation_test: 'Send malformed payload to endpoint and verify safe parsing failure.',
            confidence: 'HIGH',
          });
        }

        // SQL template literal concatenation
        if (/(?:query|execute)\s*\(\s*`[^`]*\$\{/.test(line)) {
          findings.push({
            rule_id: 'JS-SQLI-001',
            scanner: 'ts-js-ast',
            category: 'Input Validation',
            severity: 'CRITICAL',
            file_path: file.file_path,
            line_start: lineNum,
            line_end: lineNum,
            snippet: line.trim(),
            message: 'Template-literal interpolation passed directly to SQL query execution.',
            remediation: 'Use parameterized placeholders (`?` or `$1`) with bound parameter arrays.',
            validation_test: 'Test SQL metacharacters in request input and assert query parameterization.',
            confidence: 'HIGH',
          });
        }

        // Weak MD5/SHA1
        if (/createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/i.test(line)) {
          findings.push({
            rule_id: 'JS-CRYPTO-001',
            scanner: 'ts-js-ast',
            category: 'Password Security',
            severity: 'HIGH',
            file_path: file.file_path,
            line_start: lineNum,
            line_end: lineNum,
            snippet: line.trim(),
            message: 'Weak hash algorithm (MD5/SHA-1) used in `crypto.createHash`.',
            remediation: 'Use `crypto.scryptSync` or `argon2` for passwords, and SHA-256 for digests.',
            validation_test: 'Verify password hashes use salted scrypt/bcrypt/argon2.',
            confidence: 'HIGH',
          });
        }
      });
    }

    return findings;
  }
}
