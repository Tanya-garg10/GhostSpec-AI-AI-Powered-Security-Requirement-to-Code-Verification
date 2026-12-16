import { execFile } from 'child_process';
import path from 'path';
import { promisify } from 'util';
import type { AstSymbol, ParsedSourceFile, SecurityCategory, StaticFindingRaw } from '../types.ts';
import { SemgrepCliAdapter, TsJsStaticRuleScanner } from './semgrepScanner.ts';

const execFileAsync = promisify(execFile);

export interface RepositoryAnalysisOutput {
  symbols: AstSymbol[];
  staticFindings: StaticFindingRaw[];
  semgrepAvailable: boolean;
  analyzedFiles: string[];
  limitations: string[];
}

function extractTsJsSymbols(files: ParsedSourceFile[]): AstSymbol[] {
  const symbols: AstSymbol[] = [];
  const targetFiles = files.filter((f) => f.language === 'typescript' || f.language === 'javascript');

  for (const file of targetFiles) {
    const lines = file.content.split('\n');
    const fnRegex = /(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(|(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]/g;
    let match: RegExpExecArray | null;

    while ((match = fnRegex.exec(file.content)) !== null) {
      const upToMatch = file.content.slice(0, match.index);
      const lineStart = upToMatch.split('\n').length;
      const lineEnd = Math.min(lines.length, lineStart + 14);
      const snippet = lines.slice(lineStart - 1, lineEnd).join('\n');
      const name = match[1] || `${match[2]?.toUpperCase()} ${match[3]}`;
      const isRoute = Boolean(match[2]);
      const lower = `${name} ${snippet}`.toLowerCase();

      const categories: SecurityCategory[] = [];
      const signals: string[] = [];

      if (/(scrypt|bcrypt|argon2|hashpassword|verifypassword)/.test(lower)) {
        categories.push('Password Security');
        signals.push('strong_password_kdf');
      }
      if (/(jwt|bearer|authenticate|login|verifytoken|timingSafeEqual)/i.test(lower)) {
        categories.push('Authentication');
        signals.push('auth_token_or_login');
      }
      if (/(role|permission|requireauth|authorize|403|forbidden)/.test(lower)) {
        categories.push('Authorization');
        signals.push('authorization_check');
      }
      if (/(zod|validate|sanitize|prepare\(|parameter)/.test(lower)) {
        categories.push('Input Validation');
        signals.push('input_validation_schema');
      }
      if (/(encrypt|decrypt|aes|cipher|tls)/.test(lower)) {
        categories.push('Data Encryption');
        signals.push('encryption_primitive');
      }
      if (/(httponly|samesite|session|logout|cookie)/.test(lower)) {
        categories.push('Session Management');
        signals.push('session_cookie_control');
      }
      if (isRoute || /(ratelimit|cors|csrf)/.test(lower)) {
        categories.push('API Security');
        signals.push('api_endpoint_or_guard');
      }
      if (/(process\.env|redact|mask)/.test(lower)) {
        categories.push('Sensitive Data Protection');
        signals.push('secret_or_pii_protection');
      }
      if (/(audit|logger|logevent)/.test(lower)) {
        categories.push('Logging and Monitoring');
        signals.push('structured_audit_logging');
      }
      if (file.is_test) {
        signals.push('test_assertion');
      }

      symbols.push({
        name,
        kind: file.is_test ? 'test' : isRoute ? 'route' : 'function',
        file_path: file.file_path,
        line_start: lineStart,
        line_end: lineEnd,
        decorators: isRoute ? [`route:${match[2]} ${match[3]}`] : [],
        calls: [],
        snippet,
        categories,
        signals,
      });
    }
  }

  return symbols;
}

export async function analyzeRepository(
  workspaceDir: string,
  files: ParsedSourceFile[]
): Promise<RepositoryAnalysisOutput> {
  const limitations: string[] = [];
  const symbols: AstSymbol[] = [];
  const staticFindings: StaticFindingRaw[] = [];

  const pythonFiles = files.filter((f) => f.language === 'python');
  if (pythonFiles.length > 0) {
    const analyzerScript = path.resolve(process.cwd(), 'analyzer', 'python_ast_analyzer.py');
    const { stdout } = await execFileAsync('python3', [analyzerScript, workspaceDir], {
      timeout: 20000,
      maxBuffer: 8 * 1024 * 1024,
    });
    const pyResult = JSON.parse(stdout) as {
      analyzed_files: string[];
      symbols: AstSymbol[];
      findings: StaticFindingRaw[];
    };
    symbols.push(...(pyResult.symbols || []));
    staticFindings.push(...(pyResult.findings || []));
  }

  // TypeScript / JavaScript analysis
  const tsJsSymbols = extractTsJsSymbols(files);
  symbols.push(...tsJsSymbols);
  const tsScanner = new TsJsStaticRuleScanner();
  const tsFindings = await tsScanner.scan(workspaceDir, files);
  staticFindings.push(...tsFindings);

  // Semgrep Adapter
  const semgrepAdapter = new SemgrepCliAdapter();
  const semgrepAvailable = await semgrepAdapter.isAvailable();
  if (semgrepAvailable) {
    const semgrepFindings = await semgrepAdapter.scan(workspaceDir, files);
    staticFindings.push(...semgrepFindings);
  } else {
    limitations.push(
      'Semgrep CLI binary is not installed in the runtime container; static scanning used the built-in Python 3.11 AST analyzer and TypeScript/JavaScript structural rule scanner.'
    );
  }

  limitations.push(
    'Static analysis inspects parsed AST structures and control patterns without executing uploaded code; runtime environment variables, external WAFs, and infrastructure policies cannot be verified statically.'
  );

  return {
    symbols,
    staticFindings,
    semgrepAvailable,
    analyzedFiles: files.map((f) => f.file_path),
    limitations,
  };
}
