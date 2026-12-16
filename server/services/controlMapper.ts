import type {
  AstSymbol,
  CodeEvidenceItem,
  ConfidenceLevel,
  ExtractedRequirement,
  RequirementStatus,
  SecurityCategory,
  StaticFindingRaw,
} from '../types.ts';

export interface ControlMappingResult {
  requirement: ExtractedRequirement;
  status: RequirementStatus;
  confidence: ConfidenceLevel;
  rationale: string;
  controlName: string;
  evidence: CodeEvidenceItem[];
  relatedFindings: StaticFindingRaw[];
}

export interface ControlAnalysisStrategy {
  category: SecurityCategory;
  controlName: string;
  evaluate(
    req: ExtractedRequirement,
    symbols: AstSymbol[],
    findings: StaticFindingRaw[]
  ): ControlMappingResult;
}

function getKeywordsForRequirement(req: ExtractedRequirement): string[] {
  const raw = `${req.title} ${req.description} ${req.verification_criteria}`.toLowerCase();
  const stopwords = new Set([
    'must', 'shall', 'should', 'system', 'application', 'users', 'user', 'with',
    'that', 'from', 'using', 'before', 'after', 'every', 'verify', 'ensure',
  ]);
  return Array.from(
    new Set(
      raw
        .replace(/[^a-z0-9_ ]/g, ' ')
        .split(/\s+/)
        .filter((w) => w.length >= 4 && !stopwords.has(w))
    )
  );
}

function buildEvidenceFromSymbols(
  symbols: AstSymbol[],
  controlName: string,
  category: SecurityCategory
): CodeEvidenceItem[] {
  return symbols.map((sym) => ({
    file_path: sym.file_path,
    symbol_name: sym.name,
    symbol_type: sym.kind,
    line_start: sym.line_start,
    line_end: sym.line_end,
    snippet: sym.snippet,
    evidence_type: sym.kind === 'test' ? 'TEST_EVIDENCE' : 'IMPLEMENTATION',
    control_name: controlName,
    confidence: sym.categories.includes(category) ? 'HIGH' : 'MEDIUM',
    explanation:
      sym.kind === 'test'
        ? `Test function \`${sym.name}\` in ${sym.file_path} exercises ${category} behavior.`
        : `Symbol \`${sym.name}\` (${sym.kind}) in ${sym.file_path} implements signals: ${sym.signals.join(', ') || category}.`,
  }));
}

class CategoryControlStrategy implements ControlAnalysisStrategy {
  category: SecurityCategory;
  controlName: string;
  private strongSignals: string[];
  private infraReviewHints: RegExp;

  constructor(
    category: SecurityCategory,
    controlName: string,
    strongSignals: string[],
    infraReviewHints: RegExp
  ) {
    this.category = category;
    this.controlName = controlName;
    this.strongSignals = strongSignals;
    this.infraReviewHints = infraReviewHints;
  }

  evaluate(
    req: ExtractedRequirement,
    symbols: AstSymbol[],
    findings: StaticFindingRaw[]
  ): ControlMappingResult {
    const reqText = `${req.title} ${req.description}`.toLowerCase();
    const keywords = getKeywordsForRequirement(req);

    // Match symbols classified in this security category or containing strong relevant AST signals
    const matchingSymbols = symbols.filter((sym) => {
      if (sym.categories.includes(this.category)) return true;
      if (sym.signals.some((s) => this.strongSignals.includes(s))) return true;
      return false;
    });

    const prodSymbols = matchingSymbols.filter((s) => s.kind !== 'test');
    const testSymbols = matchingSymbols.filter((s) => s.kind === 'test');

    // Also include test symbols whose name or snippet references the category/keywords
    const extraTests = symbols.filter(
      (s) =>
        s.kind === 'test' &&
        !testSymbols.includes(s) &&
        (s.categories.includes(this.category) ||
          keywords.some((kw) => `${s.name} ${s.snippet}`.toLowerCase().includes(kw)))
    );

    const allMatched = [...prodSymbols, ...testSymbols, ...extraTests].slice(0, 8);
    const categoryFindings = findings.filter((f) => f.category === this.category);
    const highOrCriticalFindings = categoryFindings.filter(
      (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH'
    );

    const evidence = buildEvidenceFromSymbols(allMatched, this.controlName, this.category);

    // Case 1: Requirement involves runtime/infrastructure/external controls that static AST alone cannot prove
    const requiresRuntimeReview = this.infraReviewHints.test(reqText);

    // Case 2: No production code evidence at all
    if (prodSymbols.length === 0 && categoryFindings.length === 0) {
      if (requiresRuntimeReview) {
        return {
          requirement: req,
          status: 'NEEDS_REVIEW',
          confidence: 'LOW',
          rationale: `Requirement references runtime, operational, or external behavior (${this.category}) with no decisive AST evidence in application source files. Manual architecture review required.`,
          controlName: this.controlName,
          evidence,
          relatedFindings: categoryFindings,
        };
      }
      return {
        requirement: req,
        status: 'MISSING_EVIDENCE',
        confidence: 'HIGH',
        rationale: `No AST symbols, security control patterns, or implementation signals matching "${this.controlName}" were detected across analyzed source files.`,
        controlName: this.controlName,
        evidence: [],
        relatedFindings: [],
      };
    }

    // Case 3: Production symbols exist, AND static scanner confirmed HIGH/CRITICAL flaws in the same domain
    if (highOrCriticalFindings.length > 0) {
      const taggedEvidence = evidence.map((ev) => ({
        ...ev,
        evidence_type: ev.evidence_type === 'TEST_EVIDENCE' ? ('TEST_EVIDENCE' as const) : ('PARTIAL_CONTROL' as const),
      }));
      return {
        requirement: req,
        status: 'PARTIAL',
        confidence: 'HIGH',
        rationale: `Found ${prodSymbols.length} related implementation symbol(s) for ${this.controlName}, but static analysis confirmed ${highOrCriticalFindings.length} high/critical security gap(s) (${highOrCriticalFindings.map((f) => f.rule_id).join(', ')}).`,
        controlName: this.controlName,
        evidence: taggedEvidence,
        relatedFindings: categoryFindings,
      };
    }

    // Case 4: Production symbols exist, check if strong signal matches or if it needs review
    const hasStrongSignal = prodSymbols.some((s) =>
      s.signals.some((sig) => this.strongSignals.includes(sig))
    );

    if (requiresRuntimeReview) {
      return {
        requirement: req,
        status: 'NEEDS_REVIEW',
        confidence: 'MEDIUM',
        rationale: `Found ${prodSymbols.length} supporting symbol(s) in code, but full enforcement depends on runtime configuration, external services, or operational policy that static AST analysis cannot verify alone.`,
        controlName: this.controlName,
        evidence,
        relatedFindings: categoryFindings,
      };
    }

    if (hasStrongSignal) {
      // Check specific completeness criteria for Password Security / Input Validation / Authorization
      const allSignals = new Set(prodSymbols.flatMap((s) => s.signals));
      if (this.category === 'Password Security' && !allSignals.has('strong_password_kdf')) {
        return {
          requirement: req,
          status: 'PARTIAL',
          confidence: 'MEDIUM',
          rationale: `Password handling code exists in ${prodSymbols.map((s) => s.file_path).join(', ')}, but no strong salted KDF (bcrypt/argon2/scrypt) call was confirmed.`,
          controlName: this.controlName,
          evidence,
          relatedFindings: categoryFindings,
        };
      }

      return {
        requirement: req,
        status: 'IMPLEMENTED',
        confidence: testSymbols.length + extraTests.length > 0 ? 'HIGH' : 'MEDIUM',
        rationale: `Verified ${prodSymbols.length} implementation symbol(s) for ${this.controlName}${testSymbols.length + extraTests.length > 0 ? ` and ${testSymbols.length + extraTests.length} supporting test(s)` : ''} with zero contradicting static findings.`,
        controlName: this.controlName,
        evidence,
        relatedFindings: categoryFindings,
      };
    }

    return {
      requirement: req,
      status: 'NEEDS_REVIEW',
      confidence: 'LOW',
      rationale: `Lexical matches found in ${prodSymbols.length} symbol(s), but static AST signals are inconclusive for ${this.controlName}. Manual review recommended.`,
      controlName: this.controlName,
      evidence,
      relatedFindings: categoryFindings,
    };
  }
}

export class ControlMapperEngine {
  private strategies: Map<SecurityCategory, ControlAnalysisStrategy>;

  constructor() {
    const list: ControlAnalysisStrategy[] = [
      new CategoryControlStrategy(
        'Password Security',
        'Salted Password Hashing & KDF Control',
        ['strong_password_kdf'],
        /(?:password history|dictionary check|complexity policy|rotation every)/
      ),
      new CategoryControlStrategy(
        'Authentication',
        'Credential Verification & Signed Token Guard',
        ['auth_token_or_login'],
        /(?:mfa|two-factor|biometric|hardware key|sso|identity provider|lockout)/
      ),
      new CategoryControlStrategy(
        'Authorization',
        'Role-Based Access & Ownership Enforcement',
        ['authorization_check'],
        /(?:tenant isolation|cross-account|external iam|policy engine)/
      ),
      new CategoryControlStrategy(
        'Input Validation',
        'Schema Validation & Parameterized Query Control',
        ['input_validation_schema'],
        /(?:waf|upstream gateway|content security policy)/
      ),
      new CategoryControlStrategy(
        'Data Encryption',
        'Authenticated Encryption & Transport Security',
        ['encryption_primitive'],
        /(?:kms|hsm|tls 1\.3|certificate pinning|at rest on disk)/
      ),
      new CategoryControlStrategy(
        'Session Management',
        'Session Lifecycle & Cookie Hardening',
        ['session_cookie_control'],
        /(?:concurrent session limit|idle timeout across cluster|redis ttl)/
      ),
      new CategoryControlStrategy(
        'API Security',
        'API Guardrails, Rate Limiting & CORS Policy',
        ['api_endpoint_or_guard'],
        /(?:ddos|api gateway|waf|ip allowlist)/
      ),
      new CategoryControlStrategy(
        'Sensitive Data Protection',
        'Environment Secret Isolation & PII Redaction',
        ['secret_or_pii_protection'],
        /(?:dlp|vault|secrets manager|gdpr erasure)/
      ),
      new CategoryControlStrategy(
        'Logging and Monitoring',
        'Structured Security Audit Logging',
        ['structured_audit_logging'],
        /(?:siem|immutable|tamper-evident|alerting|soc|log retention|splunk|datadog)/
      ),
    ];

    this.strategies = new Map(list.map((s) => [s.category, s]));
  }

  mapRequirements(
    requirements: ExtractedRequirement[],
    symbols: AstSymbol[],
    findings: StaticFindingRaw[]
  ): ControlMappingResult[] {
    return requirements.map((req) => {
      const strategy = this.strategies.get(req.category) || this.strategies.get('API Security')!;
      return strategy.evaluate(req, symbols, findings);
    });
  }
}
