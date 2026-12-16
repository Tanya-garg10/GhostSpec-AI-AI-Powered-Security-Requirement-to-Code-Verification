import { GoogleGenAI } from '@google/genai';
import type { ExtractedRequirement, RequirementPriority, SecurityCategory } from '../types.ts';

const VALID_CATEGORIES: SecurityCategory[] = [
  'Authentication',
  'Authorization',
  'Password Security',
  'Data Encryption',
  'Input Validation',
  'Session Management',
  'API Security',
  'Sensitive Data Protection',
  'Logging and Monitoring',
];

const CATEGORY_KEYWORDS: Array<{ category: SecurityCategory; terms: string[]; criteria: string }> = [
  {
    category: 'Password Security',
    terms: ['password', 'bcrypt', 'argon2', 'scrypt', 'pbkdf2', 'hash', 'salt', 'credential storage', 'passphrase'],
    criteria: 'Verify password hashing uses a salted memory-hard KDF (bcrypt/argon2/scrypt) and never stores plaintext or MD5/SHA-1 hashes.',
  },
  {
    category: 'Authentication',
    terms: ['authenticate', 'authentication', 'login', 'sign in', 'jwt', 'bearer', 'token', 'mfa', 'multi-factor', 'oauth', 'credential verification'],
    criteria: 'Verify credential verification, signed token validation with strict algorithm checks, and fail-closed HTTP 401 responses.',
  },
  {
    category: 'Authorization',
    terms: ['authorize', 'authorization', 'rbac', 'role', 'permission', 'access control', 'privilege', 'admin only', 'ownership', '403'],
    criteria: 'Verify server-side role or resource-ownership enforcement on privileged endpoints before executing mutations or reads.',
  },
  {
    category: 'Input Validation',
    terms: ['validate', 'validation', 'sanitize', 'sanitization', 'sql injection', 'sqli', 'parameterized', 'xss', 'schema', 'pydantic', 'allowlist', 'path traversal'],
    criteria: 'Verify schema validation at API boundaries, parameterized database queries, and absence of unsafe eval/concatenation sinks.',
  },
  {
    category: 'Data Encryption',
    terms: ['encrypt', 'encryption', 'tls', 'https', 'aes', 'fernet', 'at rest', 'in transit', 'cipher', 'cryptographic'],
    criteria: 'Verify strong authenticated encryption (AES-GCM/Fernet) for sensitive persisted payloads and TLS enforcement in transit.',
  },
  {
    category: 'Session Management',
    terms: ['session', 'cookie', 'httponly', 'samesite', 'logout', 'revoke', 'timeout', 'expiration', 'expir'],
    criteria: 'Verify session expiration, server-side revocation or short-lived tokens, and HttpOnly/Secure/SameSite flags.',
  },
  {
    category: 'API Security',
    terms: ['rate limit', 'throttle', 'cors', 'csrf', 'api key', 'endpoint protection', 'headers'],
    criteria: 'Verify rate limiting, restricted CORS origins, and protected API route guards.',
  },
  {
    category: 'Sensitive Data Protection',
    terms: ['secret', 'api_key', 'environment variable', 'pii', 'redact', 'mask', 'hardcoded', 'env'],
    criteria: 'Verify secrets are loaded from environment variables and never hardcoded or leaked in responses/logs.',
  },
  {
    category: 'Logging and Monitoring',
    terms: ['audit log', 'logging', 'monitor', 'security event', 'telemetry', 'trace', 'alert'],
    criteria: 'Verify security-relevant events (login attempts, access denials, mutations) are recorded without logging plaintext secrets.',
  },
];

export function classifyCategory(text: string): { category: SecurityCategory; criteria: string } {
  const lower = text.toLowerCase();
  let best: { category: SecurityCategory; criteria: string; score: number } | null = null;

  for (const rule of CATEGORY_KEYWORDS) {
    let score = 0;
    for (const term of rule.terms) {
      if (lower.includes(term)) {
        score += term.includes(' ') ? 2 : 1;
      }
    }
    if (score > 0 && (!best || score > best.score)) {
      best = { category: rule.category, criteria: rule.criteria, score };
    }
  }

  return best
    ? { category: best.category, criteria: best.criteria }
    : {
        category: 'API Security',
        criteria: 'Verify explicit server-side control implementation and negative security test coverage.',
      };
}

function inferPriority(text: string): RequirementPriority {
  const lower = text.toLowerCase();
  if (/(critical|must never|strictly prohibited|at all times|sql injection|plaintext|hardcoded)/.test(lower)) {
    return 'CRITICAL';
  }
  if (/(must|shall|required|mandatory|enforce)/.test(lower)) {
    return 'HIGH';
  }
  if (/(should|recommended)/.test(lower)) {
    return 'MEDIUM';
  }
  return 'LOW';
}

export function extractRequirementsDeterministic(rawText: string, filename: string): ExtractedRequirement[] {
  const lines = rawText.split('\n').map((l) => l.trim());
  const extracted: ExtractedRequirement[] = [];
  let currentSection = 'General Specification';
  let seq = 1;

  // Match structured requirement lines: e.g. "REQ-01:", "SEC-1:", "1.", "- The system must..."
  const reqLineRegex = /^(?:(?:REQ|SEC|SR|FR|NFR)[-_ ]?\d+|(?:\d+\.)+\d*|\*|-)\s*[:.\-\]]?\s*(.+)$/i;
  const codePrefixRegex = /^((?:REQ|SEC|SR|FR|NFR)[-_ ]?\d+)\s*[:.\-\]]\s*(.+)$/i;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;

    // Heading detection: Markdown headers, SRS title lines, or short numbered section titles (e.g. "1. Password Security")
    const isNumberedHeading = /^\d+\.\s+[A-Z][A-Za-z0-9\s\-&/:]{2,50}$/.test(line) && !line.endsWith('.');
    const isDocumentTitle = /\b(specification|srs)\b/i.test(line) && !/^(?:REQ|SEC|SR|FR|NFR)[-_ ]?\d+/i.test(line) && !/\b(must|shall|should)\b/i.test(line);
    if (
      /^#{1,4}\s+/.test(line) ||
      isNumberedHeading ||
      isDocumentTitle ||
      (/^[A-Z0-9][A-Za-z0-9\s\-&/:]{3,60}$/.test(line) && !line.endsWith('.'))
    ) {
      currentSection = line.replace(/^#+\s*/, '').replace(/^\d+\.\s*/, '').trim();
      continue;
    }

    const explicitCodeMatch = line.match(codePrefixRegex);
    const genericMatch = line.match(reqLineRegex);
    const bodyText = explicitCodeMatch ? explicitCodeMatch[2].trim() : genericMatch ? genericMatch[1].trim() : line;

    const lower = bodyText.toLowerCase();
    const looksSecurityRelevant =
      Boolean(explicitCodeMatch) ||
      /(must|shall|should|require|encrypt|hash|auth|role|token|password|validat|sanitiz|secret|audit|log|session|rate limit|cors|csrf|sql|access control)/i.test(lower);

    if (!looksSecurityRelevant || bodyText.length < 25) {
      continue;
    }

    const reqCode = explicitCodeMatch
      ? explicitCodeMatch[1].toUpperCase().replace(/\s+/g, '-')
      : `REQ-${String(seq).padStart(2, '0')}`;

    const { category, criteria } = classifyCategory(`${currentSection} ${bodyText}`);
    const title = bodyText.length > 72 ? `${bodyText.slice(0, 69).trim()}...` : bodyText;

    extracted.push({
      req_code: reqCode,
      title,
      description: bodyText,
      category,
      priority: inferPriority(bodyText),
      source_reference: `${filename} · ${currentSection} (Line ${i + 1})`,
      verification_criteria: criteria,
    });
    seq++;
  }

  // Fallback paragraph split if no bullet/numbered requirements were matched
  if (extracted.length === 0) {
    const sentences = rawText
      .split(/(?<=[.!?])\s+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 25);

    for (const sentence of sentences.slice(0, 15)) {
      if (/(must|shall|security|password|auth|encrypt|validate|token|role|session|secret|log)/i.test(sentence)) {
        const { category, criteria } = classifyCategory(sentence);
        extracted.push({
          req_code: `REQ-${String(seq).padStart(2, '0')}`,
          title: sentence.length > 72 ? `${sentence.slice(0, 69).trim()}...` : sentence,
          description: sentence,
          category,
          priority: inferPriority(sentence),
          source_reference: `${filename} · Body`,
          verification_criteria: criteria,
        });
        seq++;
      }
    }
  }

  return extracted;
}

export async function extractRequirementsWithFallback(
  rawText: string,
  filename: string
): Promise<{ requirements: ExtractedRequirement[]; provider: 'gemini' | 'deterministic'; note?: string }> {
  const deterministic = extractRequirementsDeterministic(rawText, filename);

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY' || rawText.trim().length < 20) {
    return { requirements: deterministic, provider: 'deterministic' };
  }

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });

    const trimmedDoc = rawText.slice(0, 16000);
    const interaction = await ai.interactions.create({
      model: 'gemini-4-hydrogen',
      system_instruction:
        'You are a Secure SDLC requirements engineer. Extract ONLY security requirements explicitly present in the provided specification document. Never invent requirements not grounded in the text. Map each requirement to one of the 9 canonical security categories.',
      input: `Extract security requirements from "${filename}":\n\n${trimmedDoc}`,
      generation_config: { thinking_level: 'low' },
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            requirements: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  req_code: { type: 'string' },
                  title: { type: 'string' },
                  description: { type: 'string' },
                  category: { type: 'string' },
                  priority: { type: 'string' },
                  source_reference: { type: 'string' },
                  verification_criteria: { type: 'string' },
                },
                required: [
                  'req_code',
                  'title',
                  'description',
                  'category',
                  'priority',
                  'source_reference',
                  'verification_criteria',
                ],
              },
            },
          },
          required: ['requirements'],
        },
      },
    });

    const jsonStr = interaction.output_text?.trim();
    if (!jsonStr) {
      return { requirements: deterministic, provider: 'deterministic', note: 'Empty Gemini response; used deterministic parser.' };
    }

    const parsed = JSON.parse(jsonStr) as { requirements?: Array<Record<string, string>> };
    if (!Array.isArray(parsed.requirements) || parsed.requirements.length === 0) {
      return { requirements: deterministic, provider: 'deterministic' };
    }

    const normalized: ExtractedRequirement[] = parsed.requirements.map((item, idx) => {
      const cat = VALID_CATEGORIES.includes(item.category as SecurityCategory)
        ? (item.category as SecurityCategory)
        : classifyCategory(`${item.title} ${item.description}`).category;

      const prioRaw = (item.priority || 'HIGH').toUpperCase();
      const priority: RequirementPriority = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(prioRaw)
        ? (prioRaw as RequirementPriority)
        : 'HIGH';

      return {
        req_code: (item.req_code || `REQ-${String(idx + 1).padStart(2, '0')}`).trim(),
        title: (item.title || item.description || 'Security Requirement').slice(0, 100),
        description: item.description || item.title || '',
        category: cat,
        priority,
        source_reference: item.source_reference ? `${filename} · ${item.source_reference}` : filename,
        verification_criteria: item.verification_criteria || classifyCategory(item.description || '').criteria,
      };
    });

    return { requirements: normalized, provider: 'gemini' };
  } catch (err) {
    return {
      requirements: deterministic,
      provider: 'deterministic',
      note: `Gemini extraction unavailable (${err instanceof Error ? err.message : 'fallback'}); used deterministic parser.`,
    };
  }
}
