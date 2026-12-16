import { GoogleGenAI } from '@google/genai';
import type { SecurityFindingItem, StaticFindingRaw } from '../types.ts';
import type { ControlMappingResult } from './controlMapper.ts';

export class GapDetector {
  detectGaps(
    mappings: ControlMappingResult[],
    staticFindings: StaticFindingRaw[],
    requirementIdsByCode: Map<string, string>
  ): SecurityFindingItem[] {
    const findings: SecurityFindingItem[] = [];
    let seq = 1;

    // 1. Confirmed static scanner findings (Python AST / TS-JS AST / Semgrep)
    for (const raw of staticFindings) {
      const matchingMapping = mappings.find((m) => m.requirement.category === raw.category);
      const reqCode = matchingMapping?.requirement.req_code ?? null;
      const reqId = reqCode ? requirementIdsByCode.get(reqCode) ?? null : null;

      findings.push({
        finding_code: `FND-${String(seq++).padStart(3, '0')}`,
        requirement_id: reqId,
        requirement_code: reqCode,
        category: raw.category,
        severity: raw.severity,
        origin: 'CONFIRMED_SCANNER',
        rule_id: raw.rule_id,
        file_path: raw.file_path,
        line_start: raw.line_start,
        line_end: raw.line_end,
        snippet: raw.snippet,
        explanation: raw.message,
        confidence: raw.confidence,
        remediation: raw.remediation,
        validation_test: raw.validation_test,
      });
    }

    // 2. Confirmed requirement-to-code gap findings for MISSING_EVIDENCE and NEEDS_REVIEW
    for (const mapping of mappings) {
      const reqId = requirementIdsByCode.get(mapping.requirement.req_code) ?? null;

      if (mapping.status === 'MISSING_EVIDENCE') {
        findings.push({
          finding_code: `FND-${String(seq++).padStart(3, '0')}`,
          requirement_id: reqId,
          requirement_code: mapping.requirement.req_code,
          category: mapping.requirement.category,
          severity: mapping.requirement.priority === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
          origin: 'CONFIRMED_SCANNER',
          rule_id: 'GHOSTSPEC-TRACE-MISSING',
          file_path: 'Repository-wide scan',
          line_start: 0,
          line_end: 0,
          snippet: 'No matching security control implementation detected across parsed AST symbols.',
          explanation: `${mapping.requirement.req_code} (${mapping.requirement.category}) lacks implementation evidence. ${mapping.rationale}`,
          confidence: mapping.confidence,
          remediation: `Implement ${mapping.controlName} to satisfy "${mapping.requirement.title}" and add automated regression tests.`,
          validation_test: mapping.requirement.verification_criteria,
        });
      } else if (mapping.status === 'NEEDS_REVIEW') {
        const primaryEv = mapping.evidence[0];
        findings.push({
          finding_code: `FND-${String(seq++).padStart(3, '0')}`,
          requirement_id: reqId,
          requirement_code: mapping.requirement.req_code,
          category: mapping.requirement.category,
          severity: 'MEDIUM',
          origin: 'CONFIRMED_SCANNER',
          rule_id: 'GHOSTSPEC-TRACE-REVIEW',
          file_path: primaryEv?.file_path || 'Architecture / Runtime Boundary',
          line_start: primaryEv?.line_start || 0,
          line_end: primaryEv?.line_end || 0,
          snippet: primaryEv?.snippet || 'Automated AST verification inconclusive for runtime or operational controls.',
          explanation: `${mapping.requirement.req_code} requires manual security verification. ${mapping.rationale}`,
          confidence: mapping.confidence,
          remediation: `Conduct manual code & deployment config review for ${mapping.controlName} and document verification evidence.`,
          validation_test: mapping.requirement.verification_criteria,
        });
      }
    }

    return findings;
  }

  async generateAiHypotheses(
    mappings: ControlMappingResult[],
    existingFindings: SecurityFindingItem[],
    analyzedFiles: string[]
  ): Promise<SecurityFindingItem[]> {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
      return [];
    }

    const partialOrReview = mappings.filter((m) => m.status === 'PARTIAL' || m.status === 'NEEDS_REVIEW');
    if (partialOrReview.length === 0) return [];

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const contextPayload = {
        analyzed_files: analyzedFiles.slice(0, 40),
        requirements_at_risk: partialOrReview.slice(0, 6).map((m) => ({
          req_code: m.requirement.req_code,
          category: m.requirement.category,
          status: m.status,
          description: m.requirement.description,
          evidence_files: m.evidence.map((e) => `${e.file_path}:${e.line_start}-${e.line_end}`),
        })),
        confirmed_findings: existingFindings.slice(0, 8).map((f) => ({
          rule_id: f.rule_id,
          file_path: f.file_path,
          line_start: f.line_start,
          explanation: f.explanation,
        })),
      };

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        system_instruction:
          'You are a Secure SDLC architect. Propose at most 2 architectural security hypotheses based STRICTLY on the provided analyzed_files and requirements_at_risk. NEVER invent file paths or line numbers that are not in analyzed_files. Use file_path "Architectural Hypothesis" if no specific file applies.',
        input: JSON.stringify(contextPayload),
        generation_config: { thinking_level: 'low' },
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              hypotheses: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    requirement_code: { type: 'string' },
                    category: { type: 'string' },
                    severity: { type: 'string' },
                    file_path: { type: 'string' },
                    explanation: { type: 'string' },
                    remediation: { type: 'string' },
                    validation_test: { type: 'string' },
                  },
                  required: [
                    'requirement_code',
                    'category',
                    'severity',
                    'file_path',
                    'explanation',
                    'remediation',
                    'validation_test',
                  ],
                },
              },
            },
            required: ['hypotheses'],
          },
        },
      });

      const rawJson = interaction.output_text?.trim();
      if (!rawJson) return [];
      const parsed = JSON.parse(rawJson) as { hypotheses?: Array<Record<string, string>> };
      if (!Array.isArray(parsed.hypotheses)) return [];

      const validFiles = new Set(analyzedFiles);
      const baseIndex = existingFindings.length + 1;

      return parsed.hypotheses.slice(0, 2).map((h, i) => {
        const matchedReq = mappings.find((m) => m.requirement.req_code === h.requirement_code);
        const safeFile = validFiles.has(h.file_path) ? h.file_path : 'Architectural Hypothesis';
        const sev = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes((h.severity || '').toUpperCase())
          ? (h.severity.toUpperCase() as SecurityFindingItem['severity'])
          : 'MEDIUM';

        return {
          finding_code: `AIH-${String(baseIndex + i).padStart(3, '0')}`,
          requirement_id: null,
          requirement_code: matchedReq?.requirement.req_code || null,
          category: matchedReq?.requirement.category || 'API Security',
          severity: sev,
          origin: 'AI_HYPOTHESIS',
          rule_id: 'GEMINI-HYPOTHESIS',
          file_path: safeFile,
          line_start: 0,
          line_end: 0,
          snippet: 'AI-generated security hypothesis derived from specification & traceability context (requires engineer confirmation).',
          explanation: h.explanation,
          confidence: 'MEDIUM',
          remediation: h.remediation,
          validation_test: h.validation_test,
        };
      });
    } catch {
      return [];
    }
  }
}
