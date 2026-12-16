import type { ControlMappingResult } from './controlMapper.ts';
import type { SecurityFindingItem } from '../types.ts';

export interface RiskSummary {
  totalRequirements: number;
  implementedCount: number;
  partialCount: number;
  missingCount: number;
  reviewCount: number;
  coverageScore: number;
  severityDistribution: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO', number>;
  categoryBreakdown: Array<{
    category: string;
    implemented: number;
    partial: number;
    missing: number;
    review: number;
  }>;
}

export class RiskAnalyzer {
  summarize(mappings: ControlMappingResult[], findings: SecurityFindingItem[]): RiskSummary {
    const totalRequirements = mappings.length;
    let implementedCount = 0;
    let partialCount = 0;
    let missingCount = 0;
    let reviewCount = 0;

    const categoryMap = new Map<
      string,
      { category: string; implemented: number; partial: number; missing: number; review: number }
    >();

    for (const m of mappings) {
      if (!categoryMap.has(m.requirement.category)) {
        categoryMap.set(m.requirement.category, {
          category: m.requirement.category,
          implemented: 0,
          partial: 0,
          missing: 0,
          review: 0,
        });
      }
      const bucket = categoryMap.get(m.requirement.category)!;

      switch (m.status) {
        case 'IMPLEMENTED':
          implementedCount++;
          bucket.implemented++;
          break;
        case 'PARTIAL':
          partialCount++;
          bucket.partial++;
          break;
        case 'MISSING_EVIDENCE':
          missingCount++;
          bucket.missing++;
          break;
        case 'NEEDS_REVIEW':
          reviewCount++;
          bucket.review++;
          break;
      }
    }

    const weightedImplemented = implementedCount + partialCount * 0.5 + reviewCount * 0.25;
    const coverageScore =
      totalRequirements > 0 ? Math.round((weightedImplemented / totalRequirements) * 1000) / 10 : 0;

    const severityDistribution: RiskSummary['severityDistribution'] = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    };

    for (const f of findings) {
      severityDistribution[f.severity] = (severityDistribution[f.severity] || 0) + 1;
    }

    return {
      totalRequirements,
      implementedCount,
      partialCount,
      missingCount,
      reviewCount,
      coverageScore,
      severityDistribution,
      categoryBreakdown: Array.from(categoryMap.values()),
    };
  }
}
