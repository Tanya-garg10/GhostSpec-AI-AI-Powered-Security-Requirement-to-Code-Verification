import type { TraceabilityEdge } from '../types.ts';
import type { ControlMappingResult } from './controlMapper.ts';

export class TraceabilityEngine {
  buildGraph(
    mappings: ControlMappingResult[],
    requirementIdsByCode: Map<string, string>
  ): TraceabilityEdge[] {
    const edges: TraceabilityEdge[] = [];
    const seenEdgeKeys = new Set<string>();

    const addEdge = (edge: Omit<TraceabilityEdge, 'id'>) => {
      const key = `${edge.source_node_id}->${edge.target_node_id}:${edge.relationship}`;
      if (seenEdgeKeys.has(key)) return;
      seenEdgeKeys.add(key);
      edges.push({
        id: `tr_${edges.length + 1}_${Math.random().toString(36).slice(2, 7)}`,
        ...edge,
      });
    };

    for (const mapping of mappings) {
      const reqId = requirementIdsByCode.get(mapping.requirement.req_code) || mapping.requirement.req_code;
      const reqNodeId = `req:${mapping.requirement.req_code}`;
      const controlSlug = mapping.controlName.toLowerCase().replace(/[^a-z0-9]+/g, '_');
      const controlNodeId = `ctrl:${controlSlug}`;

      addEdge({
        source_node_id: reqNodeId,
        source_type: 'REQUIREMENT',
        source_label: `${mapping.requirement.req_code}: ${mapping.requirement.title}`,
        target_node_id: controlNodeId,
        target_type: 'CONTROL',
        target_label: mapping.controlName,
        relationship: 'REQUIRES_CONTROL',
        metadata: {
          requirement_id: reqId,
          req_code: mapping.requirement.req_code,
          category: mapping.requirement.category,
          priority: mapping.requirement.priority,
          status: mapping.status,
          confidence: mapping.confidence,
          rationale: mapping.rationale,
        },
      });

      const prodEvidence = mapping.evidence.filter((e) => e.evidence_type !== 'TEST_EVIDENCE');
      const testEvidence = mapping.evidence.filter((e) => e.evidence_type === 'TEST_EVIDENCE');

      for (const ev of prodEvidence) {
        const fileNodeId = `file:${ev.file_path}`;
        const evNodeId = `ev:${ev.file_path}:${ev.symbol_name}:${ev.line_start}`;

        addEdge({
          source_node_id: controlNodeId,
          source_type: 'CONTROL',
          source_label: mapping.controlName,
          target_node_id: fileNodeId,
          target_type: 'FILE',
          target_label: ev.file_path,
          relationship: 'IMPLEMENTED_IN_FILE',
          metadata: {
            file_path: ev.file_path,
            category: mapping.requirement.category,
          },
        });

        addEdge({
          source_node_id: fileNodeId,
          source_type: 'FILE',
          source_label: ev.file_path,
          target_node_id: evNodeId,
          target_type: 'EVIDENCE',
          target_label: `${ev.symbol_name} (L${ev.line_start}–${ev.line_end})`,
          relationship: 'CONTAINS_EVIDENCE',
          metadata: {
            file_path: ev.file_path,
            symbol_name: ev.symbol_name,
            symbol_type: ev.symbol_type,
            line_start: ev.line_start,
            line_end: ev.line_end,
            snippet: ev.snippet,
            evidence_type: ev.evidence_type,
            explanation: ev.explanation,
          },
        });

        for (const testEv of testEvidence) {
          const testNodeId = `test:${testEv.file_path}:${testEv.symbol_name}:${testEv.line_start}`;
          addEdge({
            source_node_id: evNodeId,
            source_type: 'EVIDENCE',
            source_label: `${ev.symbol_name} (L${ev.line_start}–${ev.line_end})`,
            target_node_id: testNodeId,
            target_type: 'TEST',
            target_label: `${testEv.symbol_name} (${testEv.file_path})`,
            relationship: 'VERIFIED_BY_TEST',
            metadata: {
              file_path: testEv.file_path,
              symbol_name: testEv.symbol_name,
              line_start: testEv.line_start,
              line_end: testEv.line_end,
              snippet: testEv.snippet,
              explanation: testEv.explanation,
            },
          });
        }
      }

      // If test evidence exists without prod evidence, link from control directly
      if (prodEvidence.length === 0 && testEvidence.length > 0) {
        for (const testEv of testEvidence) {
          const testNodeId = `test:${testEv.file_path}:${testEv.symbol_name}:${testEv.line_start}`;
          addEdge({
            source_node_id: controlNodeId,
            source_type: 'CONTROL',
            source_label: mapping.controlName,
            target_node_id: testNodeId,
            target_type: 'TEST',
            target_label: `${testEv.symbol_name} (${testEv.file_path})`,
            relationship: 'TESTED_BY',
            metadata: {
              file_path: testEv.file_path,
              symbol_name: testEv.symbol_name,
              line_start: testEv.line_start,
              line_end: testEv.line_end,
              snippet: testEv.snippet,
              explanation: testEv.explanation,
            },
          });
        }
      }
    }

    return edges;
  }
}
