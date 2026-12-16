import { useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import type { TraceabilityRow } from '../types';

interface TraceabilityGraphViewProps {
  traceability: TraceabilityRow[];
}

interface GraphNodePayload {
  title: string;
  nodeType: TraceabilityRow['source_type'];
  status?: string;
  metadata: Record<string, unknown>;
}

const COLUMN_X: Record<TraceabilityRow['source_type'], number> = {
  REQUIREMENT: 40,
  CONTROL: 330,
  FILE: 620,
  EVIDENCE: 900,
  TEST: 1180,
};

const NODE_COLORS: Record<TraceabilityRow['source_type'], { border: string; bg: string; tag: string }> = {
  REQUIREMENT: { border: '#1D4ED8', bg: '#EFF6FF', tag: 'Requirement' },
  CONTROL: { border: '#0284C7', bg: '#F0F9FF', tag: 'Security Control' },
  FILE: { border: '#475569', bg: '#F8FAFC', tag: 'Source File' },
  EVIDENCE: { border: '#059669', bg: '#ECFDF5', tag: 'Code Evidence' },
  TEST: { border: '#7C3AED', bg: '#F5F3FF', tag: 'Test Evidence' },
};

export function TraceabilityGraphView({ traceability }: TraceabilityGraphViewProps) {
  const [selectedNode, setSelectedNode] = useState<GraphNodePayload | null>(null);

  const { nodes, edges } = useMemo(() => {
    const nodeMap = new Map<
      string,
      { id: string; type: TraceabilityRow['source_type']; label: string; metadata: Record<string, unknown> }
    >();

    for (const row of traceability) {
      if (!nodeMap.has(row.source_node_id)) {
        nodeMap.set(row.source_node_id, {
          id: row.source_node_id,
          type: row.source_type,
          label: row.source_label,
          metadata: row.metadata || {},
        });
      }
      if (!nodeMap.has(row.target_node_id)) {
        nodeMap.set(row.target_node_id, {
          id: row.target_node_id,
          type: row.target_type,
          label: row.target_label,
          metadata: row.metadata || {},
        });
      }
    }

    const rowIndexByCol: Record<TraceabilityRow['source_type'], number> = {
      REQUIREMENT: 0,
      CONTROL: 0,
      FILE: 0,
      EVIDENCE: 0,
      TEST: 0,
    };

    const rfNodes: Node[] = [];
    for (const item of nodeMap.values()) {
      const colX = COLUMN_X[item.type] ?? 40;
      const idx = rowIndexByCol[item.type]++;
      const styleMeta = NODE_COLORS[item.type] || NODE_COLORS.FILE;
      const statusText =
        item.type === 'REQUIREMENT' && typeof item.metadata.status === 'string'
          ? ` · ${item.metadata.status.replace('_', ' ')}`
          : '';

      rfNodes.push({
        id: item.id,
        position: { x: colX, y: 40 + idx * 115 },
        data: {
          label: (
            <div className="text-left">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                {styleMeta.tag}
                {statusText}
              </div>
              <div className="mt-1 text-xs font-semibold text-[#0F172A] line-clamp-2">
                {item.label}
              </div>
            </div>
          ),
          payload: {
            title: item.label,
            nodeType: item.type,
            status: typeof item.metadata.status === 'string' ? item.metadata.status : undefined,
            metadata: item.metadata,
          } satisfies GraphNodePayload,
        },
        style: {
          width: 235,
          borderRadius: 10,
          border: `1.5px solid ${styleMeta.border}`,
          background: styleMeta.bg,
          padding: '10px 12px',
          cursor: 'pointer',
        },
      });
    }

    const rfEdges: Edge[] = traceability.map((tr) => ({
      id: tr.id,
      source: tr.source_node_id,
      target: tr.target_node_id,
      label: tr.relationship.replace(/_/g, ' ').toLowerCase(),
      labelStyle: { fontSize: 10, fill: '#64748B' },
      markerEnd: { type: MarkerType.ArrowClosed, color: '#64748B' },
      style: { stroke: '#94A3B8', strokeWidth: 1.5 },
    }));

    return { nodes: rfNodes, edges: rfEdges };
  }, [traceability]);

  if (traceability.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-10 text-center">
        <p className="text-sm font-semibold text-[#0F172A]">No Traceability Graph Available</p>
        <p className="mt-1 text-sm text-slate-500">
          Run an analysis to generate the Requirement → Control → File → Evidence → Test graph.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A]">Requirement-to-Code Traceability Graph</h1>
          <p className="mt-1 text-sm text-slate-600">
            Click any node along the Requirement → Security Control → Source File → Code Evidence → Test chain
            to inspect underlying evidence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs text-slate-600">
          <span>Requirement</span>
          <span aria-hidden="true">→</span>
          <span>Control</span>
          <span aria-hidden="true">→</span>
          <span>Source File</span>
          <span aria-hidden="true">→</span>
          <span>Code Evidence</span>
          <span aria-hidden="true">→</span>
          <span>Test Evidence</span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="h-[580px] rounded-xl border border-slate-200 bg-white overflow-hidden lg:col-span-8">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            fitView
            fitViewOptions={{ padding: 0.18 }}
            onNodeClick={(_event, node) => {
              const payload = (node.data as { payload?: GraphNodePayload })?.payload;
              if (payload) setSelectedNode(payload);
            }}
          >
            <Background color="#E2E8F0" gap={20} />
            <Controls />
            <MiniMap zoomable pannable nodeStrokeWidth={2} />
          </ReactFlow>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-4">
          <h2 className="text-sm font-bold text-[#0F172A]">Node Evidence Inspector</h2>
          {selectedNode ? (
            <div className="mt-4 space-y-3 text-xs">
              <div>
                <p className="font-semibold text-slate-500">Node Type</p>
                <p className="mt-0.5 font-semibold text-[#1D4ED8]">
                  {NODE_COLORS[selectedNode.nodeType]?.tag || selectedNode.nodeType}
                </p>
              </div>

              <div>
                <p className="font-semibold text-slate-500">Label</p>
                <p className="mt-0.5 text-sm font-semibold text-[#0F172A]">{selectedNode.title}</p>
              </div>

              {selectedNode.status && (
                <div>
                  <p className="font-semibold text-slate-500">Verification Status</p>
                  <p className="mt-0.5 font-mono font-semibold text-[#0F172A]">{selectedNode.status}</p>
                </div>
              )}

              {typeof selectedNode.metadata.rationale === 'string' && (
                <div>
                  <p className="font-semibold text-slate-500">Rationale</p>
                  <p className="mt-0.5 leading-relaxed text-slate-700">{selectedNode.metadata.rationale}</p>
                </div>
              )}

              {typeof selectedNode.metadata.explanation === 'string' && (
                <div>
                  <p className="font-semibold text-slate-500">Explanation</p>
                  <p className="mt-0.5 leading-relaxed text-slate-700">{selectedNode.metadata.explanation}</p>
                </div>
              )}

              {typeof selectedNode.metadata.file_path === 'string' && (
                <div>
                  <p className="font-semibold text-slate-500">File Location</p>
                  <p className="mt-0.5 font-mono text-[#0F172A]">
                    {selectedNode.metadata.file_path}
                    {selectedNode.metadata.line_start
                      ? `:${selectedNode.metadata.line_start}–${selectedNode.metadata.line_end}`
                      : ''}
                  </p>
                </div>
              )}

              {typeof selectedNode.metadata.snippet === 'string' && (
                <div>
                  <p className="font-semibold text-slate-500">Parsed Source Snippet</p>
                  <pre className="mt-1.5 max-h-60 overflow-auto rounded-lg bg-slate-900 p-3 font-mono text-[11px] leading-relaxed text-slate-100">
                    {selectedNode.metadata.snippet}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <p className="mt-4 text-sm text-slate-500">
              Select any node in the interactive graph to inspect its file location, AST symbol, rationale, and
              source code evidence.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
