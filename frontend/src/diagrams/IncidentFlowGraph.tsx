import React, { useMemo, useState } from "react";
import {
  Background,
  Controls,
  Edge,
  MarkerType,
  MiniMap,
  Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GraphEdge, GraphEntityType, GraphNode } from "../types/security";

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  heightClass?: string;
}

const ENTITY_META: Record<
  GraphEntityType,
  { label: string; bg: string; border: string; shapeClass: string }
> = {
  incident: { label: "INCIDENT", bg: "#0F1E36", border: "#0F1E36", shapeClass: "rounded" },
  detection: { label: "RULE", bg: "#FEF2F2", border: "#B91C1C", shapeClass: "rounded" },
  event: { label: "EVENT", bg: "#FFFFFF", border: "#25578A", shapeClass: "rounded-sm" },
  ip: { label: "IP", bg: "#FFFBEB", border: "#B45309", shapeClass: "rounded-full" },
  account: { label: "USER", bg: "#EFF6FF", border: "#1D4ED8", shapeClass: "rounded-full" },
  host: { label: "HOST", bg: "#F0FDF4", border: "#15803D", shapeClass: "rounded" },
  process: { label: "PROCESS", bg: "#F8FAFC", border: "#475569", shapeClass: "rounded" },
  domain: { label: "DOMAIN", bg: "#F5F3FF", border: "#5B21B6", shapeClass: "rounded-full" },
};

const COLUMN_ORDER: Record<GraphEntityType, number> = {
  ip: 0,
  account: 0,
  host: 1,
  process: 1,
  domain: 1,
  event: 2,
  detection: 3,
  incident: 4,
};

export const IncidentFlowGraph: React.FC<Props> = ({
  nodes,
  edges,
  heightClass = "h-[460px]",
}) => {
  const [hiddenTypes, setHiddenTypes] = useState<Set<GraphEntityType>>(new Set());
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [showEdgeLabels, setShowEdgeLabels] = useState(true);

  const presentTypes = useMemo(() => {
    const s = new Set<GraphEntityType>();
    nodes.forEach((n) => s.add(n.node_type));
    return Array.from(s);
  }, [nodes]);

  const { flowNodes, flowEdges } = useMemo(() => {
    const visibleNodes = nodes.filter((n) => !hiddenTypes.has(n.node_type));
    const visibleIds = new Set(visibleNodes.map((n) => n.id));

    // Group into columns for crisp deterministic left-to-right kill-chain layout
    const colBuckets: Record<number, GraphNode[]> = { 0: [], 1: [], 2: [], 3: [], 4: [] };
    visibleNodes.forEach((n) => {
      const col = COLUMN_ORDER[n.node_type] ?? 2;
      colBuckets[col].push(n);
    });

    const rfNodes: Node[] = [];
    Object.entries(colBuckets).forEach(([colIdxStr, colList]) => {
      const colIdx = Number(colIdxStr);
      const x = colIdx * 235 + 30;
      colList.forEach((n, rowIdx) => {
        const meta = ENTITY_META[n.node_type] || ENTITY_META.event;
        const isDark = n.node_type === "incident";
        const isSelected = selectedNode?.id === n.id;
        rfNodes.push({
          id: n.id,
          position: { x, y: rowIdx * 76 + 30 },
          data: {
            raw: n,
            label: (
              <div className="text-left leading-tight">
                <div
                  className={`text-[9px] font-mono font-semibold tracking-wider ${
                    isDark ? "text-slate-300" : "text-slate-500"
                  }`}
                >
                  {meta.label}
                  {n.severity ? ` • ${n.severity.toUpperCase()}` : ""}
                </div>
                <div
                  className={`text-[11px] font-medium truncate max-w-[165px] ${
                    isDark ? "text-white" : "text-slate-900"
                  }`}
                >
                  {n.label}
                </div>
                {n.subtitle && n.subtitle !== n.label && (
                  <div
                    className={`text-[10px] font-mono truncate max-w-[165px] ${
                      isDark ? "text-slate-300" : "text-slate-500"
                    }`}
                  >
                    {n.subtitle}
                  </div>
                )}
              </div>
            ),
          },
          style: {
            backgroundColor: meta.bg,
            border: `${isSelected ? 2.5 : 1.5}px solid ${isSelected ? "#0F1E36" : meta.border}`,
            borderRadius: n.node_type === "ip" || n.node_type === "account" || n.node_type === "domain" ? "9999px" : "4px",
            padding: "6px 12px",
            width: 195,
            boxShadow: isSelected ? "0 0 0 2px rgba(37,87,138,0.25)" : "none",
          },
        });
      });
    });

    const rfEdges: Edge[] = edges
      .filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))
      .map((e, idx) => {
        const isTrigger = e.relationship_type === "triggered_by_event" || e.relationship_type === "groups_detection";
        const isEventPair = e.source.startsWith("event:") && e.target.startsWith("event:");
        return {
          id: `e-${idx}-${e.source}-${e.target}`,
          source: e.source,
          target: e.target,
          label: showEdgeLabels ? e.relationship_type.replace(/_/g, " ") : undefined,
          labelStyle: { fontSize: 9, fill: "#475569", fontFamily: "monospace" },
          labelBgStyle: { fill: "#FFFFFF", fillOpacity: 0.85 },
          markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: isTrigger ? "#B91C1C" : "#25578A" },
          style: {
            stroke: isTrigger ? "#B91C1C" : isEventPair ? "#25578A" : "#94A3B8",
            strokeWidth: isTrigger ? 1.8 : isEventPair ? 1.5 : 1.1,
            strokeDasharray: isEventPair ? "4 2" : undefined,
          },
          data: { raw: e },
        };
      });

    return { flowNodes: rfNodes, flowEdges: rfEdges };
  }, [nodes, edges, hiddenTypes, selectedNode, showEdgeLabels]);

  const toggleType = (t: GraphEntityType) => {
    setHiddenTypes((prev) => {
      const next = new Set(prev);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  };

  if (nodes.length === 0) {
    return (
      <div className="border border-[#D8DEE6] bg-white rounded p-6 text-center text-xs text-slate-600">
        Not enough correlated events to construct a relationship graph. Run the detection and correlation pipeline on related security events first.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Entity Filter & Legend Controls */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-50 border border-[#D8DEE6] rounded px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-semibold text-slate-500 mr-1">Entities:</span>
          {presentTypes.map((t) => {
            const meta = ENTITY_META[t] || ENTITY_META.event;
            const active = !hiddenTypes.has(t);
            return (
              <button
                key={t}
                type="button"
                onClick={() => toggleType(t)}
                className={`px-2 py-0.5 text-[11px] font-mono rounded border transition-opacity ${
                  active ? "opacity-100 font-semibold" : "opacity-40"
                }`}
                style={{
                  backgroundColor: t === "incident" ? "#0F1E36" : meta.bg,
                  borderColor: meta.border,
                  color: t === "incident" ? "#FFFFFF" : "#1E293B",
                }}
              >
                {meta.label} ({nodes.filter((n) => n.node_type === t).length})
              </button>
            );
          })}
        </div>
        <label className="flex items-center gap-1.5 text-[11px] text-slate-700 cursor-pointer">
          <input
            type="checkbox"
            checked={showEdgeLabels}
            onChange={(e) => setShowEdgeLabels(e.target.checked)}
          />
          Show edge labels
        </label>
      </div>

      {/* Interactive React Flow Canvas */}
      <div className={`border border-[#D8DEE6] rounded bg-white ${heightClass}`}>
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          fitView
          minZoom={0.25}
          maxZoom={2}
          onNodeClick={(_evt, node) => {
            setSelectedNode((node.data as any)?.raw || null);
            setSelectedEdge(null);
          }}
          onEdgeClick={(_evt, edge) => {
            setSelectedEdge((edge.data as any)?.raw || null);
            setSelectedNode(null);
          }}
        >
          <Background color="#E2E8F0" gap={20} />
          <Controls showInteractive={false} />
          <MiniMap nodeStrokeWidth={2} zoomable pannable />
        </ReactFlow>
      </div>

      {/* Selected Node / Edge Evidence Inspector */}
      {selectedNode && (
        <div className="panel p-3.5 text-xs space-y-2 bg-slate-50">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-[#0F1E36]">
              Selected {selectedNode.node_type.toUpperCase()}: {selectedNode.label}
            </div>
            <span className="font-mono text-[11px] text-slate-500">ref: {selectedNode.ref_id}</span>
          </div>
          {selectedNode.meta && (
            <pre className="p-2 bg-white border border-[#D8DEE6] rounded font-mono text-[11px] overflow-x-auto max-h-40">
              {JSON.stringify(selectedNode.meta, null, 2)}
            </pre>
          )}
          <div>
            <div className="text-[11px] font-semibold text-slate-600 mb-1">Explainable Relationships:</div>
            <ul className="space-y-0.5 text-[11px] text-slate-700">
              {edges
                .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                .slice(0, 10)
                .map((e, i) => (
                  <li key={i}>
                    • <span className="font-mono font-semibold">{e.relationship_type}</span>: {e.reason}
                  </li>
                ))}
            </ul>
          </div>
        </div>
      )}

      {selectedEdge && (
        <div className="panel p-3 text-xs bg-slate-50 space-y-1">
          <div className="font-mono font-semibold text-[#0F1E36]">
            Relationship: {selectedEdge.relationship_type} (weight {selectedEdge.weight})
          </div>
          <div className="text-slate-700">{selectedEdge.reason}</div>
        </div>
      )}
    </div>
  );
};
