import React, { useMemo } from "react";
import { GraphEdge, GraphNode } from "../types/security";

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  onSelectNode: (node: GraphNode) => void;
}

const TYPE_STYLE: Record<GraphNode["node_type"], { fill: string; stroke: string; label: string }> = {
  detection: { fill: "#FEF2F2", stroke: "#B91C1C", label: "ALERT" },
  event: { fill: "#F8FAFC", stroke: "#25578A", label: "EVENT" },
  account: { fill: "#EFF6FF", stroke: "#1D4ED8", label: "USER" },
  host: { fill: "#F0FDF4", stroke: "#15803D", label: "HOST" },
  ip: { fill: "#FFFBEB", stroke: "#B45309", label: "IP" },
  process: { fill: "#F8FAFC", stroke: "#475569", label: "PROC" },
  domain: { fill: "#F5F3FF", stroke: "#5B21B6", label: "DOMAIN" },
  incident: { fill: "#0F1E36", stroke: "#0F1E36", label: "INC" },
};

export const CorrelationGraphSvg: React.FC<Props> = ({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
}) => {
  const layout = useMemo(() => {
    const detections = nodes.filter((n) => n.node_type === "detection");
    const events = nodes.filter((n) => n.node_type === "event");
    const entities = nodes.filter(
      (n) => n.node_type === "account" || n.node_type === "host" || n.node_type === "ip"
    );

    const width = 880;
    const maxRows = Math.max(detections.length, events.length, entities.length, 1);
    const height = Math.max(360, maxRows * 58 + 80);

    const positions: Record<string, { x: number; y: number }> = {};
    const placeColumn = (list: GraphNode[], x: number) => {
      const step = (height - 60) / Math.max(list.length, 1);
      list.forEach((node, idx) => {
        positions[node.id] = { x, y: 40 + step * idx + step / 2 };
      });
    };

    placeColumn(detections, 140);
    placeColumn(events, 440);
    placeColumn(entities, 740);

    return { width, height, positions };
  }, [nodes]);

  if (nodes.length === 0) {
    return (
      <div className="p-6 text-xs text-slate-500 text-center">
        No relationship graph nodes recorded for this correlation.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto border border-[#D8DEE6] bg-white rounded">
      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="w-full min-w-[720px] h-auto select-none"
        role="img"
        aria-label="Correlation relationship graph"
      >
        <text x="140" y="22" textAnchor="middle" className="fill-slate-500 text-[11px] font-semibold">
          DETECTIONS
        </text>
        <text x="440" y="22" textAnchor="middle" className="fill-slate-500 text-[11px] font-semibold">
          CORRELATED EVENTS
        </text>
        <text x="740" y="22" textAnchor="middle" className="fill-slate-500 text-[11px] font-semibold">
          ENTITIES (USER / HOST / IP)
        </text>

        {/* Edges */}
        {edges.map((edge, idx) => {
          const src = layout.positions[edge.source];
          const dst = layout.positions[edge.target];
          if (!src || !dst) return null;
          const isEventLink = edge.source.startsWith("event:") && edge.target.startsWith("event:");
          const path = isEventLink
            ? `M ${src.x} ${src.y} C ${src.x - 65} ${src.y}, ${dst.x - 65} ${dst.y}, ${dst.x} ${dst.y}`
            : `M ${src.x} ${src.y} L ${dst.x} ${dst.y}`;
          return (
            <g key={`${edge.source}-${edge.target}-${idx}`}>
              <path
                d={path}
                fill="none"
                stroke={isEventLink ? "#25578A" : "#CBD5E1"}
                strokeWidth={isEventLink ? 1.5 : 1.1}
                strokeDasharray={isEventLink ? "3 2" : undefined}
              >
                <title>{`${edge.relationship_type}: ${edge.reason}`}</title>
              </path>
            </g>
          );
        })}

        {/* Nodes */}
        {nodes.map((node) => {
          const pos = layout.positions[node.id];
          if (!pos) return null;
          const style = TYPE_STYLE[node.node_type];
          const selected = selectedNodeId === node.id;
          const shortLabel = node.label.length > 26 ? `${node.label.slice(0, 24)}...` : node.label;
          return (
            <g
              key={node.id}
              transform={`translate(${pos.x}, ${pos.y})`}
              onClick={() => onSelectNode(node)}
              className="cursor-pointer"
            >
              <rect
                x={-110}
                y={-18}
                width={220}
                height={36}
                rx={4}
                fill={style.fill}
                stroke={selected ? "#0F1E36" : style.stroke}
                strokeWidth={selected ? 2.2 : 1.2}
              />
              <text x={-100} y={-2} className="fill-slate-500 text-[9px] font-mono font-semibold">
                {style.label}
              </text>
              <text x={-100} y={11} className="fill-slate-800 text-[11px] font-medium">
                {shortLabel}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};
