import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { apiFetch } from "../services/api";
import { CorrelationItem, GraphEdge, GraphNode, IncidentItem } from "../types/security";
import { IncidentFlowGraph } from "../diagrams/IncidentFlowGraph";
import { EmptyState } from "../components/common/EmptyState";
import { ProvenanceBadge, SeverityBadge, StatusBadge } from "../components/common/Badges";

interface CorrelationGraphResponse {
  correlation: CorrelationItem;
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
}

export const CorrelationsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const corrQuery = useQuery({
    queryKey: ["correlations"],
    queryFn: () => apiFetch<{ correlations: CorrelationItem[] }>("/api/correlations"),
  });

  const incQuery = useQuery({
    queryKey: ["incidents-summary"],
    queryFn: () => apiFetch<{ total: number; incidents: IncidentItem[] }>("/api/incidents"),
  });

  const correlations = corrQuery.data?.correlations || [];
  const incidents = incQuery.data?.incidents || [];

  useEffect(() => {
    if (!selectedId && correlations.length > 0) {
      setSelectedId(correlations[0].correlation_id);
    }
  }, [correlations, selectedId]);

  const graphQuery = useQuery({
    queryKey: ["correlation-graph", selectedId],
    enabled: Boolean(selectedId),
    queryFn: () => apiFetch<CorrelationGraphResponse>(`/api/correlations/${selectedId}`),
  });

  const runCorrMut = useMutation({
    mutationFn: () => apiFetch("/api/correlations/run", { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries(),
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 bg-white border border-[#D8DEE6] rounded px-3.5 py-2.5">
        <div className="text-xs text-slate-600">
          Deterministic multi-factor event correlation and correlated incident queue ({incidents.length} incident case(s)).
        </div>
        <button
          type="button"
          onClick={() => runCorrMut.mutate()}
          disabled={runCorrMut.isPending}
          className="px-3 py-1.5 text-xs font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
        >
          {runCorrMut.isPending ? "Correlating..." : "Run Correlation Engine"}
        </button>
      </div>

      {correlations.length === 0 ? (
        <EmptyState
          title="No Correlated Clusters or Incidents Recorded"
          description="Ingest security events and run rule detections before executing correlation clustering."
          actionLabel="Go to Data Sources"
          actionTo="/sources"
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-4 space-y-2.5">
            {correlations.map((c) => {
              const shared = c.shared_entities || {};
              return (
                <div
                  key={c.correlation_id}
                  onClick={() => setSelectedId(c.correlation_id)}
                  className={`panel p-3.5 cursor-pointer transition-colors space-y-2 ${
                    selectedId === c.correlation_id ? "border-[#25578A] bg-[#EBF2F8]/50" : "hover:bg-slate-50"
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-[#0F1E36]">{c.correlation_id}</span>
                    <span className="font-mono px-1.5 py-0.5 bg-white border border-[#D8DEE6] rounded text-[11px]">
                      score {c.correlation_score.toFixed(2)} ({c.confidence_label})
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-900">{c.title}</div>
                  <div className="flex flex-wrap gap-1 text-[10px] font-mono">
                    {(shared.hosts || []).map((h) => (
                      <span key={`h-${h}`} className="px-1.5 py-0.5 bg-emerald-50 text-emerald-800 border border-emerald-200 rounded">
                        host:{h}
                      </span>
                    ))}
                    {(shared.users || []).map((u) => (
                      <span key={`u-${u}`} className="px-1.5 py-0.5 bg-blue-50 text-blue-800 border border-blue-200 rounded">
                        user:{u}
                      </span>
                    ))}
                    {(shared.source_ips || []).map((ip) => (
                      <span key={`ip-${ip}`} className="px-1.5 py-0.5 bg-amber-50 text-amber-800 border border-amber-200 rounded">
                        src:{ip}
                      </span>
                    ))}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-500 pt-1 border-t border-[#E8EDF3]">
                    <span>{c.event_ids.length} events • {c.detection_ids.length} alerts</span>
                    <ProvenanceBadge provenance={c.provenance} />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="xl:col-span-8 space-y-4">
            {graphQuery.data && (
              <div className="panel p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-[#0F1E36]">{graphQuery.data.correlation.title}</h2>
                    <div className="text-[11px] text-slate-500 font-mono">
                      Deterministic Rule/Attribute Correlation • Window: {graphQuery.data.correlation.window_seconds}s
                    </div>
                  </div>
                  {graphQuery.data.correlation.incident_id && (
                    <div className="flex gap-2">
                      <Link
                        to={`/investigation?incident=${graphQuery.data.correlation.incident_id}`}
                        className="px-2.5 py-1 text-xs font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771]"
                      >
                        Open Investigation Workspace
                      </Link>
                      <Link
                        to={`/assistant?incident=${graphQuery.data.correlation.incident_id}`}
                        className="px-2.5 py-1 text-xs font-medium bg-[#0F1E36] text-white rounded hover:bg-[#172B4D]"
                      >
                        AI Investigation
                      </Link>
                    </div>
                  )}
                </div>

                <IncidentFlowGraph
                  nodes={graphQuery.data.graph.nodes}
                  edges={graphQuery.data.graph.edges}
                  heightClass="h-[400px]"
                />

                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {graphQuery.data.correlation.contributing_factors.map((f, idx) => (
                    <div key={idx} className="p-2 bg-slate-50 border border-[#D8DEE6] rounded text-xs">
                      <div className="flex justify-between font-mono text-[11px] font-semibold text-[#0F1E36]">
                        <span>{f.factor}</span>
                        <span>+{f.weight}</span>
                      </div>
                      <div className="text-slate-600 mt-0.5 text-[11px]">{f.detail}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Correlated Incident Queue */}
            {incidents.length > 0 && (
              <div className="panel overflow-hidden">
                <div className="px-4 py-2.5 border-b border-[#D8DEE6]">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                    Correlated Incident Cases
                  </h3>
                </div>
                <table className="w-full table-grid">
                  <thead>
                    <tr>
                      <th>Incident</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Events</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.map((inc) => (
                      <tr key={inc.incident_id}>
                        <td>
                          <div className="font-mono text-xs font-semibold text-[#0F1E36]">{inc.incident_id}</div>
                          <div className="text-xs text-slate-700">{inc.title}</div>
                        </td>
                        <td><SeverityBadge severity={inc.severity} /></td>
                        <td><StatusBadge status={inc.status} /></td>
                        <td className="font-mono text-xs">{inc.event_count}</td>
                        <td>
                          <Link
                            to={`/investigation?incident=${inc.incident_id}`}
                            className="text-xs font-medium text-[#25578A] hover:underline"
                          >
                            Investigate
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
