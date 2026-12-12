import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch } from "../services/api";
import { GraphEdge, GraphNode, IncidentItem } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import { IncidentFlowGraph } from "../diagrams/IncidentFlowGraph";
import {
  ProvenanceBadge,
  SeverityBadge,
  StatusBadge,
  formatLocalTime,
} from "../components/common/Badges";

interface IncidentDetailResponse {
  incident: {
    incident_id: string;
    correlation_id: string | null;
    title: string;
    description: string;
    severity: string;
    status: string;
    first_observed: string;
    last_observed: string;
    affected_users: string[];
    affected_hosts: string[];
    source_ips: string[];
    destination_ips: string[];
    mitre_techniques: string[];
    correlation_explanation: string;
    recommended_actions: string[];
    provenance: string;
  };
  valid_statuses: string[];
  detections: {
    detection_id: string;
    rule_id: string;
    detection_name: string;
    category: string;
    severity: string;
    confidence: number;
    explanation: string;
  }[];
  notes: { id: number; author: string; content: string; created_at: string }[];
  audit_history: {
    id: number;
    actor: string;
    action: string;
    previous_value: string | null;
    new_value: string | null;
    detail: string | null;
    created_at: string;
  }[];
}

export const IncidentsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [statusFilter, setStatusFilter] = useState(searchParams.get("status") || "");
  const [severityFilter, setSeverityFilter] = useState(searchParams.get("severity") || "");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(searchParams.get("id"));
  const [activeTab, setActiveTab] = useState<"graph" | "detections" | "notes">("graph");
  const [noteText, setNoteText] = useState("");
  const [analystName, setAnalystName] = useState("analyst");

  const listQuery = useQuery({
    queryKey: ["incidents", statusFilter, severityFilter, search],
    queryFn: () => {
      const p = new URLSearchParams();
      if (statusFilter) p.set("status", statusFilter);
      if (severityFilter) p.set("severity", severityFilter);
      if (search.trim()) p.set("search", search.trim());
      const q = p.toString();
      return apiFetch<{ total: number; valid_statuses: string[]; incidents: IncidentItem[] }>(
        `/api/incidents${q ? `?${q}` : ""}`
      );
    },
  });

  const incidents = listQuery.data?.incidents || [];
  useEffect(() => {
    if (!selectedId && incidents.length > 0) {
      setSelectedId(incidents[0].incident_id);
    }
  }, [incidents, selectedId]);

  const detailQuery = useQuery({
    queryKey: ["incident-detail", selectedId],
    enabled: Boolean(selectedId),
    queryFn: () => apiFetch<IncidentDetailResponse>(`/api/incidents/${selectedId}`),
  });

  const graphQuery = useQuery({
    queryKey: ["incident-graph", selectedId],
    enabled: Boolean(selectedId),
    queryFn: () =>
      apiFetch<{ incident_id: string; graph: { nodes: GraphNode[]; edges: GraphEdge[] } }>(
        `/api/incidents/${selectedId}/graph`
      ),
  });

  const statusMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiFetch(`/api/incidents/${id}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status, actor: analystName }),
      }),
    onSuccess: () => queryClient.invalidateQueries(),
  });

  const noteMut = useMutation({
    mutationFn: ({ id, content }: { id: string; content: string }) =>
      apiFetch(`/api/incidents/${id}/notes`, {
        method: "POST",
        body: JSON.stringify({ content, author: analystName }),
      }),
    onSuccess: () => {
      setNoteText("");
      queryClient.invalidateQueries({ queryKey: ["incident-detail", selectedId] });
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2 text-xs">
          <input
            type="text"
            placeholder="Search incident ID or title..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 w-56"
          />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Statuses</option>
            {(listQuery.data?.valid_statuses || [
              "New",
              "Under Investigation",
              "Escalated",
              "Resolved",
              "False Positive",
            ]).map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <span className="text-xs font-mono text-slate-500">
          {listQuery.data?.total ?? 0} incident(s)
        </span>
      </div>

      {incidents.length === 0 ? (
        <EmptyState
          title="No Incidents Found"
          description="Correlate detected alerts in Correlation Analysis or load the controlled synthetic lab scenario in Data Sources."
          actionLabel="Go to Correlations"
          actionTo="/correlations"
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="panel overflow-hidden xl:col-span-4">
            <table className="w-full table-grid">
              <thead>
                <tr>
                  <th>Incident Case</th>
                  <th>Severity / Status</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    onClick={() => setSelectedId(inc.incident_id)}
                    className={`cursor-pointer hover:bg-slate-50 ${
                      selectedId === inc.incident_id ? "bg-[#EBF2F8]" : ""
                    }`}
                  >
                    <td>
                      <div className="font-mono text-xs font-semibold text-[#0F1E36]">{inc.incident_id}</div>
                      <div className="text-xs text-slate-800 mt-0.5 line-clamp-2">{inc.title}</div>
                      <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500">
                        <span>{inc.event_count} events</span>
                        <ProvenanceBadge provenance={inc.provenance} />
                      </div>
                    </td>
                    <td className="space-y-1">
                      <div><SeverityBadge severity={inc.severity} /></div>
                      <div><StatusBadge status={inc.status} /></div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="xl:col-span-8 space-y-4">
            {detailQuery.data ? (
              <>
                <div className="panel p-4 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-[#0F1E36]">
                          {detailQuery.data.incident.incident_id}
                        </span>
                        <SeverityBadge severity={detailQuery.data.incident.severity} />
                        <StatusBadge status={detailQuery.data.incident.status} />
                        <ProvenanceBadge provenance={detailQuery.data.incident.provenance} />
                      </div>
                      <h2 className="mt-1 text-base font-semibold text-slate-900">
                        {detailQuery.data.incident.title}
                      </h2>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <select
                        aria-label="Update incident status"
                        value={detailQuery.data.incident.status}
                        onChange={(e) =>
                          statusMut.mutate({
                            id: detailQuery.data!.incident.incident_id,
                            status: e.target.value,
                          })
                        }
                        className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 font-medium"
                      >
                        {detailQuery.data.valid_statuses.map((s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ))}
                      </select>
                      <Link
                        to={`/timeline?incident=${detailQuery.data.incident.incident_id}`}
                        className="px-2.5 py-1.5 border border-[#D8DEE6] rounded hover:bg-slate-50"
                      >
                        Timeline
                      </Link>
                      <Link
                        to={`/assistant?incident=${detailQuery.data.incident.incident_id}`}
                        className="px-2.5 py-1.5 bg-[#25578A] text-white rounded hover:bg-[#1E4771]"
                      >
                        Assistant
                      </Link>
                    </div>
                  </div>

                  {/* Compact Key Entities Strip */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs pt-2 border-t border-[#E8EDF3]">
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Observed Window (Local)</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {formatLocalTime(detailQuery.data.incident.first_observed)}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500">
                        to {formatLocalTime(detailQuery.data.incident.last_observed)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Affected Users</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {detailQuery.data.incident.affected_users.join(", ") || "-"}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Affected Hosts</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {detailQuery.data.incident.affected_hosts.join(", ") || "-"}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">MITRE Techniques</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {detailQuery.data.incident.mitre_techniques.join(", ") || "None"}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Investigation Tabs */}
                <div className="panel overflow-hidden">
                  <div className="flex border-b border-[#D8DEE6] bg-slate-50 text-xs">
                    {[
                      { id: "graph", label: "Relationship Graph" },
                      { id: "detections", label: `Detections & Actions (${detailQuery.data.detections.length})` },
                      { id: "notes", label: `Notes & Audit (${detailQuery.data.notes.length})` },
                    ].map((tab) => (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveTab(tab.id as any)}
                        className={`px-4 py-2.5 font-medium border-b-2 transition-colors ${
                          activeTab === tab.id
                            ? "border-[#25578A] text-[#0F1E36] bg-white"
                            : "border-transparent text-slate-600 hover:text-slate-900"
                        }`}
                      >
                        {tab.label}
                      </button>
                    ))}
                  </div>

                  <div className="p-4">
                    {activeTab === "graph" && (
                      <div className="space-y-3">
                        <div className="text-xs text-slate-600">
                          <strong>Correlation Basis:</strong> {detailQuery.data.incident.correlation_explanation}
                        </div>
                        {graphQuery.isLoading ? (
                          <div className="p-6 text-xs text-slate-500">Building incident entity graph...</div>
                        ) : (
                          <IncidentFlowGraph
                            nodes={graphQuery.data?.graph.nodes || []}
                            edges={graphQuery.data?.graph.edges || []}
                            heightClass="h-[430px]"
                          />
                        )}
                      </div>
                    )}

                    {activeTab === "detections" && (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="space-y-2">
                          <h3 className="text-xs font-semibold uppercase text-slate-700">
                            Triggered Detection Rules
                          </h3>
                          {detailQuery.data.detections.map((d) => (
                            <div key={d.detection_id} className="p-2.5 border border-[#E8EDF3] rounded text-xs">
                              <div className="flex justify-between font-mono text-[11px]">
                                <span className="font-semibold">{d.rule_id}</span>
                                <SeverityBadge severity={d.severity} />
                              </div>
                              <div className="mt-0.5 font-medium">{d.detection_name}</div>
                              <div className="mt-0.5 text-slate-600">{d.explanation}</div>
                            </div>
                          ))}
                        </div>
                        <div className="space-y-2">
                          <h3 className="text-xs font-semibold uppercase text-slate-700">
                            Recommended Investigation Steps
                          </h3>
                          <ul className="space-y-1.5 text-xs text-slate-700">
                            {detailQuery.data.incident.recommended_actions.map((act, idx) => (
                              <li key={idx} className="flex gap-2 p-2 bg-slate-50 border border-[#E8EDF3] rounded">
                                <span className="font-mono text-slate-400">{idx + 1}.</span>
                                <span>{act}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    )}

                    {activeTab === "notes" && (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="space-y-3">
                          <h3 className="text-xs font-semibold uppercase text-slate-700">Analyst Notes</h3>
                          <div className="space-y-2">
                            <input
                              type="text"
                              value={analystName}
                              onChange={(e) => setAnalystName(e.target.value)}
                              placeholder="Analyst identifier"
                              className="w-full text-xs border border-[#D8DEE6] rounded px-2.5 py-1"
                            />
                            <textarea
                              rows={2}
                              value={noteText}
                              onChange={(e) => setNoteText(e.target.value)}
                              placeholder="Record analytical observation..."
                              className="w-full text-xs border border-[#D8DEE6] rounded px-2.5 py-1.5"
                            />
                            <button
                              type="button"
                              disabled={!noteText.trim() || noteMut.isPending}
                              onClick={() =>
                                noteMut.mutate({ id: detailQuery.data!.incident.incident_id, content: noteText })
                              }
                              className="px-3 py-1.5 text-xs font-medium bg-[#172B4D] text-white rounded hover:bg-[#0F1E36] disabled:opacity-50"
                            >
                              Save Note
                            </button>
                          </div>
                          <div className="space-y-2 max-h-48 overflow-y-auto pt-2 border-t border-[#E8EDF3]">
                            {detailQuery.data.notes.length === 0 ? (
                              <p className="text-xs text-slate-500">No analyst notes yet.</p>
                            ) : (
                              detailQuery.data.notes.map((n) => (
                                <div key={n.id} className="p-2 bg-slate-50 border border-[#E8EDF3] rounded text-xs">
                                  <div className="flex justify-between text-[11px] text-slate-500">
                                    <span className="font-mono font-semibold">{n.author}</span>
                                    <span>{formatLocalTime(n.created_at)}</span>
                                  </div>
                                  <p className="mt-1 text-slate-800">{n.content}</p>
                                </div>
                              ))
                            )}
                          </div>
                        </div>
                        <div className="space-y-2">
                          <h3 className="text-xs font-semibold uppercase text-slate-700">Audit Trail</h3>
                          <div className="space-y-2 max-h-64 overflow-y-auto">
                            {detailQuery.data.audit_history.map((a) => (
                              <div key={a.id} className="text-xs border-l-2 border-[#25578A] pl-2.5 py-0.5">
                                <div className="flex justify-between text-[11px] text-slate-500">
                                  <span className="font-mono font-semibold text-slate-700">{a.action}</span>
                                  <span>{formatLocalTime(a.created_at)}</span>
                                </div>
                                <div className="text-slate-700">{a.detail}</div>
                                <div className="text-[11px] text-slate-500">Actor: {a.actor}</div>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </>
            ) : (
              <div className="panel p-6 text-xs text-slate-500">Select an incident to inspect case details.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
