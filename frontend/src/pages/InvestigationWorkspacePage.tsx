import React, { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch, getApiBaseUrl } from "../services/api";
import { GraphEdge, GraphNode, IncidentItem, TimelineItem } from "../types/security";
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
  timeline: TimelineItem[];
  detections: {
    detection_id: string;
    rule_id: string;
    detection_name: string;
    category: string;
    severity: string;
    confidence: number;
    explanation: string;
  }[];
  iocs: {
    id: number;
    ioc_type: string;
    ioc_value: string;
    context_classification: string;
    is_private_or_internal: boolean;
  }[];
  mitre_mappings: {
    technique_id: string;
    name: string;
    tactic: string;
    mapping_explanation: string;
    supporting_evidence: string[];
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

const CATEGORY_COLORS: Record<string, string> = {
  authentication: "#25578A",
  process: "#C2410C",
  command: "#B91C1C",
  network: "#0F766E",
  system: "#475569",
};

interface Props {
  defaultTab?: "overview" | "timeline" | "graph" | "notes";
}

export const InvestigationWorkspacePage: React.FC<Props> = ({ defaultTab = "overview" }) => {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const initialId = searchParams.get("incident") || searchParams.get("id");

  const [statusFilter, setStatusFilter] = useState(searchParams.get("status") || "");
  const [severityFilter, setSeverityFilter] = useState(searchParams.get("severity") || "");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(initialId);
  const [activeTab, setActiveTab] = useState<"overview" | "timeline" | "graph" | "notes">(defaultTab);

  // Timeline filters & zoom
  const [tlCategory, setTlCategory] = useState("");
  const [tlSeverity, setTlSeverity] = useState("");
  const [zoomPercent, setZoomPercent] = useState(100);
  const [selectedTimelineEvent, setSelectedTimelineEvent] = useState<TimelineItem | null>(null);

  // Notes state
  const [noteText, setNoteText] = useState("");
  const [analystName, setAnalystName] = useState("analyst");
  const [showTechDetails, setShowTechDetails] = useState(false);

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

  const timelineQuery = useQuery({
    queryKey: ["timeline", selectedId, tlCategory, tlSeverity],
    enabled: Boolean(selectedId),
    queryFn: () => {
      const p = new URLSearchParams();
      if (tlCategory) p.set("category", tlCategory);
      if (tlSeverity) p.set("severity", tlSeverity);
      const q = p.toString();
      return apiFetch<{ incident_id: string; timeline: TimelineItem[] }>(
        `/api/incidents/${selectedId}/timeline${q ? `?${q}` : ""}`
      );
    },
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

  const pdfExportMut = useMutation({
    mutationFn: async (incidentId: string) => {
      const rep = await apiFetch<{ report_id: string }>("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify({ incident_id: incidentId, report_format: "pdf", generated_by: analystName }),
      });
      window.open(`${getApiBaseUrl()}/api/reports/${rep.report_id}/download`, "_blank", "noopener,noreferrer");
      return rep;
    },
  });

  const tlItems = timelineQuery.data?.timeline || [];
  const gantt = useMemo(() => {
    if (tlItems.length === 0) return null;
    const times = tlItems.map((i) => new Date(i.timestamp).getTime());
    const minT = Math.min(...times);
    const maxT = Math.max(...times);
    const span = Math.max(1000, maxT - minT);
    const rows = Array.from(new Set(tlItems.map((i) => `${i.event_category}: ${i.event_action}`)));
    const width = Math.max(700, Math.round(700 * (zoomPercent / 100)));
    const leftMargin = 185;
    const rightPad = 40;
    const plotW = width - leftMargin - rightPad;
    const rowH = 30;
    const topMargin = 24;
    const height = topMargin + rows.length * rowH + 32;

    const plotted = tlItems.map((item) => {
      const t = new Date(item.timestamp).getTime();
      const x = leftMargin + ((t - minT) / span) * plotW;
      const rowIdx = rows.indexOf(`${item.event_category}: ${item.event_action}`);
      const y = topMargin + rowIdx * rowH + rowH / 2;
      return { item, x, y };
    });

    const ticks = Array.from({ length: 5 }, (_, i) => {
      const frac = i / 4;
      const t = minT + frac * span;
      return {
        x: leftMargin + frac * plotW,
        label: new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      };
    });

    return { width, height, leftMargin, plotW, topMargin, rowH, rows, plotted, ticks };
  }, [tlItems, zoomPercent]);

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#D8DEE6] rounded px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            placeholder="Search incident ID or title..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 w-52"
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
        <span className="text-xs font-mono text-slate-500">{listQuery.data?.total ?? 0} case(s)</span>
      </div>

      {incidents.length === 0 ? (
        <EmptyState
          title="No Incidents Available"
          description="Ingest security logs in Data Sources or run correlation in Correlation & Incidents to generate investigation cases."
          actionLabel="Go to Correlation & Incidents"
          actionTo="/correlations"
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Case Selector Column */}
          <div className="panel overflow-hidden xl:col-span-3">
            <table className="w-full table-grid">
              <thead>
                <tr>
                  <th>Case Queue</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    onClick={() => {
                      setSelectedId(inc.incident_id);
                      setSelectedTimelineEvent(null);
                    }}
                    className={`cursor-pointer hover:bg-slate-50 ${
                      selectedId === inc.incident_id ? "bg-[#EBF2F8]" : ""
                    }`}
                  >
                    <td className="space-y-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-mono text-xs font-semibold text-[#0F1E36]">{inc.incident_id}</span>
                        <SeverityBadge severity={inc.severity} />
                      </div>
                      <div className="text-xs text-slate-800 line-clamp-2">{inc.title}</div>
                      <div className="flex items-center justify-between text-[10px]">
                        <StatusBadge status={inc.status} />
                        <span className="font-mono text-slate-500">{inc.event_count} events</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Unified Investigation Workspace */}
          <div className="xl:col-span-9 space-y-4">
            {detailQuery.data ? (
              <>
                <div className="panel p-4 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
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
                      <button
                        type="button"
                        disabled={pdfExportMut.isPending}
                        onClick={() => pdfExportMut.mutate(detailQuery.data!.incident.incident_id)}
                        className="px-2.5 py-1.5 border border-[#D8DEE6] bg-white rounded hover:bg-slate-50"
                      >
                        {pdfExportMut.isPending ? "Generating PDF..." : "Export PDF"}
                      </button>
                      <Link
                        to={`/assistant?incident=${detailQuery.data.incident.incident_id}`}
                        className="px-3 py-1.5 bg-[#0F1E36] text-white rounded hover:bg-[#172B4D]"
                      >
                        AI Investigation
                      </Link>
                    </div>
                  </div>

                  {/* Key Entities Strip */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs pt-2 border-t border-[#E8EDF3]">
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Observed Window (Local)</div>
                      <div className="font-mono text-[11px] mt-0.5">{formatLocalTime(detailQuery.data.incident.first_observed)}</div>
                      <div className="font-mono text-[11px] text-slate-500">to {formatLocalTime(detailQuery.data.incident.last_observed)}</div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Affected Users / Hosts</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {detailQuery.data.incident.affected_users.join(", ") || "-"} / {detailQuery.data.incident.affected_hosts.join(", ") || "-"}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Source / Dest IPs</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {detailQuery.data.incident.source_ips.join(", ") || "-"} -&gt; {detailQuery.data.incident.destination_ips.join(", ") || "-"}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">MITRE &amp; IOCs</div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {detailQuery.data.incident.mitre_techniques.join(", ") || "None"} ({detailQuery.data.iocs.length} IOCs)
                      </div>
                    </div>
                  </div>
                </div>

                {/* Unified Workspace Tabs */}
                <div className="panel overflow-hidden">
                  <div className="flex flex-wrap border-b border-[#D8DEE6] bg-slate-50 text-xs">
                    {[
                      { id: "overview", label: `Case Overview & Evidence (${detailQuery.data.detections.length} Alerts)` },
                      { id: "timeline", label: `Chronological Timeline (${tlItems.length})` },
                      { id: "graph", label: "Relationship Graph" },
                      { id: "notes", label: `Analyst Notes & Audit (${detailQuery.data.notes.length})` },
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
                    {activeTab === "overview" && (
                      <div className="space-y-4">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                          <div className="space-y-2">
                            <h3 className="text-xs font-semibold uppercase text-slate-700">
                              Triggered Detections
                            </h3>
                            {detailQuery.data.detections.map((d) => (
                              <div key={d.detection_id} className="p-2.5 border border-[#E8EDF3] rounded text-xs">
                                <div className="flex justify-between font-mono text-[11px]">
                                  <span className="font-semibold text-[#0F1E36]">{d.rule_id}</span>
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

                        <div className="border-t border-[#E8EDF3] pt-3">
                          <button
                            type="button"
                            onClick={() => setShowTechDetails(!showTechDetails)}
                            className="text-xs font-medium text-[#25578A] hover:underline"
                          >
                            {showTechDetails ? "Hide Correlation & MITRE Details" : "Expand Correlation, MITRE & IOC Technical Details"}
                          </button>
                          {showTechDetails && (
                            <div className="mt-3 space-y-3 text-xs">
                              <div className="p-2.5 bg-slate-50 border border-[#D8DEE6] rounded">
                                <strong>Correlation Rationale:</strong> {detailQuery.data.incident.correlation_explanation}
                              </div>
                              {detailQuery.data.mitre_mappings.length > 0 && (
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                  {detailQuery.data.mitre_mappings.map((m) => (
                                    <div key={m.technique_id} className="p-2 border border-[#E8EDF3] rounded">
                                      <span className="font-mono font-semibold text-[#0F1E36]">{m.technique_id}</span>{" "}
                                      — {m.name} ({m.tactic})
                                      <div className="text-[11px] text-slate-600 mt-0.5">{m.mapping_explanation}</div>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    )}

                    {activeTab === "timeline" && (
                      <div className="space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap gap-2">
                            <select
                              value={tlCategory}
                              onChange={(e) => setTlCategory(e.target.value)}
                              className="border border-[#D8DEE6] bg-white rounded px-2 py-1"
                            >
                              <option value="">All Categories</option>
                              <option value="authentication">Authentication</option>
                              <option value="process">Process</option>
                              <option value="command">Command</option>
                              <option value="network">Network</option>
                            </select>
                            <select
                              value={tlSeverity}
                              onChange={(e) => setTlSeverity(e.target.value)}
                              className="border border-[#D8DEE6] bg-white rounded px-2 py-1"
                            >
                              <option value="">All Severities</option>
                              <option value="critical">Critical</option>
                              <option value="high">High</option>
                              <option value="medium">Medium</option>
                              <option value="info">Info</option>
                            </select>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="text-slate-500">Zoom:</span>
                            <input
                              type="range"
                              min={100}
                              max={225}
                              step={25}
                              value={zoomPercent}
                              onChange={(e) => setZoomPercent(Number(e.target.value))}
                            />
                            <span className="font-mono text-[11px]">{zoomPercent}%</span>
                          </div>
                        </div>

                        {gantt ? (
                          <div className="overflow-x-auto border border-[#E8EDF3] rounded bg-[#F8FAFC]">
                            <svg width={gantt.width} height={gantt.height} className="block select-none">
                              {gantt.rows.map((label, rIdx) => {
                                const yCenter = gantt.topMargin + rIdx * gantt.rowH + gantt.rowH / 2;
                                return (
                                  <g key={label}>
                                    <rect
                                      x={0}
                                      y={gantt.topMargin + rIdx * gantt.rowH}
                                      width={gantt.width}
                                      height={gantt.rowH}
                                      fill={rIdx % 2 === 0 ? "#FFFFFF" : "#F8FAFC"}
                                    />
                                    <line x1={gantt.leftMargin} y1={yCenter} x2={gantt.leftMargin + gantt.plotW} y2={yCenter} stroke="#E2E8F0" />
                                    <text x={8} y={yCenter + 4} className="fill-slate-700 text-[10px] font-mono">
                                      {label.length > 25 ? `${label.slice(0, 23)}..` : label}
                                    </text>
                                  </g>
                                );
                              })}
                              {gantt.ticks.map((tk, i) => (
                                <g key={i}>
                                  <line x1={tk.x} y1={gantt.topMargin} x2={tk.x} y2={gantt.height - 24} stroke="#E2E8F0" strokeDasharray="2 2" />
                                  <text x={tk.x} y={gantt.height - 8} textAnchor="middle" className="fill-slate-500 text-[10px] font-mono">
                                    {tk.label}
                                  </text>
                                </g>
                              ))}
                              {gantt.plotted.map(({ item, x, y }) => {
                                const color = CATEGORY_COLORS[item.event_category] || "#475569";
                                const isSelected = selectedTimelineEvent?.event_id === item.event_id;
                                return (
                                  <g
                                    key={item.event_id}
                                    transform={`translate(${x}, ${y})`}
                                    onClick={() => setSelectedTimelineEvent(item)}
                                    className="cursor-pointer"
                                  >
                                    {item.detections.length > 0 && <circle r={9} fill="none" stroke="#B91C1C" strokeWidth={1.5} />}
                                    <rect
                                      x={-5}
                                      y={-6}
                                      width={10}
                                      height={12}
                                      rx={2}
                                      fill={color}
                                      stroke={isSelected ? "#0F1E36" : "#FFFFFF"}
                                      strokeWidth={isSelected ? 2 : 1}
                                    >
                                      <title>{`${formatLocalTime(item.timestamp)} | ${item.event_id} | ${item.description}`}</title>
                                    </rect>
                                  </g>
                                );
                              })}
                            </svg>
                          </div>
                        ) : (
                          <div className="text-xs text-slate-500">No timeline events match filters.</div>
                        )}

                        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
                          <div className="space-y-2 max-h-64 overflow-y-auto">
                            {tlItems.map((item) => (
                              <div
                                key={item.event_id}
                                onClick={() => setSelectedTimelineEvent(item)}
                                className={`p-2 border rounded cursor-pointer text-xs ${
                                  selectedTimelineEvent?.event_id === item.event_id
                                    ? "border-[#25578A] bg-[#EBF2F8]/60"
                                    : "border-[#E8EDF3] hover:bg-slate-50"
                                }`}
                              >
                                <div className="flex justify-between font-mono text-[11px]">
                                  <span>{formatLocalTime(item.timestamp)}</span>
                                  <span>{item.event_id}</span>
                                </div>
                                <div className="font-medium mt-0.5">{item.description}</div>
                              </div>
                            ))}
                          </div>
                          <div className="p-3 bg-slate-50 border border-[#D8DEE6] rounded text-xs">
                            <div className="font-semibold text-[#0F1E36] mb-1.5">Raw Event Evidence Inspector</div>
                            {selectedTimelineEvent ? (
                              <pre className="text-[11px] font-mono overflow-auto max-h-56 bg-white p-2 border border-[#E8EDF3] rounded">
                                {JSON.stringify(selectedTimelineEvent.raw_event, null, 2)}
                              </pre>
                            ) : (
                              <div className="text-slate-500">Click any timeline marker or event row to inspect raw log data.</div>
                            )}
                          </div>
                        </div>
                      </div>
                    )}

                    {activeTab === "graph" && (
                      <div className="space-y-2.5">
                        <div className="text-xs text-slate-600">
                          <strong>Correlation Basis:</strong> {detailQuery.data.incident.correlation_explanation}
                        </div>
                        <IncidentFlowGraph
                          nodes={graphQuery.data?.graph.nodes || []}
                          edges={graphQuery.data?.graph.edges || []}
                          heightClass="h-[430px]"
                        />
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
              <div className="panel p-6 text-xs text-slate-500">Select an incident case to investigate.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
