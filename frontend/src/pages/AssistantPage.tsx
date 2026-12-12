import React, { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileDown,
  Info,
  Loader2,
  Play,
  ShieldAlert,
} from "lucide-react";
import { useSearchParams } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiFetch, getApiBaseUrl } from "../services/api";
import { GraphEdge, GraphNode, IncidentItem, SecurityEventItem } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import {
  ProvenanceBadge,
  SeverityBadge,
  StatusBadge,
  formatLocalTime,
} from "../components/common/Badges";
import { IncidentFlowGraph } from "../diagrams/IncidentFlowGraph";

interface EngineStatusResponse {
  available: boolean;
  status: string;
  engine: string;
  runtime: string;
  model: string;
  ml_model_algorithm: string | null;
  ml_dataset: string | null;
  external_api_used: boolean;
}

interface LocalInvestigationReport {
  report_type: string;
  incident: {
    incident_id: string;
    title: string;
    severity: string;
    status: string;
    provenance: string;
    first_observed_utc: string;
    last_observed_utc: string;
    affected_users: string[];
    affected_hosts: string[];
    source_ips: string[];
    destination_ips: string[];
    correlation_explanation: string;
    correlation_score?: number;
    contributing_factors?: { factor?: string; detail?: string; score_delta?: number }[];
  };
  executive_summary: string;
  threat_classification: {
    primary_classification: string;
    detection_categories: string[];
    rule_ids: string[];
    ml_flow_classifications: string[];
    ml_applicability_note: string;
  };
  severity_reasoning: string;
  attack_sequence: {
    event_id: string;
    timestamp: string;
    category: string;
    action: string;
    outcome: string;
    severity: string;
    hostname: string | null;
    username: string | null;
    source_ip: string | null;
    description: string;
    detections: { rule_id: string; detection_name: string }[];
  }[];
  confirmed_observations: { label: string; detail: string; event_ids: string[] }[];
  suspicious_activity_analysis: string;
  evidence_linked_findings: {
    title: string;
    severity: string;
    confidence?: string;
    analysis: string;
    conditions?: string[];
    event_ids: string[];
  }[];
  possible_attack_hypotheses: {
    hypothesis: string;
    confidence: string;
    rationale: string;
    supporting_event_ids: string[];
  }[];
  mitre_techniques: {
    technique_id: string;
    name: string;
    tactic: string;
    detection_rules: string[];
    supporting_evidence: string[];
    mapping_explanation: string;
  }[];
  ioc_summary: {
    type: string;
    value: string;
    is_private_or_internal: boolean;
    classification: string;
    extraction_method: string;
  }[];
  ioc_counts?: { total: number; external: number; internal_or_context: number };
  recommended_actions: string[];
  evidence_gaps_and_limitations: string[];
  confidence_assessment: {
    level: string;
    correlation_score: number;
    matched_rule_count: number;
    verified_event_count: number;
  };
  graph?: { nodes: GraphNode[]; edges: GraphEdge[] };
  graph_summary: { node_count: number; edge_count: number };
  metadata: {
    engine?: string;
    model_id: string;
    provider: string;
    external_api_used?: boolean;
    generated_at_utc: string;
    duration_ms?: number;
    verified_event_count: number;
  };
}

interface SavedInvestigationItem {
  session_id: string;
  provider: string;
  model_name: string;
  created_at: string;
  report: LocalInvestigationReport;
}

type InvestigationTab = "findings" | "mitre_iocs" | "actions_scope" | "details";

interface PipelineStageState {
  step: number;
  detail: string;
}

const PIPELINE_STEPS = [
  { id: 1, label: "Retrieve Verified Incident Timeline & Raw Events" },
  { id: 2, label: "Correlate Entities, Graph Edges & Indicators" },
  { id: 3, label: "Run Detection Rules, MITRE & CIC-IDS2017 ML Classifier" },
  { id: 4, label: "Compile Structured Investigation Report" },
];

const SEV_DOT_COLOR: Record<string, string> = {
  critical: "#B91C1C",
  high: "#C2410C",
  medium: "#B45309",
  low: "#0369A1",
  info: "#475569",
};

const CAT_COLORS: Record<string, string> = {
  authentication: "#0F1E36",
  process: "#B91C1C",
  command: "#C2410C",
  network: "#25578A",
  system: "#475569",
};

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const ConfidenceGaugeSvg: React.FC<{ score: number; level: string }> = ({ score, level }) => {
  const pct = Math.max(0, Math.min(100, Math.round(score * 100)));
  const radius = 32;
  const circ = 2 * Math.PI * radius;
  const dashOffset = circ - (pct / 100) * circ;
  const strokeColor = pct >= 75 ? "#0F1E36" : pct >= 45 ? "#25578A" : "#B45309";

  return (
    <div className="flex items-center gap-3 px-3 py-2 bg-[#F8FAFC] border border-[#D8DEE6] rounded">
      <svg width="80" height="80" viewBox="0 0 80 80" aria-label={`Confidence ${pct}%`}>
        <circle cx="40" cy="40" r={radius} fill="none" stroke="#E2E8F0" strokeWidth="7" />
        <circle
          cx="40"
          cy="40"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 40 40)"
        />
        <text
          x="40"
          y="42"
          textAnchor="middle"
          fontSize="14"
          fontWeight="700"
          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
          fill="#0F1E36"
        >
          {pct}%
        </text>
        <text x="40" y="54" textAnchor="middle" fontSize="8" fill="#64748B">
          SCORE
        </text>
      </svg>
      <div className="text-xs space-y-0.5">
        <div className="text-[10px] uppercase tracking-wide text-slate-500 font-semibold">
          Confidence Level
        </div>
        <div className="font-mono text-sm font-semibold uppercase text-[#0F1E36]">{level}</div>
        <div className="text-[10px] text-slate-500">Evidence-weighted score</div>
      </div>
    </div>
  );
};

export const AssistantPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [selectedIncidentId, setSelectedIncidentId] = useState(searchParams.get("incident") || "");
  const [focusQuestion, setFocusQuestion] = useState("");
  const [selectedSessionId, setSelectedSessionId] = useState<string>("");
  const [inspectedEventId, setInspectedEventId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<InvestigationTab>("findings");
  const [showSynthesisDrawer, setShowSynthesisDrawer] = useState(false);
  const [pipelineStage, setPipelineStage] = useState<PipelineStageState>({
    step: 0,
    detail: "",
  });

  const statusQuery = useQuery({
    queryKey: ["assistant-status"],
    queryFn: () => apiFetch<EngineStatusResponse>("/api/assistant/status"),
  });

  const incQuery = useQuery({
    queryKey: ["incidents-for-ai"],
    queryFn: () => apiFetch<{ incidents: IncidentItem[] }>("/api/incidents"),
  });

  const incidents = incQuery.data?.incidents || [];
  useEffect(() => {
    if (!selectedIncidentId && incidents.length > 0) {
      setSelectedIncidentId(incidents[0].incident_id);
    }
  }, [incidents, selectedIncidentId]);

  const investigationsQuery = useQuery({
    queryKey: ["ai-investigations", selectedIncidentId],
    enabled: Boolean(selectedIncidentId),
    queryFn: () =>
      apiFetch<{ incident_id: string; investigations: SavedInvestigationItem[] }>(
        `/api/assistant/investigations/${selectedIncidentId}`
      ),
  });

  const inspectedEventQuery = useQuery({
    queryKey: ["ai-inspected-event", inspectedEventId],
    enabled: Boolean(inspectedEventId),
    queryFn: () => apiFetch<SecurityEventItem>(`/api/events/${inspectedEventId}`),
  });

  const startMut = useMutation({
    mutationFn: async () => {
      setPipelineStage({ step: 1, detail: `Fetching database timeline for ${selectedIncidentId}...` });
      const tl = await apiFetch<{ timeline?: unknown[] }>(
        `/api/incidents/${selectedIncidentId}/timeline`
      ).catch(() => ({ timeline: [] }));
      await sleep(320);

      setPipelineStage({
        step: 2,
        detail: `Loaded ${tl.timeline?.length ?? 0} verified event(s); inspecting correlated entity graph...`,
      });
      const gr = await apiFetch<{ graph?: { nodes?: unknown[]; edges?: unknown[] } }>(
        `/api/incidents/${selectedIncidentId}/graph`
      ).catch(() => ({ graph: { nodes: [], edges: [] } }));
      await sleep(320);

      setPipelineStage({
        step: 3,
        detail: `Mapped ${gr.graph?.nodes?.length ?? 0} nodes / ${gr.graph?.edges?.length ?? 0} edges; running rule, MITRE & ML analysis...`,
      });
      const res = await apiFetch<{ session_id: string; report: LocalInvestigationReport }>(
        "/api/assistant/investigate",
        {
          method: "POST",
          body: JSON.stringify({
            incident_id: selectedIncidentId,
            focus_question: focusQuestion.trim() || undefined,
          }),
        }
      );

      setPipelineStage({ step: 4, detail: "Formatting charts, attack kill-chain & evidence matrix..." });
      await sleep(280);
      return res;
    },
    onSuccess: (res) => {
      setPipelineStage({ step: 0, detail: "" });
      setSelectedSessionId(res.session_id);
      setFocusQuestion("");
      setActiveTab("findings");
      queryClient.invalidateQueries({ queryKey: ["ai-investigations", selectedIncidentId] });
    },
    onError: () => {
      setPipelineStage({ step: 0, detail: "" });
    },
  });

  const exportPdfMut = useMutation({
    mutationFn: async () => {
      const rep = await apiFetch<{ report_id: string }>("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify({
          incident_id: selectedIncidentId,
          report_format: "pdf",
          generated_by: "analyst",
        }),
      });
      window.open(
        `${getApiBaseUrl()}/api/reports/${rep.report_id}/download`,
        "_blank",
        "noopener,noreferrer"
      );
      return rep;
    },
  });

  const savedList = investigationsQuery.data?.investigations || [];
  const activeSaved =
    savedList.find((item) => item.session_id === selectedSessionId) || savedList[0];
  const report = startMut.data?.report || activeSaved?.report;
  const engineStatus = statusQuery.data;

  const categoryChartData = useMemo(() => {
    if (!report) return [];
    const counts: Record<string, number> = {};
    report.attack_sequence.forEach((ev) => {
      const cat = ev.category || "other";
      counts[cat] = (counts[cat] || 0) + 1;
    });
    return Object.entries(counts).map(([category, events]) => ({ category, events }));
  }, [report]);

  const mitreIocChartData = useMemo(() => {
    if (!report) return [];
    const tacticCounts: Record<string, number> = {};
    report.mitre_techniques.forEach((m) => {
      const tactic = m.tactic || "Other";
      tacticCounts[tactic] = (tacticCounts[tactic] || 0) + 1;
    });
    return Object.entries(tacticCounts).map(([tactic, techniques]) => ({ tactic, techniques }));
  }, [report]);

  const renderEventChips = (ids?: string[]) => {
    if (!ids || ids.length === 0) return null;
    return (
      <div className="mt-1.5 flex flex-wrap gap-1">
        {ids.map((eid) => (
          <button
            key={eid}
            type="button"
            onClick={() => setInspectedEventId(eid)}
            className={`font-mono text-[10px] px-1.5 py-0.5 rounded border transition-colors ${
              inspectedEventId === eid
                ? "bg-[#0F1E36] text-white border-[#0F1E36]"
                : "bg-slate-100 text-[#25578A] border-[#D8DEE6] hover:bg-[#EBF2F8] hover:border-[#25578A]"
            }`}
          >
            {eid}
          </button>
        ))}
      </div>
    );
  };

  return (
    <div className="space-y-4">
      {/* Control & Engine Status Bar */}
      <div className="panel p-4 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <label className="font-semibold text-[#0F1E36]">Target Incident:</label>
            <select
              aria-label="Target incident"
              value={selectedIncidentId}
              onChange={(e) => {
                setSelectedIncidentId(e.target.value);
                setSelectedSessionId("");
                setInspectedEventId(null);
                startMut.reset();
              }}
              className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 font-medium min-w-[260px]"
            >
              {incidents.map((i) => (
                <option key={i.incident_id} value={i.incident_id}>
                  {i.incident_id} [{i.severity.toUpperCase()}] — {i.title.slice(0, 48)}
                </option>
              ))}
            </select>

            {savedList.length > 1 && (
              <select
                aria-label="Previous investigations"
                value={activeSaved?.session_id || ""}
                onChange={(e) => setSelectedSessionId(e.target.value)}
                className="border border-[#D8DEE6] bg-white rounded px-2 py-1.5 font-mono text-[11px]"
              >
                {savedList.map((s, idx) => (
                  <option key={s.session_id} value={s.session_id}>
                    Run #{savedList.length - idx} ({formatLocalTime(s.created_at)})
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border bg-emerald-50 text-emerald-900 border-emerald-200 font-mono text-[11px]">
              <Cpu className="w-3.5 h-3.5" />
              Analytical Engine: Ready
            </span>
            {engineStatus?.ml_model_algorithm && (
              <span className="px-2 py-1 rounded border bg-[#EBF2F8] text-[#0F1E36] border-[#BFDBFE] font-mono text-[10px]">
                ML Model: {engineStatus.ml_model_algorithm} ({engineStatus.ml_dataset})
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#E8EDF3]">
          <div className="flex-1 min-w-[240px]">
            <input
              type="text"
              value={focusQuestion}
              onChange={(e) => setFocusQuestion(e.target.value)}
              placeholder="Optional investigative focus (e.g., lateral movement, privilege escalation, outbound exfiltration)..."
              className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5"
            />
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!selectedIncidentId || startMut.isPending}
              onClick={() => startMut.mutate()}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 font-medium bg-[#0F1E36] text-white rounded hover:bg-[#172B4D] disabled:opacity-50"
            >
              {startMut.isPending ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              {startMut.isPending ? "Analyzing Incident..." : "Run Investigation"}
            </button>

            {report && (
              <button
                type="button"
                disabled={exportPdfMut.isPending}
                onClick={() => exportPdfMut.mutate()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium border border-[#D8DEE6] bg-white rounded hover:bg-slate-50"
              >
                <FileDown className="w-3.5 h-3.5" />
                {exportPdfMut.isPending ? "Exporting..." : "Export PDF"}
              </button>
            )}
          </div>
        </div>

        {startMut.isError && (
          <div className="p-3 bg-red-50 border border-red-300 rounded text-xs text-red-900">
            <strong>Investigation Engine Error:</strong> {(startMut.error as Error).message}
          </div>
        )}
      </div>

      {incQuery.isLoading ? (
        <div className="panel p-8 flex items-center justify-center gap-2 text-xs text-slate-600">
          <Loader2 className="w-4 h-4 animate-spin text-[#25578A]" />
          Loading incidents...
        </div>
      ) : incidents.length === 0 ? (
        <EmptyState
          title="No Incidents Available for Investigation"
          description="Ingest security events and run correlation to create an incident before launching automated investigation."
          actionLabel="Go to Data Sources"
          actionTo="/sources"
        />
      ) : startMut.isPending ? (
        /* Live Multi-Stage Investigation Pipeline Progress */
        <div className="panel p-6 space-y-4 border-t-4 border-t-[#25578A]">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <Loader2 className="w-5 h-5 animate-spin text-[#25578A]" />
              <div>
                <div className="text-sm font-semibold text-[#0F1E36]">
                  Executing Investigation Pipeline — {selectedIncidentId}
                </div>
                <div className="text-xs text-slate-500 font-mono">{pipelineStage.detail}</div>
              </div>
            </div>
            <span className="font-mono text-xs font-semibold text-[#25578A]">
              Step {Math.max(1, pipelineStage.step)} / {PIPELINE_STEPS.length}
            </span>
          </div>

          <div className="w-full h-2 bg-slate-100 rounded overflow-hidden border border-[#D8DEE6]">
            <div
              className="h-full bg-[#0F1E36] transition-all duration-300"
              style={{ width: `${(Math.max(1, pipelineStage.step) / PIPELINE_STEPS.length) * 100}%` }}
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 text-xs">
            {PIPELINE_STEPS.map((st) => {
              const done = pipelineStage.step > st.id;
              const current = pipelineStage.step === st.id;
              return (
                <div
                  key={st.id}
                  className={`p-3 rounded border flex items-start gap-2 ${
                    done
                      ? "bg-emerald-50/70 border-emerald-200 text-emerald-950"
                      : current
                      ? "bg-[#EBF2F8] border-[#25578A] text-[#0F1E36] font-medium"
                      : "bg-slate-50 border-[#E2E8F0] text-slate-400"
                  }`}
                >
                  {done ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" />
                  ) : current ? (
                    <Loader2 className="w-4 h-4 animate-spin text-[#25578A] shrink-0 mt-0.5" />
                  ) : (
                    <span className="w-4 h-4 rounded-full border border-slate-300 inline-flex items-center justify-center text-[10px] font-mono shrink-0 mt-0.5">
                      {st.id}
                    </span>
                  )}
                  <span>{st.label}</span>
                </div>
              );
            })}
          </div>
        </div>
      ) : !report ? (
        <EmptyState
          title={`Ready to Investigate ${selectedIncidentId}`}
          description="Click 'Run Investigation' above to analyze verified database evidence, correlate entities, map MITRE ATT&CK tactics, and generate a visual investigation report."
        />
      ) : (
        /* Visual-First Investigation Report */
        <div className="space-y-4">
          {/* 1. Threat Posture Header + Confidence Gauge + Visual Metric Chips */}
          <div className="panel p-4 space-y-3 border-t-4 border-t-[#0F1E36]">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="flex-1 min-w-[260px] space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-semibold text-[#0F1E36]">
                    {report.incident.incident_id}
                  </span>
                  <SeverityBadge severity={report.incident.severity} />
                  <StatusBadge status={report.incident.status} />
                  <ProvenanceBadge provenance={report.incident.provenance} />
                  {report.threat_classification && (
                    <span className="px-2 py-0.5 text-[11px] font-medium bg-[#EBF2F8] text-[#0F1E36] border border-[#BFDBFE] rounded">
                      {report.threat_classification.primary_classification}
                    </span>
                  )}
                </div>

                <h2 className="text-base font-semibold text-slate-900">{report.incident.title}</h2>
                <p className="text-xs text-slate-700 bg-[#F8FAFC] px-3 py-2 border-l-4 border-[#25578A] rounded-r leading-relaxed">
                  {report.executive_summary}
                </p>

                {/* Scannable Asset & Scope Pills */}
                <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                  <span className="px-2 py-0.5 bg-slate-100 border border-[#D8DEE6] rounded">
                    Users: {report.incident.affected_users.join(", ") || "none"}
                  </span>
                  <span className="px-2 py-0.5 bg-slate-100 border border-[#D8DEE6] rounded">
                    Hosts: {report.incident.affected_hosts.join(", ") || "none"}
                  </span>
                  <span className="px-2 py-0.5 bg-slate-100 border border-[#D8DEE6] rounded">
                    Src IPs: {report.incident.source_ips.join(", ") || "none"}
                  </span>
                  <span className="px-2 py-0.5 bg-slate-100 border border-[#D8DEE6] rounded">
                    Window: {formatLocalTime(report.incident.first_observed_utc)} →{" "}
                    {formatLocalTime(report.incident.last_observed_utc)}
                  </span>
                </div>
              </div>

              {/* Right Visual Score & KPI Cluster */}
              <div className="flex flex-wrap items-stretch gap-2.5">
                {report.confidence_assessment && (
                  <ConfidenceGaugeSvg
                    score={report.confidence_assessment.correlation_score}
                    level={report.confidence_assessment.level}
                  />
                )}
                <div className="grid grid-cols-2 gap-2 text-xs min-w-[190px]">
                  <div className="px-2.5 py-2 bg-[#F8FAFC] border border-[#D8DEE6] rounded">
                    <div className="text-[10px] uppercase text-slate-500">Events</div>
                    <div className="font-mono text-base font-semibold text-[#0F1E36]">
                      {report.metadata.verified_event_count}
                    </div>
                  </div>
                  <div className="px-2.5 py-2 bg-[#F8FAFC] border border-[#D8DEE6] rounded">
                    <div className="text-[10px] uppercase text-slate-500">Rules Hit</div>
                    <div className="font-mono text-base font-semibold text-[#B91C1C]">
                      {report.threat_classification?.rule_ids.length ?? 0}
                    </div>
                  </div>
                  <div className="px-2.5 py-2 bg-[#F8FAFC] border border-[#D8DEE6] rounded">
                    <div className="text-[10px] uppercase text-slate-500">MITRE IDs</div>
                    <div className="font-mono text-base font-semibold text-[#25578A]">
                      {report.mitre_techniques.length}
                    </div>
                  </div>
                  <div className="px-2.5 py-2 bg-[#F8FAFC] border border-[#D8DEE6] rounded">
                    <div className="text-[10px] uppercase text-slate-500">IOCs</div>
                    <div className="font-mono text-base font-semibold text-[#0F1E36]">
                      {report.ioc_summary.length}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 2. Analytical Charts Row (Real Incident Telemetry Distributions) */}
          {(categoryChartData.length > 0 || mitreIocChartData.length > 0) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="panel p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                    Telemetry Breakdown by Event Category
                  </h3>
                  <span className="text-[10px] font-mono text-slate-500">
                    n={report.attack_sequence.length} events
                  </span>
                </div>
                <div className="h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={categoryChartData} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                      <YAxis dataKey="category" type="category" width={105} tick={{ fontSize: 10 }} />
                      <Tooltip />
                      <Bar dataKey="events" radius={[0, 2, 2, 0]}>
                        {categoryChartData.map((entry) => (
                          <Cell
                            key={entry.category}
                            fill={CAT_COLORS[entry.category.toLowerCase()] || "#25578A"}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="panel p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                    MITRE ATT&amp;CK Tactics &amp; Indicator Scope
                  </h3>
                  <span className="text-[10px] font-mono text-slate-500">
                    External IOCs: {report.ioc_counts?.external ?? 0} • Internal:{" "}
                    {report.ioc_counts?.internal_or_context ?? 0}
                  </span>
                </div>
                {mitreIocChartData.length > 0 ? (
                  <div className="h-44">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={mitreIocChartData} layout="vertical">
                        <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                        <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                        <YAxis dataKey="tactic" type="category" width={135} tick={{ fontSize: 10 }} />
                        <Tooltip />
                        <Bar dataKey="techniques" fill="#25578A" radius={[0, 2, 2, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <div className="h-44 flex items-center justify-center text-xs text-slate-500">
                    No mapped MITRE tactics for this incident yet.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 3. Visual Attack Sequence Track + Click-to-Inspect Drawer */}
          <div className="panel p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                Chronological Attack Kill-Chain ({report.attack_sequence.length} Verified Events)
              </h3>
              <span className="text-[11px] text-slate-500">Click any event node to inspect raw telemetry</span>
            </div>
            <div className="overflow-x-auto pb-1">
              <div className="flex items-center gap-2 min-w-max">
                {report.attack_sequence.map((ev, idx) => (
                  <React.Fragment key={ev.event_id}>
                    <button
                      type="button"
                      onClick={() => setInspectedEventId(ev.event_id)}
                      className={`text-left p-2.5 rounded border w-44 transition-colors ${
                        inspectedEventId === ev.event_id
                          ? "border-[#0F1E36] bg-[#EBF2F8]"
                          : "border-[#D8DEE6] bg-white hover:bg-slate-50"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1 text-[10px] font-mono">
                        <span className="flex items-center gap-1">
                          <span
                            className="w-2 h-2 rounded-full inline-block"
                            style={{ backgroundColor: SEV_DOT_COLOR[ev.severity] || "#475569" }}
                          />
                          {ev.category}
                        </span>
                        <span className="text-slate-500">{ev.event_id}</span>
                      </div>
                      <div className="mt-1 text-xs font-semibold text-slate-900 truncate">{ev.action}</div>
                      <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </div>
                      {ev.detections.length > 0 && (
                        <div className="mt-1 text-[10px] font-mono text-red-700 truncate">
                          {ev.detections[0].rule_id}
                        </div>
                      )}
                    </button>
                    {idx < report.attack_sequence.length - 1 && (
                      <span className="text-slate-400 font-mono text-xs">-&gt;</span>
                    )}
                  </React.Fragment>
                ))}
              </div>
            </div>

            {inspectedEventId && (
              <div className="p-3 bg-[#F8FAFC] border border-[#D8DEE6] rounded space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-[#0F1E36]">
                    Verified Database Evidence: {inspectedEventId}
                  </span>
                  <button
                    type="button"
                    onClick={() => setInspectedEventId(null)}
                    className="text-slate-500 hover:text-slate-900"
                  >
                    Close Inspector
                  </button>
                </div>
                {inspectedEventQuery.isLoading ? (
                  <div className="text-slate-500 flex items-center gap-2">
                    <Loader2 className="w-3.5 h-3.5 animate-spin" /> Loading raw event record...
                  </div>
                ) : inspectedEventQuery.data ? (
                  <pre className="p-3 bg-white border border-[#D8DEE6] rounded font-mono text-[11px] overflow-auto max-h-56">
                    {JSON.stringify(inspectedEventQuery.data.raw_event, null, 2)}
                  </pre>
                ) : null}
              </div>
            )}
          </div>

          {/* 4. Interactive Entity Relationship Graph */}
          {report.graph && report.graph.nodes.length > 0 && (
            <div className="panel overflow-hidden">
              <div className="px-4 py-2.5 bg-slate-50 border-b border-[#D8DEE6] flex items-center justify-between text-xs font-semibold text-[#0F1E36]">
                <span>
                  Correlated Entity Relationship Graph ({report.graph.nodes.length} nodes •{" "}
                  {report.graph.edges.length} edges)
                </span>
                <span className="text-[11px] font-normal text-slate-500">
                  Interactive nodes • Zoom &amp; filter by entity type
                </span>
              </div>
              <div className="p-3">
                <IncidentFlowGraph
                  nodes={report.graph.nodes}
                  edges={report.graph.edges}
                  heightClass="h-[360px]"
                />
              </div>
            </div>
          )}

          {/* 5. Tabbed Visual Investigation Workspace (Replaces Plain-Text Walls) */}
          <div className="panel overflow-hidden">
            <div className="flex flex-wrap border-b border-[#D8DEE6] bg-slate-50 px-3 pt-2 gap-1 text-xs">
              {[
                { key: "findings" as InvestigationTab, label: "Observations, Hypotheses & Findings" },
                {
                  key: "mitre_iocs" as InvestigationTab,
                  label: `MITRE ATT&CK (${report.mitre_techniques.length}) & IOCs (${report.ioc_summary.length})`,
                },
                {
                  key: "actions_scope" as InvestigationTab,
                  label: `Action Plan (${report.recommended_actions.length}) & Scope`,
                },
                { key: "details" as InvestigationTab, label: "Correlation Factors & Metadata" },
              ].map((t) => (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setActiveTab(t.key)}
                  className={`px-3 py-2 font-medium rounded-t border-b-2 transition-colors ${
                    activeTab === t.key
                      ? "bg-white text-[#0F1E36] border-[#0F1E36]"
                      : "text-slate-600 border-transparent hover:text-slate-900"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div className="p-4 text-xs">
              {activeTab === "findings" && (
                <div className="space-y-4">
                  {/* Confirmed vs Hypotheses Side-by-Side */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <div className="flex items-center gap-2 font-semibold uppercase tracking-wide text-emerald-900">
                        <CheckCircle2 className="w-4 h-4 text-emerald-700" />
                        Confirmed Observations (Database Evidence)
                      </div>
                      {report.confirmed_observations.map((obs, idx) => (
                        <div key={idx} className="p-2.5 bg-slate-50 border border-[#E8EDF3] rounded">
                          <div className="font-semibold text-slate-900">{obs.label}</div>
                          <div className="text-slate-700 mt-0.5">{obs.detail}</div>
                          {renderEventChips(obs.event_ids)}
                        </div>
                      ))}
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2 font-semibold uppercase tracking-wide text-amber-900">
                          <AlertTriangle className="w-4 h-4 text-amber-700" />
                          Analytical Attack Hypotheses (Rule &amp; Graph Inference)
                        </div>
                        <span className="text-[10px] font-mono px-1.5 py-0.5 bg-amber-50 text-amber-900 border border-amber-300 rounded">
                          ANALYST REVIEW
                        </span>
                      </div>
                      {report.possible_attack_hypotheses.map((h, idx) => (
                        <div key={idx} className="p-2.5 bg-amber-50/40 border border-amber-200 rounded">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-slate-900">{h.hypothesis}</span>
                            <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 bg-white border border-amber-300 rounded">
                              {h.confidence}
                            </span>
                          </div>
                          <div className="text-slate-700 mt-1">{h.rationale}</div>
                          {renderEventChips(h.supporting_event_ids)}
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Rule Detection Cards */}
                  <div className="space-y-2 pt-2 border-t border-[#E8EDF3]">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 font-semibold uppercase tracking-wide text-[#0F1E36]">
                        <ShieldAlert className="w-4 h-4 text-[#25578A]" />
                        Triggered Rule Findings ({report.evidence_linked_findings.length})
                      </div>
                      <button
                        type="button"
                        onClick={() => setShowSynthesisDrawer(!showSynthesisDrawer)}
                        className="inline-flex items-center gap-1 text-[11px] text-[#25578A] hover:underline"
                      >
                        {showSynthesisDrawer ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        {showSynthesisDrawer ? "Hide" : "Show"} Analytical &amp; Severity Notes
                      </button>
                    </div>

                    {showSynthesisDrawer && (
                      <div className="p-3 bg-[#F8FAFC] border border-[#E8EDF3] rounded space-y-1.5 text-slate-700">
                        <div>
                          <strong className="text-[#0F1E36]">Suspicious Activity: </strong>
                          {report.suspicious_activity_analysis}
                        </div>
                        <div>
                          <strong className="text-[#0F1E36]">Severity Rationale: </strong>
                          {report.severity_reasoning}
                        </div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {report.evidence_linked_findings.map((f, idx) => (
                        <div key={idx} className="p-3 border border-[#D8DEE6] rounded space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-[#0F1E36]">{f.title}</span>
                            <SeverityBadge severity={f.severity} />
                          </div>
                          <p className="text-slate-700">{f.analysis}</p>
                          {renderEventChips(f.event_ids)}
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "mitre_iocs" && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <div className="font-semibold text-[11px] uppercase text-slate-500">
                      Mapped MITRE ATT&amp;CK Techniques
                    </div>
                    {report.mitre_techniques.map((m) => (
                      <div key={m.technique_id} className="p-2.5 border border-[#E8EDF3] rounded">
                        <div className="font-mono font-semibold text-[#0F1E36]">
                          {m.technique_id} — {m.name} ({m.tactic})
                        </div>
                        <div className="text-slate-600 mt-0.5">{m.mapping_explanation}</div>
                        {renderEventChips(m.supporting_evidence)}
                      </div>
                    ))}
                  </div>
                  <div className="space-y-2">
                    <div className="font-semibold text-[11px] uppercase text-slate-500">
                      Extracted Indicators of Compromise
                    </div>
                    <div className="max-h-72 overflow-y-auto border border-[#E8EDF3] rounded">
                      <table className="w-full table-grid">
                        <thead>
                          <tr>
                            <th>Type</th>
                            <th>Value</th>
                            <th>Scope</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.ioc_summary.map((ioc, idx) => (
                            <tr key={idx}>
                              <td className="font-mono text-[11px] uppercase">{ioc.type}</td>
                              <td className="font-mono text-[11px] break-all">{ioc.value}</td>
                              <td className="font-mono text-[10px]">
                                {ioc.is_private_or_internal ? "Internal/Context" : "External"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "actions_scope" && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <h4 className="font-semibold uppercase tracking-wide text-[#0F1E36]">
                      Recommended Investigation Actions
                    </h4>
                    <ol className="space-y-1.5 list-decimal list-inside text-slate-700">
                      {report.recommended_actions.map((act, idx) => (
                        <li key={idx} className="p-2 bg-slate-50 border border-[#E8EDF3] rounded">
                          {act}
                        </li>
                      ))}
                    </ol>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 font-semibold uppercase tracking-wide text-slate-700">
                      <Info className="w-4 h-4 text-slate-500" />
                      Evidence Gaps &amp; ML Schema Boundary
                    </div>
                    {report.threat_classification?.ml_applicability_note && (
                      <div className="p-2.5 bg-[#EBF2F8]/60 border border-[#BFDBFE] rounded text-[#0F1E36]">
                        {report.threat_classification.ml_applicability_note}
                      </div>
                    )}
                    <ul className="space-y-1.5 text-slate-700">
                      {report.evidence_gaps_and_limitations.map((gap, idx) => (
                        <li key={idx} className="p-2 bg-slate-50 border border-[#E8EDF3] rounded">
                          • {gap}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}

              {activeTab === "details" && (
                <div className="space-y-3">
                  {report.incident.contributing_factors && report.incident.contributing_factors.length > 0 && (
                    <div>
                      <div className="font-semibold uppercase tracking-wide text-[#0F1E36] mb-2">
                        Correlation Scoring Breakdown
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {report.incident.contributing_factors.map((cf, idx) => (
                          <div key={idx} className="p-2.5 bg-slate-50 border border-[#E8EDF3] rounded flex items-center justify-between gap-2">
                            <div>
                              <div className="font-mono font-semibold text-[#0F1E36]">{cf.factor}</div>
                              <div className="text-slate-600">{cf.detail}</div>
                            </div>
                            {cf.score_delta !== undefined && (
                              <span className="font-mono font-semibold text-[#25578A]">+{cf.score_delta}</span>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="p-3 border border-[#D8DEE6] rounded text-[11px] font-mono grid grid-cols-2 md:grid-cols-4 gap-2 bg-[#F8FAFC]">
                    <div>Engine: {report.metadata.model_id}</div>
                    <div>Runtime: {report.metadata.provider}</div>
                    <div>Generated (UTC): {report.metadata.generated_at_utc}</div>
                    <div>Verified Events: {report.metadata.verified_event_count}</div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
