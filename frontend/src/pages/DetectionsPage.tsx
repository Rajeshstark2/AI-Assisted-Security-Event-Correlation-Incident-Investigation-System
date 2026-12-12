import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch } from "../services/api";
import { DetectionItem } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import { ProvenanceBadge, SeverityBadge, formatLocalTime } from "../components/common/Badges";

interface RuleItem {
  rule_id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  enabled: boolean;
  mitre_technique_id: string | null;
  match_count: number;
}

interface DetectionsResponse {
  total: number;
  analytics: {
    trends_over_time: { bucket: string; count: number }[];
    severity_distribution: { severity: string; count: number }[];
    category_distribution: { category: string; count: number }[];
    top_rules: { rule_id: string; name: string; severity: string; count: number }[];
  };
  detections: DetectionItem[];
}

const SEV_COLOR: Record<string, string> = {
  critical: "#B91C1C",
  high: "#C2410C",
  medium: "#B45309",
  low: "#0369A1",
  info: "#64748B",
};

export const DetectionsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [severityFilter, setSeverityFilter] = useState(searchParams.get("severity") || "");
  const [categoryFilter, setCategoryFilter] = useState(searchParams.get("category") || "");
  const [ruleFilter, setRuleFilter] = useState(searchParams.get("rule_id") || "");

  const detectionsQuery = useQuery({
    queryKey: ["detections", severityFilter, categoryFilter, ruleFilter],
    queryFn: () => {
      const p = new URLSearchParams();
      if (severityFilter) p.set("severity", severityFilter);
      if (categoryFilter) p.set("category", categoryFilter);
      if (ruleFilter) p.set("rule_id", ruleFilter);
      const q = p.toString();
      return apiFetch<DetectionsResponse>(`/api/detections${q ? `?${q}` : ""}`);
    },
  });

  const rulesQuery = useQuery({
    queryKey: ["detection-rules"],
    queryFn: () => apiFetch<{ rules: RuleItem[] }>("/api/detections/rules"),
  });

  const runEngineMut = useMutation({
    mutationFn: () => apiFetch("/api/detections/run", { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries(),
  });

  const toggleRuleMut = useMutation({
    mutationFn: ({ ruleId, enabled }: { ruleId: string; enabled: boolean }) =>
      apiFetch(`/api/detections/rules/${ruleId}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["detection-rules"] }),
  });

  const detections = detectionsQuery.data?.detections || [];
  const analytics = detectionsQuery.data?.analytics;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#D8DEE6] rounded px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Categories</option>
            <option value="authentication">Authentication</option>
            <option value="process">Process</option>
            <option value="command">Command</option>
            <option value="network">Network</option>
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
          </select>
          <select
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Rules</option>
            {(rulesQuery.data?.rules || []).map((r) => (
              <option key={r.rule_id} value={r.rule_id}>
                {r.rule_id}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => runEngineMut.mutate()}
          disabled={runEngineMut.isPending}
          className="px-3 py-1.5 font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
        >
          {runEngineMut.isPending ? "Evaluating..." : "Run Detection Engine"}
        </button>
      </div>

      {detections.length === 0 ? (
        <EmptyState
          title="No Detections Generated"
          description="Ingest security events and run the detection engine to view detection trends, category breakdowns, and evidence matches."
          actionLabel="Go to Data Sources"
          actionTo="/sources"
        />
      ) : (
        <>
          {/* Detection Analytics Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="panel p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36] mb-2">
                Detection Trends Over Time
              </h2>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={analytics?.trends_over_time || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Area type="monotone" dataKey="count" stroke="#B91C1C" fill="#FEE2E2" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36] mb-2">
                Severity Distribution
              </h2>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={analytics?.severity_distribution || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="severity" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Bar dataKey="count">
                      {(analytics?.severity_distribution || []).map((row) => (
                        <Cell key={row.severity} fill={SEV_COLOR[row.severity] || "#25578A"} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36] mb-2">
                Detections by Category
              </h2>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={analytics?.category_distribution || []} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                    <YAxis dataKey="category" type="category" width={92} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#25578A" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Detailed Traceable Detections */}
          <div className="space-y-2.5">
            {detections.map((d) => (
              <div key={d.detection_id} className="panel p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-[#0F1E36]">{d.detection_id}</span>
                    <span className="font-mono text-xs text-slate-500">[{d.rule_id}]</span>
                    <span className="text-sm font-semibold text-slate-900">{d.detection_name}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={d.severity} />
                    <ProvenanceBadge provenance={d.provenance} />
                    {d.mitre_technique_id && (
                      <Link
                        to="/mitre"
                        className="text-xs font-mono px-2 py-0.5 bg-slate-100 border border-slate-300 rounded hover:bg-[#EBF2F8]"
                      >
                        {d.mitre_technique_id}
                      </Link>
                    )}
                    {d.related_incident_id && (
                      <Link
                        to={`/incidents?id=${d.related_incident_id}`}
                        className="text-xs font-mono px-2 py-0.5 bg-[#0F1E36] text-white rounded hover:bg-[#172B4D]"
                      >
                        {d.related_incident_id}
                      </Link>
                    )}
                  </div>
                </div>
                <p className="text-xs text-slate-700">{d.explanation}</p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1 text-xs">
                  <div>
                    <div className="font-semibold text-[11px] uppercase text-slate-500">Rule Conditions Matched</div>
                    <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-700">
                      {d.triggered_conditions.map((c, idx) => (
                        <li key={idx}>• {c}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <div className="font-semibold text-[11px] uppercase text-slate-500">
                      Evidence Events ({d.evidence_event_ids.length}) • {formatLocalTime(d.event_timestamp)}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {d.evidence_event_ids.map((eid) => (
                        <Link
                          key={eid}
                          to={`/events?search=${eid}`}
                          className="font-mono text-[11px] px-1.5 py-0.5 bg-slate-100 border border-[#D8DEE6] rounded hover:bg-[#EBF2F8]"
                        >
                          {eid}
                        </Link>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {/* Rule Effectiveness & Configuration */}
      <div className="panel overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[#D8DEE6]">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Configured Detection Rules &amp; Match Counts
          </h2>
        </div>
        <table className="w-full table-grid">
          <thead>
            <tr>
              <th>Rule ID</th>
              <th>Name &amp; Description</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Matches</th>
              <th>MITRE</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {(rulesQuery.data?.rules || []).map((r) => (
              <tr key={r.rule_id}>
                <td className="font-mono text-xs">{r.rule_id}</td>
                <td>
                  <div className="font-medium text-slate-900">{r.name}</div>
                  <div className="text-xs text-slate-600">{r.description}</div>
                </td>
                <td className="font-mono text-xs">{r.category}</td>
                <td><SeverityBadge severity={r.severity} /></td>
                <td className="font-mono text-xs font-semibold">{r.match_count}</td>
                <td className="font-mono text-xs">{r.mitre_technique_id || "-"}</td>
                <td>
                  <button
                    type="button"
                    onClick={() => toggleRuleMut.mutate({ ruleId: r.rule_id, enabled: !r.enabled })}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded border ${
                      r.enabled
                        ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                        : "bg-slate-100 text-slate-600 border-slate-300"
                    }`}
                  >
                    {r.enabled ? "Enabled" : "Disabled"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
