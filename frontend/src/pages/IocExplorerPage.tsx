import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Link } from "react-router-dom";
import { apiFetch } from "../services/api";
import { GraphEdge, GraphNode } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import { IncidentFlowGraph } from "../diagrams/IncidentFlowGraph";
import { ProvenanceBadge, formatLocalTime } from "../components/common/Badges";

interface IocItem {
  id: number;
  ioc_type: string;
  ioc_value: string;
  context_classification: string;
  is_private_or_internal: boolean;
  trust_tier: string;
  source_event_id: string | null;
  incident_id: string | null;
  first_observed: string;
  last_observed: string;
  extraction_method: string;
  provenance: string;
}

interface IocResponse {
  total: number;
  analytics: {
    type_distribution: { ioc_type: string; count: number }[];
    tier_summary: {
      observed_internal: number;
      suspicious_rule_linked: number;
      observed_external: number;
      external_intel_validated: number;
    };
    top_indicators: {
      ioc_type: string;
      ioc_value: string;
      trust_tier: string;
      occurrence_count: number;
      event_ids: string[];
      incident_ids: string[];
      first_observed: string;
      last_observed: string;
    }[];
  };
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  iocs: IocItem[];
}

const TIER_BADGE: Record<string, { label: string; cls: string }> = {
  observed_internal: { label: "Observed Internal", cls: "bg-slate-100 text-slate-700 border-slate-300" },
  observed_external: { label: "Observed External", cls: "bg-blue-50 text-[#25578A] border-blue-200" },
  suspicious_rule_linked: { label: "Suspicious (Rule-Linked)", cls: "bg-amber-50 text-amber-900 border-amber-300" },
};

export const IocExplorerPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [iocType, setIocType] = useState("");
  const [scopeFilter, setScopeFilter] = useState("");
  const [search, setSearch] = useState("");

  const iocsQuery = useQuery({
    queryKey: ["iocs", iocType, scopeFilter, search],
    queryFn: () => {
      const p = new URLSearchParams();
      if (iocType) p.set("ioc_type", iocType);
      if (scopeFilter === "external") p.set("is_private_or_internal", "false");
      if (scopeFilter === "internal") p.set("is_private_or_internal", "true");
      if (search.trim()) p.set("search", search.trim());
      const q = p.toString();
      return apiFetch<IocResponse>(`/api/iocs${q ? `?${q}` : ""}`);
    },
  });

  const extractMut = useMutation({
    mutationFn: () => apiFetch("/api/iocs/extract", { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["iocs"] }),
  });

  const data = iocsQuery.data;
  const iocs = data?.iocs || [];
  const tiers = data?.analytics.tier_summary;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#D8DEE6] rounded px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            placeholder="Filter indicator value..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 w-52"
          />
          <select
            value={iocType}
            onChange={(e) => setIocType(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All IOC Types</option>
            <option value="ipv4">IPv4</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="sha256">SHA256</option>
            <option value="md5">MD5</option>
            <option value="username">Username</option>
            <option value="hostname">Hostname</option>
            <option value="process_name">Process</option>
          </select>
          <select
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Contexts</option>
            <option value="external">External / Public Only</option>
            <option value="internal">Internal / Private Context</option>
          </select>
        </div>
        <button
          type="button"
          onClick={() => extractMut.mutate()}
          disabled={extractMut.isPending}
          className="px-3 py-1.5 font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
        >
          Re-run IOC Extraction
        </button>
      </div>

      {iocs.length === 0 ? (
        <EmptyState
          title="No Indicators Extracted"
          description="Ingest security events and run IOC extraction to view indicator distributions, event links, and IOC graphs."
          actionLabel="Go to Data Sources"
          actionTo="/sources"
        />
      ) : (
        <>
          {/* Honest Trust-Tier Strip */}
          {tiers && (
            <div className="panel grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-[#D8DEE6]">
              <div className="px-4 py-3">
                <div className="text-[11px] font-semibold uppercase text-slate-500">Observed Internal / Context</div>
                <div className="text-xl font-mono font-semibold text-slate-800 mt-0.5">{tiers.observed_internal}</div>
                <div className="text-[11px] text-slate-500">RFC1918, local hosts, accounts</div>
              </div>
              <div className="px-4 py-3">
                <div className="text-[11px] font-semibold uppercase text-slate-500">Observed External</div>
                <div className="text-xl font-mono font-semibold text-[#25578A] mt-0.5">{tiers.observed_external}</div>
                <div className="text-[11px] text-slate-500">Non-rule-linked external values</div>
              </div>
              <div className="px-4 py-3">
                <div className="text-[11px] font-semibold uppercase text-slate-500">Suspicious (Rule-Linked)</div>
                <div className="text-xl font-mono font-semibold text-amber-800 mt-0.5">{tiers.suspicious_rule_linked}</div>
                <div className="text-[11px] text-slate-500">Tied to matched rule evidence</div>
              </div>
              <div className="px-4 py-3">
                <div className="text-[11px] font-semibold uppercase text-slate-500">External Threat-Intel Confirmed</div>
                <div className="text-xl font-mono font-semibold text-slate-500 mt-0.5">{tiers.external_intel_validated}</div>
                <div className="text-[11px] text-slate-500">No external TI feed integrated</div>
              </div>
            </div>
          )}

          {/* Visual Distribution + Top Frequent Indicators */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="panel p-4 xl:col-span-5">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36] mb-3">
                IOC Type Distribution
              </h2>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data?.analytics.type_distribution || []} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                    <YAxis dataKey="ioc_type" type="category" width={92} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#25578A" radius={[0, 2, 2, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel p-4 xl:col-span-7 overflow-x-auto">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36] mb-3">
                Most Frequently Observed Indicators
              </h2>
              <table className="w-full table-grid">
                <thead>
                  <tr>
                    <th>Indicator</th>
                    <th>Classification</th>
                    <th>Count</th>
                    <th>Linked Incidents</th>
                    <th>First -&gt; Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {(data?.analytics.top_indicators || []).slice(0, 8).map((ind) => {
                    const badge = TIER_BADGE[ind.trust_tier] || TIER_BADGE.observed_internal;
                    return (
                      <tr key={`${ind.ioc_type}-${ind.ioc_value}`}>
                        <td>
                          <div className="font-mono text-xs font-semibold text-[#0F1E36] break-all">
                            {ind.ioc_value}
                          </div>
                          <div className="text-[10px] font-mono uppercase text-slate-500">{ind.ioc_type}</div>
                        </td>
                        <td>
                          <span className={`px-1.5 py-0.5 text-[10px] font-mono border rounded ${badge.cls}`}>
                            {badge.label}
                          </span>
                        </td>
                        <td className="font-mono text-xs font-semibold">{ind.occurrence_count}</td>
                        <td className="font-mono text-xs">
                          {ind.incident_ids.length === 0 ? (
                            "-"
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {ind.incident_ids.map((iid) => (
                                <Link key={iid} to={`/incidents?id=${iid}`} className="text-[#25578A] hover:underline">
                                  {iid}
                                </Link>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="text-[11px] text-slate-600">
                          <div>{formatLocalTime(ind.first_observed)}</div>
                          <div className="text-slate-400">{formatLocalTime(ind.last_observed)}</div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* IOC Relationship Graph */}
          <div className="panel p-4 space-y-2.5">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                IOC-to-Event &amp; Incident Relationship Graph
              </h2>
              <p className="text-[11px] text-slate-500">
                Visualizes how top extracted indicators connect to source events and correlated incident cases.
              </p>
            </div>
            <IncidentFlowGraph
              nodes={data?.graph.nodes || []}
              edges={data?.graph.edges || []}
              heightClass="h-[360px]"
            />
          </div>

          {/* Full Evidence Table */}
          <div className="panel overflow-x-auto">
            <div className="px-4 py-2.5 border-b border-[#D8DEE6]">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                Extracted Indicator Evidence Records ({data?.total ?? 0})
              </h2>
            </div>
            <table className="w-full table-grid">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Tier</th>
                  <th>Source Event</th>
                  <th>Incident</th>
                  <th>Method</th>
                  <th>Provenance</th>
                </tr>
              </thead>
              <tbody>
                {iocs.map((i) => {
                  const badge = TIER_BADGE[i.trust_tier] || TIER_BADGE.observed_internal;
                  return (
                    <tr key={i.id}>
                      <td className="font-mono text-xs uppercase">{i.ioc_type}</td>
                      <td className="font-mono text-xs text-[#0F1E36] break-all">{i.ioc_value}</td>
                      <td>
                        <span className={`px-1.5 py-0.5 text-[10px] font-mono border rounded ${badge.cls}`}>
                          {badge.label}
                        </span>
                      </td>
                      <td className="font-mono text-xs">
                        {i.source_event_id ? (
                          <Link to={`/events?search=${i.source_event_id}`} className="text-[#25578A] hover:underline">
                            {i.source_event_id}
                          </Link>
                        ) : (
                          "-"
                        )}
                      </td>
                      <td className="font-mono text-xs">
                        {i.incident_id ? (
                          <Link to={`/incidents?id=${i.incident_id}`} className="text-[#25578A] hover:underline">
                            {i.incident_id}
                          </Link>
                        ) : (
                          "-"
                        )}
                      </td>
                      <td className="font-mono text-[11px] text-slate-500">{i.extraction_method}</td>
                      <td>
                        <ProvenanceBadge provenance={i.provenance} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
