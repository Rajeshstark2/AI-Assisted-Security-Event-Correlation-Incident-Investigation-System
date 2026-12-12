import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useNavigate } from "react-router-dom";
import { apiFetch } from "../services/api";
import { OverviewAnalytics } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import {
  ProvenanceBadge,
  SeverityBadge,
  StatusBadge,
  formatLocalTime,
} from "../components/common/Badges";
import { ThreatGeoMapSvg } from "../diagrams/ThreatGeoMapSvg";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#B91C1C",
  high: "#C2410C",
  medium: "#B45309",
  low: "#0369A1",
  info: "#64748B",
};

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();

  const [sourceFilter, setSourceFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [interval, setInterval] = useState("");
  const [startUtc, setStartUtc] = useState("");
  const [endUtc, setEndUtc] = useState("");

  const overviewQuery = useQuery({
    queryKey: ["overview", sourceFilter, categoryFilter, interval, startUtc, endUtc],
    queryFn: () => {
      const params = new URLSearchParams();
      if (sourceFilter) params.set("source_type", sourceFilter);
      if (categoryFilter) params.set("category", categoryFilter);
      if (interval) params.set("interval", interval);
      if (startUtc) params.set("start_utc", startUtc);
      if (endUtc) params.set("end_utc", endUtc);
      const q = params.toString();
      return apiFetch<OverviewAnalytics>(`/api/analytics/overview${q ? `?${q}` : ""}`);
    },
  });

  if (overviewQuery.isLoading) {
    return <div className="panel p-6 text-sm text-slate-600">Loading security operations overview...</div>;
  }
  if (overviewQuery.isError) {
    return (
      <div className="panel p-6 border-red-300 bg-red-50 text-sm text-red-800">
        Failed to load overview metrics: {(overviewQuery.error as Error).message}
      </div>
    );
  }

  const data = overviewQuery.data!;
  const kpis = data.kpis;
  const hasEvents = kpis.total_ingested_events > 0;
  const maxThreatCount = Math.max(1, ...(data.top_detected_threats || []).map((t) => t.count));

  return (
    <div className="space-y-4">
      {/* Compact Telemetry Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#D8DEE6] rounded px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            aria-label="Filter by source type"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2 py-1"
          >
            <option value="">All Sources</option>
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
            <option value="linux_auth">Linux Auth</option>
            <option value="linux_syslog">Linux Syslog</option>
            <option value="windows_event">Windows Event</option>
            <option value="synthetic_lab">Synthetic Lab</option>
          </select>
          <select
            aria-label="Filter by event category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2 py-1"
          >
            <option value="">All Categories</option>
            <option value="authentication">Authentication</option>
            <option value="process">Process</option>
            <option value="command">Command</option>
            <option value="network">Network</option>
            <option value="system">System</option>
          </select>
          <select
            aria-label="Time bucket interval"
            value={interval}
            onChange={(e) => setInterval(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2 py-1"
          >
            <option value="">Interval: Auto ({data.interval_used})</option>
            <option value="minute">Per Minute</option>
            <option value="hour">Per Hour</option>
            <option value="day">Per Day</option>
          </select>
          <input
            type="datetime-local"
            aria-label="Start time UTC"
            value={startUtc}
            onChange={(e) => setStartUtc(e.target.value)}
            className="border border-[#D8DEE6] rounded px-2 py-1 text-[11px] font-mono"
            title="Start UTC range"
          />
          <input
            type="datetime-local"
            aria-label="End time UTC"
            value={endUtc}
            onChange={(e) => setEndUtc(e.target.value)}
            className="border border-[#D8DEE6] rounded px-2 py-1 text-[11px] font-mono"
            title="End UTC range"
          />
          {(sourceFilter || categoryFilter || interval || startUtc || endUtc) && (
            <button
              type="button"
              onClick={() => {
                setSourceFilter("");
                setCategoryFilter("");
                setInterval("");
                setStartUtc("");
                setEndUtc("");
              }}
              className="px-2 py-1 text-[11px] text-[#25578A] hover:underline"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {/* A. Top Metric Strip */}
      <div className="panel grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-y md:divide-y-0 md:divide-x divide-[#D8DEE6]">
        {[
          { label: "Total Events", value: kpis.total_ingested_events, sub: `${kpis.data_sources} source(s)` },
          { label: "Processed", value: kpis.events_processed, sub: "Normalized UTC" },
          { label: "Active Detections", value: kpis.active_detections, sub: `${data.top_detected_threats.length} rule(s)` },
          { label: "Open Incidents", value: kpis.open_incidents, sub: `${kpis.total_incidents} total cases` },
          {
            label: "Critical / High Open",
            value: kpis.critical_high_incidents,
            sub: "Priority triage",
            highlight: kpis.critical_high_incidents > 0,
          },
          {
            label: "ML Model Status",
            value: data.model_status.available ? data.model_status.algorithm?.replace("Classifier", "") : "Untrained",
            sub: data.model_status.f1_macro != null ? `F1 ${(data.model_status.f1_macro * 100).toFixed(1)}%` : "Flow model",
          },
        ].map((item) => (
          <div key={item.label} className="px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">{item.label}</div>
            <div
              className={`mt-1 text-2xl font-semibold font-mono ${
                item.highlight ? "text-[#B91C1C]" : "text-[#0F1E36]"
              }`}
            >
              {item.value}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">{item.sub}</div>
          </div>
        ))}
      </div>

      {!hasEvents ? (
        <EmptyState
          title="No Security Events Ingested Yet"
          description="Import a JSON, CSV, Linux auth.log/syslog, or Windows event export from Data Sources, or load the controlled synthetic laboratory scenario to populate live visualizations."
          actionLabel="Go to Data Sources"
          actionTo="/sources"
        />
      ) : (
        <>
          {/* B + C + D: Event Activity Time-Series + Severity & Category Distributions */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="panel p-4 xl:col-span-8">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                    Security Event &amp; Detection Activity Over Time
                  </h2>
                  <p className="text-[11px] text-slate-500">
                    Stacked breakdown of detected vs. benign/unclassified events per {data.interval_used} bucket (UTC)
                  </p>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {data.charts.event_volume.length} bucket(s)
                </span>
              </div>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={data.charts.event_volume}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="detected_events" stackId="a" fill="#B91C1C" name="Detected Events" />
                    <Bar dataKey="benign_events" stackId="a" fill="#15803D" name="ML Benign" />
                    <Bar dataKey="unclassified_events" stackId="a" fill="#94A3B8" name="Other Events" />
                    <Line type="monotone" dataKey="total_events" stroke="#0F1E36" strokeWidth={2} dot={{ r: 2.5 }} name="Total Events" />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="xl:col-span-4 space-y-4">
              {/* C. Clickable Incident Severity Distribution */}
              <div className="panel p-4">
                <div className="flex items-center justify-between mb-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                    Incident Severity Distribution
                  </h2>
                  <span className="text-[11px] text-slate-500">Click bar to filter</span>
                </div>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.charts.incidents_by_severity} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                      <YAxis dataKey="severity" type="category" width={62} tick={{ fontSize: 10 }} />
                      <Tooltip />
                      <Bar
                        dataKey="count"
                        className="cursor-pointer"
                        onClick={(entry: any) => {
                          if (entry?.severity) navigate(`/investigation?severity=${entry.severity}`);
                        }}
                      >
                        {data.charts.incidents_by_severity.map((row) => (
                          <Cell key={row.severity} fill={SEVERITY_COLORS[row.severity] || "#25578A"} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* D. Security Event Category Distribution */}
              <div className="panel p-4">
                <div className="flex items-center justify-between mb-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                    Event Category Distribution
                  </h2>
                  <span className="text-[11px] text-slate-500">Click bar to inspect</span>
                </div>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.charts.category_distribution} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                      <YAxis dataKey="category" type="category" width={88} tick={{ fontSize: 10 }} />
                      <Tooltip />
                      <Bar
                        dataKey="count"
                        fill="#25578A"
                        className="cursor-pointer"
                        onClick={(entry: any) => {
                          if (entry?.category) navigate(`/events?category=${entry.category}`);
                        }}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          {/* E + F: Geographic Threat Map & Top Detected Threats */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="panel p-4 xl:col-span-7">
              <div className="flex items-center justify-between mb-2.5">
                <div>
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                    Geographic Threat Map (Validated GeoIP Only)
                  </h2>
                  <p className="text-[11px] text-slate-500">
                    Approximate coordinates for public routable source IPs; private/test-net IPs are never fabricated
                  </p>
                </div>
                <span className="font-mono text-[11px] text-slate-500">{data.geoip.geoip_source}</span>
              </div>
              <ThreatGeoMapSvg
                geoip={data.geoip}
                onSelectIncident={(incId) => navigate(`/investigation?incident=${incId}`)}
              />
            </div>

            <div className="panel p-4 xl:col-span-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Top Detected Threats
                </h2>
                <button
                  type="button"
                  onClick={() => navigate("/detections")}
                  className="text-xs text-[#25578A] hover:underline"
                >
                  All Detections
                </button>
              </div>
              {data.top_detected_threats.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 text-center">No rule detections triggered yet.</div>
              ) : (
                <div className="space-y-2.5">
                  {data.top_detected_threats.map((t) => {
                    const pct = Math.max(8, Math.round((t.count / maxThreatCount) * 100));
                    return (
                      <div
                        key={t.rule_id}
                        onClick={() => navigate(`/detections?rule_id=${t.rule_id}`)}
                        className="p-2 border border-[#E8EDF3] rounded hover:bg-slate-50 cursor-pointer space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="min-w-0">
                            <span className="font-mono font-semibold text-[#0F1E36] mr-1.5">{t.rule_id}</span>
                            <span className="text-slate-800 truncate">{t.detection_name}</span>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <SeverityBadge severity={t.severity} />
                            <span className="font-mono font-semibold text-slate-900">{t.count}</span>
                          </div>
                        </div>
                        <div className="w-full h-1.5 bg-slate-100 rounded overflow-hidden">
                          <div
                            className="h-full"
                            style={{
                              width: `${pct}%`,
                              backgroundColor: SEVERITY_COLORS[t.severity] || "#25578A",
                            }}
                          />
                        </div>
                        <div className="flex justify-between text-[11px] text-slate-500 font-mono">
                          <span>{t.category}</span>
                          <span>{t.mitre_technique_id || "No MITRE tag"}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* G + H: Recent Incidents & Data Source Health */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="panel overflow-hidden xl:col-span-7">
              <div className="px-4 py-2.5 border-b border-[#D8DEE6] flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Recent Investigation Incidents
                </h2>
                <button
                  type="button"
                  onClick={() => navigate("/investigation")}
                  className="text-xs text-[#25578A] hover:underline"
                >
                  Open Investigation Workspace
                </button>
              </div>
              {data.recent_incidents.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 text-center">No correlated incidents recorded yet.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full table-grid">
                    <thead>
                      <tr>
                        <th>Incident</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Events</th>
                        <th>First -&gt; Last Seen (Local)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_incidents.map((inc) => (
                        <tr
                          key={inc.incident_id}
                          onClick={() => navigate(`/investigation?incident=${inc.incident_id}`)}
                          className="cursor-pointer hover:bg-slate-50"
                        >
                          <td>
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-xs font-semibold text-[#25578A]">
                                {inc.incident_id}
                              </span>
                              <ProvenanceBadge provenance={inc.provenance} />
                            </div>
                            <div className="text-xs text-slate-800 mt-0.5 line-clamp-1">{inc.title}</div>
                          </td>
                          <td><SeverityBadge severity={inc.severity} /></td>
                          <td><StatusBadge status={inc.status} /></td>
                          <td className="font-mono text-xs">{inc.event_count}</td>
                          <td className="text-[11px] text-slate-600">
                            <div>{formatLocalTime(inc.first_observed)}</div>
                            <div className="text-slate-400">{formatLocalTime(inc.last_observed)}</div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="panel overflow-hidden xl:col-span-5">
              <div className="px-4 py-2.5 border-b border-[#D8DEE6] flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Data Source Health &amp; Activity
                </h2>
                <button
                  type="button"
                  onClick={() => navigate("/sources")}
                  className="text-xs text-[#25578A] hover:underline"
                >
                  Manage Sources
                </button>
              </div>
              {data.data_source_health.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 text-center">No data sources registered yet.</div>
              ) : (
                <div className="divide-y divide-[#E8EDF3]">
                  {data.data_source_health.map((src) => {
                    const healthy = src.failed_imports === 0 && src.ingestion_status === "completed";
                    return (
                      <div key={src.source_id} className="px-4 py-2.5 flex items-center justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span
                              className={`w-2 h-2 rounded-full shrink-0 ${
                                healthy ? "bg-emerald-600" : "bg-amber-600"
                              }`}
                              title={`Status: ${src.ingestion_status}`}
                            />
                            <span className="text-xs font-semibold text-slate-900 truncate">{src.name}</span>
                            <span className="font-mono text-[10px] text-slate-500 uppercase">{src.source_type}</span>
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5 flex flex-wrap gap-3">
                            <span>Events: <strong className="font-mono text-slate-800">{src.events_received}</strong></span>
                            <span>Failed imports: <strong className="font-mono">{src.failed_imports}</strong></span>
                            <span>Last: {formatLocalTime(src.last_ingestion_time)}</span>
                          </div>
                        </div>
                        <div className="w-24 h-10 shrink-0">
                          {src.activity_series.length > 0 ? (
                            <ResponsiveContainer width="100%" height="100%">
                              <AreaChart data={src.activity_series}>
                                <Area
                                  type="monotone"
                                  dataKey="count"
                                  stroke="#25578A"
                                  fill="#EBF2F8"
                                  strokeWidth={1.5}
                                />
                              </AreaChart>
                            </ResponsiveContainer>
                          ) : (
                            <div className="h-full flex items-center justify-center text-[10px] text-slate-400 font-mono">
                              idle
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
