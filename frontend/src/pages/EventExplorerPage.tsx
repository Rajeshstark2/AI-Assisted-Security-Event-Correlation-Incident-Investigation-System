import React, { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { apiFetch } from "../services/api";
import { SecurityEventItem } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import { ProvenanceBadge, SeverityBadge, formatLocalTime } from "../components/common/Badges";

export const EventExplorerPage: React.FC = () => {
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [provenance, setProvenance] = useState("");
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  const eventsQuery = useQuery({
    queryKey: ["events", search, category, severity, provenance],
    queryFn: () => {
      const params = new URLSearchParams({ limit: "100" });
      if (search.trim()) params.set("search", search.trim());
      if (category) params.set("category", category);
      if (severity) params.set("severity", severity);
      if (provenance) params.set("provenance", provenance);
      return apiFetch<{ total: number; events: SecurityEventItem[] }>(`/api/events?${params.toString()}`);
    },
  });

  const detailQuery = useQuery({
    queryKey: ["event-detail", selectedEventId],
    enabled: Boolean(selectedEventId),
    queryFn: () => apiFetch<SecurityEventItem>(`/api/events/${selectedEventId}`),
  });

  const mlPredictMut = useMutation({
    mutationFn: (eventId: string) =>
      apiFetch<Record<string, unknown>>(`/api/events/${eventId}/ml-predict`, { method: "POST" }),
    onSuccess: () => {
      detailQuery.refetch();
    },
  });

  const events = eventsQuery.data?.events || [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#0F1E36]">Event Explorer</h1>
          <p className="text-xs text-slate-600">
            Normalized common-schema security events ({eventsQuery.data?.total ?? 0} total matching records).
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <input
            type="text"
            placeholder="Search host, user, IP, command..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 w-60"
          />
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Categories</option>
            <option value="authentication">Authentication</option>
            <option value="process">Process</option>
            <option value="command">Command</option>
            <option value="network">Network</option>
            <option value="system">System</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select
            value={provenance}
            onChange={(e) => setProvenance(e.target.value)}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
          >
            <option value="">All Provenance</option>
            <option value="real_import">Real Import</option>
            <option value="synthetic_lab">Synthetic Lab</option>
          </select>
        </div>
      </div>

      {eventsQuery.isLoading ? (
        <div className="panel p-6 text-xs text-slate-600">Loading normalized events...</div>
      ) : events.length === 0 ? (
        <EmptyState
          title="No Matching Events Found"
          description="Adjust filters or import security logs in Data Sources."
          actionLabel="Import Events"
          actionTo="/sources"
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="panel overflow-x-auto xl:col-span-2">
            <table className="w-full table-grid">
              <thead>
                <tr>
                  <th>Local Time</th>
                  <th>Category / Action</th>
                  <th>Host / User</th>
                  <th>Network</th>
                  <th>Severity</th>
                  <th>Provenance</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr
                    key={ev.event_id}
                    onClick={() => setSelectedEventId(ev.event_id)}
                    className={`cursor-pointer hover:bg-slate-50 ${
                      selectedEventId === ev.event_id ? "bg-[#EBF2F8]" : ""
                    }`}
                  >
                    <td className="text-[11px] whitespace-nowrap">{formatLocalTime(ev.event_timestamp)}</td>
                    <td>
                      <div className="font-medium text-slate-900">{ev.event_action}</div>
                      <div className="text-[11px] font-mono text-slate-500">
                        {ev.event_category} • {ev.event_outcome}
                      </div>
                    </td>
                    <td className="text-xs">
                      <div>{ev.hostname || "-"}</div>
                      <div className="text-[11px] text-slate-500 font-mono">{ev.username || "-"}</div>
                    </td>
                    <td className="text-[11px] font-mono">
                      <div>{ev.source_ip || "-"}</div>
                      {ev.destination_ip && (
                        <div className="text-slate-500">
                          -&gt; {ev.destination_ip}:{ev.destination_port || ""}
                        </div>
                      )}
                    </td>
                    <td>
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td>
                      <ProvenanceBadge provenance={ev.provenance} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="panel p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
              Event Evidence Inspector
            </h2>
            {!selectedEventId ? (
              <p className="text-xs text-slate-500">Select an event row to inspect normalized fields and raw payload.</p>
            ) : detailQuery.isLoading ? (
              <p className="text-xs text-slate-500">Loading event record...</p>
            ) : detailQuery.data ? (
              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-[#0F1E36]">{detailQuery.data.event_id}</span>
                  <button
                    type="button"
                    onClick={() => mlPredictMut.mutate(detailQuery.data!.event_id)}
                    className="px-2.5 py-1 text-[11px] font-medium border border-[#D8DEE6] rounded hover:bg-slate-50"
                  >
                    Check ML Prediction
                  </button>
                </div>

                {mlPredictMut.data && (
                  <div className="p-2.5 bg-slate-50 border border-[#D8DEE6] rounded text-[11px] font-mono">
                    {JSON.stringify(mlPredictMut.data, null, 2)}
                  </div>
                )}

                {detailQuery.data.process_command && (
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600">Process Command (Untrusted Data)</div>
                    <pre className="mt-1 p-2 bg-slate-50 border border-[#D8DEE6] rounded text-[11px] overflow-x-auto">
                      {detailQuery.data.process_command}
                    </pre>
                  </div>
                )}

                <div>
                  <div className="text-[11px] font-semibold text-slate-600">Normalized Schema</div>
                  <pre className="mt-1 p-2 bg-slate-50 border border-[#D8DEE6] rounded text-[11px] max-h-48 overflow-auto">
                    {JSON.stringify(detailQuery.data.normalized_event, null, 2)}
                  </pre>
                </div>

                <div>
                  <div className="text-[11px] font-semibold text-slate-600">Original Raw Event</div>
                  <pre className="mt-1 p-2 bg-slate-50 border border-[#D8DEE6] rounded text-[11px] max-h-48 overflow-auto">
                    {JSON.stringify(detailQuery.data.raw_event, null, 2)}
                  </pre>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
};
