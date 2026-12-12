import React, { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { apiFetch } from "../services/api";
import { IncidentItem, TimelineItem } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import { SeverityBadge, formatLocalTime } from "../components/common/Badges";

const CATEGORY_COLORS: Record<string, string> = {
  authentication: "#25578A",
  process: "#C2410C",
  command: "#B91C1C",
  network: "#0F766E",
  system: "#475569",
};

export const TimelinePage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(searchParams.get("incident") || "");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [zoomPercent, setZoomPercent] = useState(100);
  const [selectedEvent, setSelectedEvent] = useState<TimelineItem | null>(null);

  const incQuery = useQuery({
    queryKey: ["incidents-for-timeline"],
    queryFn: () => apiFetch<{ incidents: IncidentItem[] }>("/api/incidents"),
  });

  const incidents = incQuery.data?.incidents || [];
  useEffect(() => {
    if (!selectedIncidentId && incidents.length > 0) {
      setSelectedIncidentId(incidents[0].incident_id);
    }
  }, [incidents, selectedIncidentId]);

  const tlQuery = useQuery({
    queryKey: ["timeline", selectedIncidentId, category, severity],
    enabled: Boolean(selectedIncidentId),
    queryFn: () => {
      const p = new URLSearchParams();
      if (category) p.set("category", category);
      if (severity) p.set("severity", severity);
      const q = p.toString();
      return apiFetch<{ incident_id: string; timeline: TimelineItem[] }>(
        `/api/incidents/${selectedIncidentId}/timeline${q ? `?${q}` : ""}`
      );
    },
  });

  const items = tlQuery.data?.timeline || [];

  // Compute Gantt-style SVG timeline coordinates
  const gantt = useMemo(() => {
    if (items.length === 0) return null;
    const times = items.map((i) => new Date(i.timestamp).getTime());
    const minT = Math.min(...times);
    const maxT = Math.max(...times);
    const span = Math.max(1000, maxT - minT);

    // Distinct action/category rows along Y axis
    const rows = Array.from(new Set(items.map((i) => `${i.event_category}: ${i.event_action}`)));
    const width = Math.max(760, Math.round(760 * (zoomPercent / 100)));
    const leftMargin = 195;
    const rightPad = 45;
    const plotW = width - leftMargin - rightPad;
    const rowH = 32;
    const topMargin = 28;
    const height = topMargin + rows.length * rowH + 34;

    const plotted = items.map((item, idx) => {
      const t = new Date(item.timestamp).getTime();
      const x = leftMargin + ((t - minT) / span) * plotW;
      const rowIdx = rows.indexOf(`${item.event_category}: ${item.event_action}`);
      const y = topMargin + rowIdx * rowH + rowH / 2;
      return { item, x, y, idx };
    });

    const tickCount = 5;
    const ticks = Array.from({ length: tickCount }, (_, i) => {
      const frac = i / (tickCount - 1);
      const t = minT + frac * span;
      return {
        x: leftMargin + frac * plotW,
        label: new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      };
    });

    return { width, height, leftMargin, plotW, topMargin, rowH, rows, plotted, ticks, minT, maxT };
  }, [items, zoomPercent]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#D8DEE6] rounded px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select incident"
            value={selectedIncidentId}
            onChange={(e) => {
              setSelectedIncidentId(e.target.value);
              setSelectedEvent(null);
            }}
            className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5 font-medium"
          >
            {incidents.map((i) => (
              <option key={i.incident_id} value={i.incident_id}>
                {i.incident_id} — {i.title.slice(0, 42)}
              </option>
            ))}
          </select>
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
            <option value="info">Info</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-slate-500">Time Zoom:</span>
          <input
            type="range"
            min={100}
            max={250}
            step={25}
            value={zoomPercent}
            onChange={(e) => setZoomPercent(Number(e.target.value))}
          />
          <span className="font-mono text-[11px] w-10">{zoomPercent}%</span>
        </div>
      </div>

      {incidents.length === 0 ? (
        <EmptyState
          title="No Incidents Available for Timeline Reconstruction"
          description="Correlate detected events into an incident first."
          actionLabel="Go to Incidents"
          actionTo="/incidents"
        />
      ) : (
        <>
          {/* Gantt-style Attack Timeline Chart */}
          <div className="panel p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Visual Attack Progression (Gantt Event Sequence)
                </h2>
                <p className="text-[11px] text-slate-500">
                  Incident boundaries: {items[0] ? formatLocalTime(items[0].timestamp) : "-"} to{" "}
                  {items[items.length - 1] ? formatLocalTime(items[items.length - 1].timestamp) : "-"} • Click any marker to inspect evidence
                </p>
              </div>
              <div className="flex flex-wrap gap-3 text-[11px]">
                {Object.entries(CATEGORY_COLORS).map(([cat, col]) => (
                  <span key={cat} className="flex items-center gap-1 capitalize text-slate-600">
                    <span className="w-2.5 h-2.5 rounded-sm inline-block" style={{ backgroundColor: col }} />
                    {cat}
                  </span>
                ))}
              </div>
            </div>

            {!gantt ? (
              <div className="p-6 text-xs text-slate-500 text-center">No timeline events match the current filter.</div>
            ) : (
              <div className="overflow-x-auto border border-[#E8EDF3] rounded bg-[#F8FAFC]">
                <svg
                  width={gantt.width}
                  height={gantt.height}
                  className="block select-none"
                  role="img"
                  aria-label="Chronological attack progression chart"
                >
                  {/* Incident Start & End Boundaries */}
                  <line
                    x1={gantt.leftMargin}
                    y1={gantt.topMargin - 6}
                    x2={gantt.leftMargin}
                    y2={gantt.height - 26}
                    stroke="#0F1E36"
                    strokeDasharray="3 2"
                    strokeWidth="1"
                  />
                  <line
                    x1={gantt.leftMargin + gantt.plotW}
                    y1={gantt.topMargin - 6}
                    x2={gantt.leftMargin + gantt.plotW}
                    y2={gantt.height - 26}
                    stroke="#0F1E36"
                    strokeDasharray="3 2"
                    strokeWidth="1"
                  />

                  {/* Horizontal Swimlanes */}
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
                        <line
                          x1={gantt.leftMargin}
                          y1={yCenter}
                          x2={gantt.leftMargin + gantt.plotW}
                          y2={yCenter}
                          stroke="#E2E8F0"
                          strokeWidth="1"
                        />
                        <text x={10} y={yCenter + 4} className="fill-slate-700 text-[10px] font-mono">
                          {label.length > 26 ? `${label.slice(0, 24)}..` : label}
                        </text>
                      </g>
                    );
                  })}

                  {/* Vertical Time Grid Ticks */}
                  {gantt.ticks.map((tk, i) => (
                    <g key={i}>
                      <line
                        x1={tk.x}
                        y1={gantt.topMargin}
                        x2={tk.x}
                        y2={gantt.height - 26}
                        stroke="#E2E8F0"
                        strokeDasharray="2 2"
                      />
                      <text x={tk.x} y={gantt.height - 10} textAnchor="middle" className="fill-slate-500 text-[10px] font-mono">
                        {tk.label}
                      </text>
                    </g>
                  ))}

                  {/* Chronological Event Markers + Detection Rings */}
                  {gantt.plotted.map(({ item, x, y }) => {
                    const color = CATEGORY_COLORS[item.event_category] || "#475569";
                    const hasDetection = item.detections.length > 0;
                    const isSelected = selectedEvent?.event_id === item.event_id;
                    return (
                      <g
                        key={item.event_id}
                        transform={`translate(${x}, ${y})`}
                        onClick={() => setSelectedEvent(item)}
                        className="cursor-pointer"
                      >
                        {hasDetection && (
                          <circle r={9} fill="none" stroke="#B91C1C" strokeWidth={1.5} />
                        )}
                        <rect
                          x={-5}
                          y={-7}
                          width={10}
                          height={14}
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
            )}
          </div>

          {/* Compact Sequence + Raw Evidence Panel */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="panel p-4 xl:col-span-7">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700 mb-3">
                Chronological Event Sequence ({items.length})
              </h3>
              <div className="relative pl-5 border-l-2 border-[#CBD5E1] space-y-2.5 max-h-[380px] overflow-y-auto">
                {items.map((item) => (
                  <div
                    key={item.event_id}
                    onClick={() => setSelectedEvent(item)}
                    className={`relative p-2.5 border rounded cursor-pointer transition-colors ${
                      selectedEvent?.event_id === item.event_id
                        ? "border-[#25578A] bg-[#EBF2F8]/60"
                        : "border-[#D8DEE6] bg-white hover:bg-slate-50"
                    }`}
                  >
                    <span
                      className="absolute -left-[25px] top-3.5 w-2.5 h-2.5 rounded-full border-2 border-white"
                      style={{ backgroundColor: CATEGORY_COLORS[item.event_category] || "#475569" }}
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-[11px] font-semibold text-[#0F1E36]">
                        {formatLocalTime(item.timestamp)}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[10px] text-slate-500">{item.evidence_ref}</span>
                        <SeverityBadge severity={item.severity} />
                      </div>
                    </div>
                    <div className="mt-1 text-xs font-medium text-slate-900">{item.description}</div>
                    <div className="mt-0.5 text-[11px] text-slate-600 font-mono">
                      user={item.username || "-"} • host={item.hostname || "-"} • src={item.source_ip || "-"}
                    </div>
                    {item.detections.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {item.detections.map((d) => (
                          <span
                            key={d.detection_id}
                            className="text-[10px] font-mono px-1.5 py-0.5 bg-red-50 text-red-800 border border-red-200 rounded"
                          >
                            {d.rule_id}: {d.detection_name}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="panel p-4 xl:col-span-5 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                Selected Evidence Details
              </h3>
              {!selectedEvent ? (
                <p className="text-xs text-slate-500">
                  Select a marker in the Gantt timeline or a sequence row to inspect raw log evidence and matched detections.
                </p>
              ) : (
                <div className="space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-[#0F1E36]">{selectedEvent.event_id}</span>
                    <SeverityBadge severity={selectedEvent.severity} />
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">UTC: {selectedEvent.timestamp}</div>
                  {selectedEvent.process_command && (
                    <div>
                      <div className="text-[11px] font-semibold text-slate-600">Command (Untrusted Data)</div>
                      <pre className="mt-1 p-2 bg-slate-50 border border-[#D8DEE6] rounded text-[11px] overflow-x-auto">
                        {selectedEvent.process_command}
                      </pre>
                    </div>
                  )}
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600">Original Raw Event</div>
                    <pre className="mt-1 p-2.5 bg-slate-50 border border-[#D8DEE6] rounded text-[11px] overflow-auto max-h-72">
                      {JSON.stringify(selectedEvent.raw_event, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
