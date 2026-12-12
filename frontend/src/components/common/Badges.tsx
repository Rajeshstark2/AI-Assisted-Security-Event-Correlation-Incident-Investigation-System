import React from "react";

export function formatLocalTime(isoUtc?: string | null): string {
  if (!isoUtc) return "-";
  const d = new Date(isoUtc);
  if (Number.isNaN(d.getTime())) return isoUtc;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

const SEVERITY_CLASSES: Record<string, string> = {
  critical: "bg-red-50 text-red-800 border-red-300",
  high: "bg-orange-50 text-orange-800 border-orange-300",
  medium: "bg-amber-50 text-amber-800 border-amber-300",
  low: "bg-sky-50 text-sky-800 border-sky-300",
  info: "bg-slate-100 text-slate-700 border-slate-300",
};

const STATUS_CLASSES: Record<string, string> = {
  New: "bg-blue-50 text-[#25578A] border-blue-200",
  "Under Investigation": "bg-amber-50 text-amber-800 border-amber-300",
  Escalated: "bg-red-50 text-red-800 border-red-300",
  Resolved: "bg-emerald-50 text-emerald-800 border-emerald-300",
  "False Positive": "bg-slate-100 text-slate-600 border-slate-300",
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const key = (severity || "info").toLowerCase();
  return (
    <span
      className={`inline-block px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide border rounded ${
        SEVERITY_CLASSES[key] || SEVERITY_CLASSES.info
      }`}
    >
      {key}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span
    className={`inline-block px-2 py-0.5 text-[11px] font-medium border rounded ${
      STATUS_CLASSES[status] || "bg-slate-100 text-slate-700 border-slate-300"
    }`}
  >
    {status}
  </span>
);

export const ProvenanceBadge: React.FC<{ provenance: string }> = ({ provenance }) => {
  const isDemo = provenance === "synthetic_lab" || provenance === "demo_scenario";
  return (
    <span
      className={`inline-block px-2 py-0.5 text-[11px] font-mono border rounded ${
        isDemo
          ? "bg-amber-50 text-amber-900 border-amber-300"
          : "bg-slate-50 text-slate-700 border-slate-300"
      }`}
    >
      {isDemo ? "SYNTHETIC LAB" : "REAL IMPORT"}
    </span>
  );
};
