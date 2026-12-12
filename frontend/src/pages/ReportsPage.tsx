import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, getApiBaseUrl } from "../services/api";
import { IncidentItem } from "../types/security";
import { EmptyState } from "../components/common/EmptyState";
import { formatLocalTime } from "../components/common/Badges";

interface ReportItem {
  report_id: string;
  incident_id: string | null;
  report_format: string;
  generated_by: string;
  summary_snapshot: Record<string, unknown>;
  created_at: string;
}

export const ReportsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [selectedIncidentId, setSelectedIncidentId] = useState("");
  const [reportFormat, setReportFormat] = useState("pdf");
  const [generatedBy, setGeneratedBy] = useState("analyst");

  const incQuery = useQuery({
    queryKey: ["incidents-for-reports"],
    queryFn: () => apiFetch<{ incidents: IncidentItem[] }>("/api/incidents"),
  });

  const reportsQuery = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiFetch<{ reports: ReportItem[] }>("/api/reports"),
  });

  const incidents = incQuery.data?.incidents || [];
  useEffect(() => {
    if (!selectedIncidentId && incidents.length > 0) {
      setSelectedIncidentId(incidents[0].incident_id);
    }
  }, [incidents, selectedIncidentId]);

  const genMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify({
          incident_id: selectedIncidentId,
          report_format: reportFormat,
          generated_by: generatedBy,
        }),
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["reports"] }),
  });

  const reports = reportsQuery.data?.reports || [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold text-[#0F1E36]">Investigation Reports</h1>
        <p className="text-xs text-slate-600">
          Generate structured PDF and JSON investigation reports directly from database incident records, timelines, IOCs, MITRE mappings, and analyst notes.
        </p>
      </div>

      {incidents.length === 0 ? (
        <EmptyState
          title="No Incidents Available for Reporting"
          description="Generate or correlate an incident first before exporting investigation reports."
          actionLabel="Go to Incidents"
          actionTo="/incidents"
        />
      ) : (
        <div className="panel p-4 flex flex-wrap items-end gap-3 text-xs">
          <div>
            <label className="block font-medium text-slate-700 mb-1">Incident Case</label>
            <select
              value={selectedIncidentId}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
              className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
            >
              {incidents.map((i) => (
                <option key={i.incident_id} value={i.incident_id}>
                  {i.incident_id} — {i.title.slice(0, 45)}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">Export Format</label>
            <select
              value={reportFormat}
              onChange={(e) => setReportFormat(e.target.value)}
              className="border border-[#D8DEE6] bg-white rounded px-2.5 py-1.5"
            >
              <option value="pdf">PDF Document</option>
              <option value="json">Structured JSON</option>
            </select>
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">Author</label>
            <input
              type="text"
              value={generatedBy}
              onChange={(e) => setGeneratedBy(e.target.value)}
              className="border border-[#D8DEE6] rounded px-2.5 py-1.5"
            />
          </div>
          <button
            type="button"
            disabled={!selectedIncidentId || genMut.isPending}
            onClick={() => genMut.mutate()}
            className="px-4 py-1.5 font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
          >
            {genMut.isPending ? "Generating..." : "Generate Report"}
          </button>
        </div>
      )}

      <div className="panel overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[#D8DEE6]">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Generated Reports ({reports.length})
          </h2>
        </div>
        {reports.length === 0 ? (
          <div className="p-6 text-xs text-slate-500 text-center">No reports generated yet.</div>
        ) : (
          <table className="w-full table-grid">
            <thead>
              <tr>
                <th>Report ID</th>
                <th>Incident</th>
                <th>Format</th>
                <th>Author</th>
                <th>Generated (Local)</th>
                <th>Download</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.report_id}>
                  <td className="font-mono text-xs">{r.report_id}</td>
                  <td className="font-mono text-xs">{r.incident_id || "-"}</td>
                  <td className="font-mono text-xs uppercase">{r.report_format}</td>
                  <td className="text-xs">{r.generated_by}</td>
                  <td className="text-xs">{formatLocalTime(r.created_at)}</td>
                  <td>
                    <a
                      href={`${getApiBaseUrl()}/api/reports/${r.report_id}/download`}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs font-medium text-[#25578A] hover:underline"
                    >
                      Download {r.report_format.toUpperCase()}
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
