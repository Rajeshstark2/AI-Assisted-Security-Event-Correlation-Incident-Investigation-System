import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { apiFetch } from "../services/api";
import { DatasetImportItem } from "../types/security";
import { ProvenanceBadge, formatLocalTime } from "../components/common/Badges";

interface SourcesResponse {
  supported_source_types: { source_type: string; label: string }[];
  sources: {
    id: number;
    name: string;
    source_type: string;
    description: string;
    provenance: string;
    event_count: number;
    created_at: string;
  }[];
}

interface ImportsResponse {
  imports: DatasetImportItem[];
}

export const DataSourcesPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [sourceType, setSourceType] = useState("json");
  const [sourceName, setSourceName] = useState("Local Security Export");
  const [datasetName, setDatasetName] = useState("local_investigation_batch");
  const [provenance, setProvenance] = useState("real_import");
  const [autoAnalyze, setAutoAnalyze] = useState(true);
  const [uploadResult, setUploadResult] = useState<any>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const sourcesQuery = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<SourcesResponse>("/api/sources"),
  });

  const importsQuery = useQuery({
    queryKey: ["imports"],
    queryFn: () => apiFetch<ImportsResponse>("/api/sources/imports"),
  });

  const uploadMut = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Please select a file to upload.");
      const form = new FormData();
      form.append("file", file);
      form.append("source_type", sourceType);
      form.append("source_name", sourceName);
      form.append("dataset_name", datasetName);
      form.append("provenance", provenance);
      form.append("auto_analyze", String(autoAnalyze));
      return apiFetch("/api/sources/upload", { method: "POST", body: form });
    },
    onSuccess: (res) => {
      setUploadResult(res);
      setFile(null);
      queryClient.invalidateQueries();
    },
  });

  const demoLoadMut = useMutation({
    mutationFn: () => apiFetch("/api/sources/demo/load", { method: "POST" }),
    onSuccess: (res) => {
      setUploadResult({ demo: res });
      queryClient.invalidateQueries();
    },
  });

  const demoClearMut = useMutation({
    mutationFn: () => apiFetch("/api/sources/demo/clear?confirm=true", { method: "DELETE" }),
    onSuccess: () => {
      setConfirmClear(false);
      queryClient.invalidateQueries();
    },
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold text-[#0F1E36]">Data Sources &amp; Event Ingestion</h1>
        <p className="text-xs text-slate-600">
          File-based local ingestion pipeline with explicit provenance tracking, deduplication, and full parsing error auditability.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Upload Form */}
        <div className="panel p-4 lg:col-span-2 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Import Security Event File or Dataset
          </h2>
          <div className="p-2.5 bg-[#EBF2F8]/70 border border-[#BFDBFE] rounded text-[11px] text-[#0F1E36]">
            <strong>Note on File Types:</strong> Use Data Sources for timestamped security event logs (JSON, CSV, Linux <span className="font-mono">auth.log/syslog</span>, Windows exports; max 300 MB). If you want to train/evaluate on CIC-IDS2017 <span className="font-mono">MachineLearningCVE</span> feature-vector CSVs (like <span className="font-mono">Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv</span>), use{" "}
            <Link to="/ml-evaluation" className="font-semibold underline text-[#25578A]">
              ML Evaluation
            </Link>.
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block font-medium text-slate-700 mb-1">Source Format</label>
              <select
                value={sourceType}
                onChange={(e) => setSourceType(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 bg-white"
              >
                {(sourcesQuery.data?.supported_source_types || [
                  { source_type: "json", label: "JSON / NDJSON Security Events" },
                  { source_type: "csv", label: "CSV Security Dataset" },
                  { source_type: "linux_auth", label: "Linux Authentication Log" },
                  { source_type: "linux_syslog", label: "Linux System Log" },
                  { source_type: "windows_event", label: "Windows Security Event Export" },
                ]).map((st) => (
                  <option key={st.source_type} value={st.source_type}>
                    {st.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Data Provenance</label>
              <select
                value={provenance}
                onChange={(e) => setProvenance(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 bg-white"
              >
                <option value="real_import">Real Imported Records</option>
                <option value="synthetic_lab">Synthetic Laboratory Records</option>
                <option value="demo_scenario">Demonstration Scenario</option>
              </select>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Source Name</label>
              <input
                type="text"
                value={sourceName}
                onChange={(e) => setSourceName(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Dataset Name</label>
              <input
                type="text"
                value={datasetName}
                onChange={(e) => setDatasetName(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block font-medium text-slate-700 mb-1">Select File (.json, .csv, .log, .txt)</label>
              <input
                type="file"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 bg-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#E8EDF3]">
            <label className="flex items-center gap-2 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={autoAnalyze}
                onChange={(e) => setAutoAnalyze(e.target.checked)}
              />
              Run detection, correlation, incident grouping, and IOC extraction after import
            </label>
            <button
              type="button"
              onClick={() => uploadMut.mutate()}
              disabled={!file || uploadMut.isPending}
              className="px-4 py-1.5 text-xs font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
            >
              {uploadMut.isPending ? "Importing..." : "Upload and Ingest"}
            </button>
          </div>

          {uploadMut.isError && (
            <div className="p-3 bg-red-50 border border-red-200 rounded text-xs text-red-800">
              {(uploadMut.error as Error).message}
            </div>
          )}

          {uploadResult?.import && (
            <div className="p-3 bg-slate-50 border border-[#D8DEE6] rounded text-xs space-y-1">
              <div className="font-semibold text-[#0F1E36]">
                Import Complete: {uploadResult.import.filename}
              </div>
              <div className="grid grid-cols-4 gap-2 font-mono text-[11px]">
                <span>Total: {uploadResult.import.total_records}</span>
                <span className="text-emerald-700">Stored: {uploadResult.import.successful_records}</span>
                <span className="text-amber-700">Duplicates: {uploadResult.import.duplicate_records}</span>
                <span className="text-red-700">Rejected: {uploadResult.import.rejected_records}</span>
              </div>
            </div>
          )}
        </div>

        {/* Controlled Synthetic Lab Controls */}
        <div className="panel p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Controlled Synthetic Lab Scenario
          </h2>
          <p className="text-xs text-slate-600 leading-relaxed">
            Generates a 10-event synthetic intrusion chain (failed SSH logins, post-failure success,
            curl-to-bash execution, <span className="font-mono">/etc/shadow</span> access, outbound port 4444)
            and executes the full ingestion, detection, correlation, and incident pipeline.
          </p>
          <div className="space-y-2 pt-2">
            <button
              type="button"
              onClick={() => demoLoadMut.mutate()}
              disabled={demoLoadMut.isPending}
              className="w-full px-3 py-2 text-xs font-medium bg-[#172B4D] text-white rounded hover:bg-[#0F1E36] disabled:opacity-50"
            >
              {demoLoadMut.isPending ? "Running Pipeline..." : "Load Synthetic Lab Scenario"}
            </button>

            {!confirmClear ? (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="w-full px-3 py-2 text-xs font-medium border border-[#D8DEE6] bg-white text-slate-700 rounded hover:bg-slate-50"
              >
                Clear Demonstration Data
              </button>
            ) : (
              <div className="p-2.5 bg-amber-50 border border-amber-300 rounded space-y-2 text-xs">
                <div className="text-amber-900">
                  Remove all synthetic_lab and demo_scenario records? Real imported data is preserved.
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => demoClearMut.mutate()}
                    className="flex-1 py-1 bg-red-700 text-white rounded text-xs"
                  >
                    Confirm Clear
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClear(false)}
                    className="flex-1 py-1 border border-slate-300 bg-white rounded text-xs"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Import History & Parsing Errors */}
      <div className="panel overflow-hidden">
        <div className="px-4 py-3 border-b border-[#D8DEE6]">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Import History &amp; Validation Audit
          </h2>
        </div>
        {importsQuery.isLoading ? (
          <div className="p-4 text-xs text-slate-500">Loading import history...</div>
        ) : (importsQuery.data?.imports.length || 0) === 0 ? (
          <div className="p-6 text-xs text-slate-500 text-center">No files have been imported yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full table-grid">
              <thead>
                <tr>
                  <th>Dataset / Filename</th>
                  <th>Source Type</th>
                  <th>Provenance</th>
                  <th>Total</th>
                  <th>Stored</th>
                  <th>Duplicates</th>
                  <th>Rejected</th>
                  <th>Imported (Local)</th>
                </tr>
              </thead>
              <tbody>
                {importsQuery.data!.imports.map((imp) => (
                  <React.Fragment key={imp.id}>
                    <tr>
                      <td>
                        <div className="font-medium text-slate-900">{imp.dataset_name}</div>
                        <div className="text-[11px] font-mono text-slate-500">{imp.filename}</div>
                      </td>
                      <td className="font-mono text-xs">{imp.source_type}</td>
                      <td>
                        <ProvenanceBadge provenance={imp.provenance} />
                      </td>
                      <td className="font-mono">{imp.total_records}</td>
                      <td className="font-mono text-emerald-700">{imp.successful_records}</td>
                      <td className="font-mono text-amber-700">{imp.duplicate_records}</td>
                      <td className="font-mono text-red-700">{imp.rejected_records}</td>
                      <td className="text-xs text-slate-600">{formatLocalTime(imp.started_at)}</td>
                    </tr>
                    {imp.parsing_errors && imp.parsing_errors.length > 0 && (
                      <tr>
                        <td colSpan={8} className="bg-red-50/60">
                          <div className="text-[11px] font-semibold text-red-900 mb-1">
                            Recorded Parsing Errors ({imp.parsing_errors.length}):
                          </div>
                          <ul className="space-y-1 text-[11px] font-mono text-red-800">
                            {imp.parsing_errors.slice(0, 5).map((err, i) => (
                              <li key={i}>
                                Line {err.line}: {err.error} — <span className="text-slate-600">{err.raw_snippet}</span>
                              </li>
                            ))}
                          </ul>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
