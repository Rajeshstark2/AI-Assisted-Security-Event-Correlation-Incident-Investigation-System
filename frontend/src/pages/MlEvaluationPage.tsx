import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Loader2, Play, ShieldCheck } from "lucide-react";
import { apiFetch } from "../services/api";
import { EmptyState } from "../components/common/EmptyState";
import { formatLocalTime } from "../components/common/Badges";

interface CurveClass {
  class_name: string;
  auc?: number;
  average_precision?: number;
  points: Record<string, number>[];
}

interface ValidationSplitMetrics {
  sample_count: number;
  accuracy: number;
  precision_macro: number;
  recall_macro: number;
  f1_macro: number;
  false_positive_rate: number;
}

interface ModelEvalItem {
  version_id: string;
  algorithm: string;
  dataset_name: string;
  dataset_source: string;
  dataset_version: string;
  label_definition: string;
  feature_columns: string[];
  hyperparameters: Record<string, unknown>;
  split_strategy: string;
  class_distribution: Record<string, number>;
  is_active: boolean;
  created_at: string;
  evaluation: {
    sample_count: number;
    accuracy: number;
    precision_macro: number;
    recall_macro: number;
    f1_macro: number;
    false_positive_rate: number;
    confusion_matrix: { labels: string[]; matrix: number[][] };
    per_class_metrics: {
      class_name: string;
      precision: number;
      recall: number;
      f1_score: number;
      false_positive_rate: number;
      support: number;
    }[];
    extra_metrics?: {
      roc_curves?: CurveClass[];
      pr_curves?: CurveClass[];
      feature_importance?: { feature: string; importance: number }[];
      training_time_seconds?: number;
      inference_time_ms?: number;
      inference_ms_per_sample?: number;
      validation_metrics?: ValidationSplitMetrics;
      selected_by?: string;
      is_selected_best?: boolean;
      excluded_features?: Record<string, string> | { column: string; reason: string }[] | null;
      excluded_rare_classes?: Record<string, number>;
      preprocessing?: {
        files_loaded?: string[];
        raw_rows_read?: number;
        rows_before_dedup?: number;
        duplicates_removed?: number;
        rows_after_dedup?: number;
        selected_rows?: number;
        train_samples: number;
        val_samples?: number;
        validation_samples?: number;
        test_samples: number;
        train_test_overlap: number;
        train_val_overlap?: number;
        random_state?: number;
        test_size?: number;
      };
    };
    notes: string;
  } | null;
}

interface SampleFlowRow {
  row_index: number;
  actual_label: string;
  features: Record<string, number>;
}

interface PredictFlowResult {
  applicable: boolean;
  reason?: string;
  model_version?: string;
  algorithm?: string;
  dataset_name?: string;
  predicted_label?: string;
  confidence?: number;
  class_probabilities?: { label: string; probability: number }[];
  contributing_features?: { feature: string; importance: number; value: number }[];
}

const CURVE_COLORS = [
  "#0F1E36",
  "#25578A",
  "#B91C1C",
  "#0F766E",
  "#B45309",
  "#475569",
  "#1D4ED8",
];

export const MlEvaluationPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [algorithm, setAlgorithm] = useState("RandomForestClassifier");
  const [csvFile, setCsvFile] = useState<File | null>(null);
  const [datasetName, setDatasetName] = useState("CIC-IDS2017");
  const [datasetSource, setDatasetSource] = useState("Canadian Institute for Cybersecurity");
  const [labelCol, setLabelCol] = useState("Label");
  const [maxRows, setMaxRows] = useState<number>(50000);
  const [maxPerClass, setMaxPerClass] = useState<number>(12000);
  const [compareAlgos, setCompareAlgos] = useState<string[]>([
    "RandomForestClassifier",
    "ExtraTreesClassifier",
  ]);
  const [selectedLocalFile, setSelectedLocalFile] = useState<string>("");
  const [sampleFilename, setSampleFilename] = useState<string>("");
  const [selectedSampleIdx, setSelectedSampleIdx] = useState<number | null>(null);
  const [selectedVersionId, setSelectedVersionId] = useState<string>("");

  const localDatasetsQuery = useQuery({
    queryKey: ["ml-local-datasets"],
    queryFn: () =>
      apiFetch<{ datasets: { filename: string; directory: string; size_bytes: number }[] }>(
        "/api/ml/local-datasets"
      ),
  });

  const modelsQuery = useQuery({
    queryKey: ["ml-models"],
    queryFn: () =>
      apiFetch<{ required_flow_features: string[]; models: ModelEvalItem[] }>("/api/ml/models"),
  });

  const localDatasets = localDatasetsQuery.data?.datasets || [];
  const activeSampleFile = sampleFilename || localDatasets[0]?.filename || "";

  const sampleFlowsQuery = useQuery({
    queryKey: ["ml-sample-flows", activeSampleFile],
    enabled: Boolean(activeSampleFile),
    queryFn: () =>
      apiFetch<{ filename: string; samples: SampleFlowRow[] }>(
        `/api/ml/sample-flows/${encodeURIComponent(activeSampleFile)}?limit=6`
      ),
  });

  const multiCicidsMut = useMutation({
    mutationFn: () =>
      apiFetch<{
        winning_version_id: string;
        winning_algorithm: string;
        dataset_summary: { raw_rows_read: number; duplicates_removed: number; selected_rows: number };
      }>("/api/ml/train-cicids2017", {
        method: "POST",
        body: JSON.stringify({
          algorithms: compareAlgos.length > 0 ? compareAlgos : ["RandomForestClassifier"],
          max_per_class: maxPerClass > 0 ? maxPerClass : null,
          random_state: 42,
        }),
      }),
    onSuccess: (res) => {
      setSelectedVersionId(res.winning_version_id || "");
      queryClient.invalidateQueries({ queryKey: ["ml-models"] });
      queryClient.invalidateQueries({ queryKey: ["health"] });
    },
  });

  const localTrainMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/ml/train-local", {
        method: "POST",
        body: JSON.stringify({
          filename: selectedLocalFile || (localDatasets[0]?.filename ?? ""),
          dataset_name: datasetName,
          dataset_source: datasetSource,
          label_column: labelCol,
          algorithm,
          max_rows: maxRows,
        }),
      }),
    onSuccess: () => {
      setSelectedVersionId("");
      queryClient.invalidateQueries({ queryKey: ["ml-models"] });
    },
  });

  const csvTrainMut = useMutation({
    mutationFn: async () => {
      if (!csvFile) throw new Error("Select a labelled CSV dataset first.");
      const form = new FormData();
      form.append("file", csvFile);
      form.append("dataset_name", datasetName);
      form.append("dataset_source", datasetSource);
      form.append("label_column", labelCol);
      form.append("algorithm", algorithm);
      form.append("max_rows", String(maxRows));
      return apiFetch("/api/ml/train-csv", { method: "POST", body: form });
    },
    onSuccess: () => {
      setCsvFile(null);
      setSelectedVersionId("");
      queryClient.invalidateQueries({ queryKey: ["ml-models"] });
    },
  });

  const predictFlowMut = useMutation({
    mutationFn: (row: SampleFlowRow) =>
      apiFetch<PredictFlowResult>("/api/ml/predict-flow", {
        method: "POST",
        body: JSON.stringify({ features: row.features }),
      }),
  });

  const toggleCompareAlgo = (algo: string) => {
    setCompareAlgos((prev) =>
      prev.includes(algo)
        ? prev.length > 1
          ? prev.filter((a) => a !== algo)
          : prev
        : [...prev, algo]
    );
  };

  const models = modelsQuery.data?.models || [];
  const activeModel =
    models.find((m) => m.version_id === selectedVersionId) ||
    models.find((m) => m.is_active) ||
    models[0];

  const evalData = activeModel?.evaluation;
  const extra = evalData?.extra_metrics || {};
  const prep = extra.preprocessing;
  const excludedList: { column: string; reason: string }[] = Array.isArray(extra.excluded_features)
    ? extra.excluded_features
    : extra.excluded_features && typeof extra.excluded_features === "object"
    ? Object.entries(extra.excluded_features).map(([column, reason]) => ({
        column,
        reason: String(reason),
      }))
    : [];
  const cmMax = evalData ? Math.max(1, ...evalData.confusion_matrix.matrix.flat()) : 1;

  const classDistData = activeModel
    ? Object.entries(activeModel.class_distribution || {}).map(([name, count]) => ({
        name,
        count,
      }))
    : [];

  return (
    <div className="space-y-4">
      {/* Top Row: Multi-File CIC-IDS2017 Comparison Trainer + Single CSV Upload/File */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="panel p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-semibold uppercase tracking-wide text-[#0F1E36]">
              CIC-IDS2017 Multi-File Training &amp; Model Selection
            </h2>
            <span className="font-mono text-[10px] px-2 py-0.5 bg-[#EBF2F8] text-[#0F1E36] border border-[#BFDBFE] rounded">
              {localDatasets.length} Local CSVs
            </span>
          </div>

          <p className="text-slate-600 leading-relaxed">
            Reads all CSV files in <span className="font-mono">MachineLearningCVE/</span> using chunked ingestion, removes duplicates and <span className="font-mono">NaN/Inf</span> values, performs stratified Train / Validation / Held-Out Test (60/20/20) splitting, and selects the winner strictly by Validation Macro F1.
          </p>

          <div className="space-y-2">
            <div className="font-medium text-slate-700">Models to Train &amp; Compare:</div>
            <div className="flex flex-wrap gap-2">
              {["RandomForestClassifier", "ExtraTreesClassifier", "GradientBoostingClassifier"].map(
                (algo) => {
                  const checked = compareAlgos.includes(algo);
                  return (
                    <label
                      key={algo}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border cursor-pointer font-mono text-[11px] ${
                        checked
                          ? "bg-[#EBF2F8] border-[#25578A] text-[#0F1E36]"
                          : "bg-white border-[#D8DEE6] text-slate-600"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCompareAlgo(algo)}
                      />
                      {algo}
                    </label>
                  );
                }
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-end gap-2.5">
            <div className="flex-1 min-w-[180px]">
              <label className="block font-medium text-slate-700 mb-1">
                Per-Class Stratified Cap
              </label>
              <select
                value={maxPerClass}
                onChange={(e) => setMaxPerClass(Number(e.target.value))}
                className="w-full border border-[#D8DEE6] rounded px-2 py-1.5 bg-white font-mono text-[11px]"
              >
                <option value={5000}>5,000 rows / class (fast)</option>
                <option value={12000}>12,000 rows / class (recommended)</option>
                <option value={25000}>25,000 rows / class (deep)</option>
                <option value={0}>All unique rows (no cap)</option>
              </select>
            </div>

            <button
              type="button"
              disabled={multiCicidsMut.isPending || localDatasets.length === 0}
              onClick={() => multiCicidsMut.mutate()}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 font-medium bg-[#0F1E36] text-white rounded hover:bg-[#172B4D] disabled:opacity-50"
            >
              {multiCicidsMut.isPending ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              {multiCicidsMut.isPending
                ? "Training CIC-IDS2017..."
                : "Train & Compare on All CIC-IDS2017 CSVs"}
            </button>
          </div>

          {multiCicidsMut.isSuccess && (
            <div className="p-2 bg-emerald-50 border border-emerald-200 rounded text-emerald-900 font-mono text-[11px]">
              Winner: {multiCicidsMut.data.winning_algorithm} ({multiCicidsMut.data.winning_version_id}) —{" "}
              {multiCicidsMut.data.dataset_summary.raw_rows_read.toLocaleString()} raw rows,{" "}
              {multiCicidsMut.data.dataset_summary.duplicates_removed.toLocaleString()} deduplicated.
            </div>
          )}

          {multiCicidsMut.isError && (
            <div className="p-2 bg-red-50 border border-red-200 rounded text-red-800">
              {(multiCicidsMut.error as Error).message}
            </div>
          )}
        </div>

        <div className="panel p-4 space-y-3 text-xs">
          <h2 className="font-semibold uppercase tracking-wide text-[#0F1E36]">
            Single CSV Training &amp; Schema Applicability Scope
          </h2>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="block font-medium text-slate-700 mb-1">Dataset Name</label>
              <input
                type="text"
                value={datasetName}
                onChange={(e) => setDatasetName(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2 py-1"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Label Column</label>
              <input
                type="text"
                value={labelCol}
                onChange={(e) => setLabelCol(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2 py-1"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Source Attribution</label>
              <input
                type="text"
                value={datasetSource}
                onChange={(e) => setDatasetSource(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2 py-1"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Algorithm</label>
              <select
                value={algorithm}
                onChange={(e) => setAlgorithm(e.target.value)}
                className="w-full border border-[#D8DEE6] rounded px-2 py-1 bg-white"
              >
                <option value="RandomForestClassifier">Random Forest</option>
                <option value="ExtraTreesClassifier">Extra Trees</option>
                <option value="GradientBoostingClassifier">Gradient Boosting</option>
              </select>
            </div>
          </div>

          {localDatasets.length > 0 && (
            <div className="p-2 bg-[#F8FAFC] border border-[#D8DEE6] rounded flex flex-wrap gap-2">
              <select
                value={selectedLocalFile || localDatasets[0].filename}
                onChange={(e) => setSelectedLocalFile(e.target.value)}
                className="flex-1 min-w-[180px] border border-[#D8DEE6] rounded px-2 py-1 bg-white font-mono text-[11px]"
              >
                {localDatasets.map((d) => (
                  <option key={d.filename} value={d.filename}>
                    {d.filename} ({(d.size_bytes / (1024 * 1024)).toFixed(1)} MB)
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={localTrainMut.isPending}
                onClick={() => localTrainMut.mutate()}
                className="px-2.5 py-1 font-medium border border-[#0F1E36] text-[#0F1E36] rounded hover:bg-[#EBF2F8] disabled:opacity-50"
              >
                {localTrainMut.isPending ? "Training..." : "Train Single File"}
              </button>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="file"
              accept=".csv"
              onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
              className="flex-1 min-w-[180px] border border-[#D8DEE6] rounded px-2 py-1 bg-white"
            />
            <select
              value={maxRows}
              onChange={(e) => setMaxRows(Number(e.target.value))}
              className="border border-[#D8DEE6] rounded px-2 py-1 bg-white font-mono text-[11px]"
            >
              <option value={25000}>25k cap</option>
              <option value={50000}>50k cap</option>
              <option value={0}>No cap</option>
            </select>
            <button
              type="button"
              disabled={!csvFile || csvTrainMut.isPending}
              onClick={() => csvTrainMut.mutate()}
              className="px-3 py-1 font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
            >
              {csvTrainMut.isPending ? "Training..." : "Upload & Train"}
            </button>
          </div>

          <div className="p-2 bg-slate-50 border border-[#E8EDF3] rounded text-[11px] text-slate-600 flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-[#25578A] shrink-0 mt-0.5" />
            <span>
              <strong>Schema Guard:</strong> Uses {(modelsQuery.data?.required_flow_features || []).length} numeric CIC-IDS2017 network-flow features. Incompatible Windows/Linux authentication or process events are explicitly marked inapplicable rather than forced through inference.
            </span>
          </div>

          {(localTrainMut.isError || csvTrainMut.isError) && (
            <div className="p-2 bg-red-50 border border-red-200 rounded text-red-800">
              {((localTrainMut.error || csvTrainMut.error) as Error)?.message}
            </div>
          )}
        </div>
      </div>

      {/* Model Comparison Strip */}
      {models.length > 0 && (
        <div className="panel overflow-x-auto">
          <div className="px-4 py-2.5 border-b border-[#D8DEE6] flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
              Trained Model Versions &amp; Validation/Test Comparison ({models.length})
            </h3>
            <span className="text-[11px] text-slate-500">Click any model row to inspect full evaluation</span>
          </div>
          <table className="w-full table-grid text-xs">
            <thead>
              <tr>
                <th>Version ID</th>
                <th>Algorithm</th>
                <th>Dataset</th>
                <th>Val Macro F1</th>
                <th>Test Macro F1</th>
                <th>Test Accuracy</th>
                <th>Macro FPR</th>
                <th>Train Time</th>
                <th>Infer Time</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m) => {
                const ev = m.evaluation;
                const ex = ev?.extra_metrics;
                const isSelected = activeModel?.version_id === m.version_id;
                return (
                  <tr
                    key={m.version_id}
                    onClick={() => setSelectedVersionId(m.version_id)}
                    className={`cursor-pointer ${
                      isSelected ? "bg-[#EBF2F8]" : "hover:bg-slate-50"
                    }`}
                  >
                    <td className="font-mono font-semibold text-[#0F1E36]">{m.version_id}</td>
                    <td className="font-medium">{m.algorithm}</td>
                    <td className="text-[11px]">{m.dataset_name} ({m.dataset_version})</td>
                    <td className="font-mono font-semibold text-[#25578A]">
                      {ex?.validation_metrics
                        ? `${(ex.validation_metrics.f1_macro * 100).toFixed(2)}%`
                        : "—"}
                    </td>
                    <td className="font-mono font-semibold">
                      {ev ? `${(ev.f1_macro * 100).toFixed(2)}%` : "—"}
                    </td>
                    <td className="font-mono">
                      {ev ? `${(ev.accuracy * 100).toFixed(2)}%` : "—"}
                    </td>
                    <td className="font-mono">
                      {ev ? `${(ev.false_positive_rate * 100).toFixed(3)}%` : "—"}
                    </td>
                    <td className="font-mono">
                      {ex?.training_time_seconds !== undefined ? `${ex.training_time_seconds}s` : "—"}
                    </td>
                    <td className="font-mono">
                      {ex?.inference_time_ms !== undefined ? `${ex.inference_time_ms}ms` : "—"}
                    </td>
                    <td>
                      <span
                        className={`px-1.5 py-0.5 text-[10px] font-mono rounded border ${
                          m.is_active
                            ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                            : "bg-slate-100 text-slate-600 border-slate-300"
                        }`}
                      >
                        {m.is_active ? "ACTIVE WINNER" : "ARCHIVED"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {!activeModel || !evalData ? (
        <EmptyState
          title="No Trained ML Model Evaluated Yet"
          description="Click 'Train & Compare on All CIC-IDS2017 CSVs' above to train Random Forest and Extra Trees on the real MachineLearningCVE dataset."
        />
      ) : (
        <div className="space-y-4">
          {/* Active Model Evaluation Summary */}
          <div className="panel p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-[#E8EDF3]">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-semibold px-2 py-0.5 bg-[#0F1E36] text-white rounded">
                  {activeModel.version_id}
                </span>
                <span className="text-sm font-semibold text-slate-900">{activeModel.algorithm}</span>
                <span
                  className={`px-2 py-0.5 text-[10px] font-mono rounded border ${
                    activeModel.is_active
                      ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                      : "bg-slate-100 text-slate-600 border-slate-300"
                  }`}
                >
                  {activeModel.is_active ? "ACTIVE DEPLOYED" : "ARCHIVED COMPARISON"}
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500">
                Trained: {formatLocalTime(activeModel.created_at)}
              </span>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5">
              {[
                { label: "Held-Out Macro F1", val: `${(evalData.f1_macro * 100).toFixed(2)}%`, accent: true },
                { label: "Macro Precision", val: `${(evalData.precision_macro * 100).toFixed(2)}%` },
                { label: "Macro Recall", val: `${(evalData.recall_macro * 100).toFixed(2)}%` },
                { label: "Macro FPR", val: `${(evalData.false_positive_rate * 100).toFixed(3)}%` },
                { label: "Held-Out Accuracy", val: `${(evalData.accuracy * 100).toFixed(2)}%` },
                {
                  label: "Train / Infer Time",
                  val: `${extra.training_time_seconds ?? "—"}s / ${extra.inference_time_ms ?? "—"}ms`,
                },
              ].map((m) => (
                <div key={m.label} className="p-2.5 bg-slate-50 border border-[#D8DEE6] rounded">
                  <div className="text-[10px] uppercase text-slate-500">{m.label}</div>
                  <div
                    className={`text-sm font-mono font-semibold mt-0.5 ${
                      m.accent ? "text-[#25578A]" : "text-[#0F1E36]"
                    }`}
                  >
                    {m.val}
                  </div>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px] bg-[#F8FAFC] border border-[#E8EDF3] rounded p-3">
              <div>
                <div className="font-semibold text-slate-600 uppercase">Dataset Provenance</div>
                <div className="mt-0.5 text-slate-800">
                  {activeModel.dataset_name} ({activeModel.dataset_version})
                </div>
                <div className="text-slate-500">{activeModel.dataset_source}</div>
              </div>
              <div>
                <div className="font-semibold text-slate-600 uppercase">Split &amp; Leakage Guard</div>
                <div className="mt-0.5 font-mono text-slate-800">
                  {prep
                    ? `Train=${(prep.train_samples ?? 0).toLocaleString()} | Val=${(
                        prep.val_samples ??
                        prep.validation_samples ??
                        0
                      ).toLocaleString()} | Test=${(prep.test_samples ?? 0).toLocaleString()} | Overlap=${
                        prep.train_test_overlap ?? 0
                      } | Deduped=${(prep.duplicates_removed ?? 0).toLocaleString()}`
                    : activeModel.split_strategy}
                </div>
              </div>
              <div>
                <div className="font-semibold text-slate-600 uppercase">Excluded Features &amp; Preprocessing</div>
                <div className="mt-0.5 font-mono text-slate-800">
                  {activeModel.feature_columns.length} features | {excludedList.length} excluded (
                  {excludedList.map((f) => f.column).join(", ") || "none"})
                </div>
              </div>
            </div>
          </div>

          {/* Live Network-Flow Classifier Tester */}
          <div className="panel p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Live Network-Flow Prediction (Real CIC-IDS2017 Samples)
                </h3>
                <div className="text-[11px] text-slate-500">
                  Select a real flow record from MachineLearningCVE and run live inference against {activeModel.version_id}.
                </div>
              </div>
              <select
                value={activeSampleFile}
                onChange={(e) => {
                  setSampleFilename(e.target.value);
                  setSelectedSampleIdx(null);
                  predictFlowMut.reset();
                }}
                className="border border-[#D8DEE6] rounded px-2 py-1 bg-white font-mono text-[11px]"
              >
                {localDatasets.map((d) => (
                  <option key={d.filename} value={d.filename}>
                    {d.filename}
                  </option>
                ))}
              </select>
            </div>

            {sampleFlowsQuery.isLoading ? (
              <div className="text-slate-500 flex items-center gap-2">
                <Loader2 className="w-3.5 h-3.5 animate-spin" /> Loading real flow rows...
              </div>
            ) : (sampleFlowsQuery.data?.samples.length || 0) > 0 ? (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                <div className="lg:col-span-6 overflow-x-auto border border-[#E8EDF3] rounded">
                  <table className="w-full table-grid">
                    <thead>
                      <tr>
                        <th>Row</th>
                        <th>Ground-Truth Label</th>
                        <th>Dst Port</th>
                        <th>Flow Dur</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sampleFlowsQuery.data!.samples.map((row) => (
                        <tr
                          key={row.row_index}
                          className={selectedSampleIdx === row.row_index ? "bg-[#EBF2F8]" : ""}
                        >
                          <td className="font-mono text-[11px]">#{row.row_index}</td>
                          <td className="font-mono text-[11px] font-semibold">{row.actual_label}</td>
                          <td className="font-mono text-[11px]">
                            {row.features.destination_port ?? row.features["Destination Port"] ?? "—"}
                          </td>
                          <td className="font-mono text-[11px]">
                            {row.features.flow_duration ?? row.features["Flow Duration"] ?? "—"}
                          </td>
                          <td>
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedSampleIdx(row.row_index);
                                predictFlowMut.mutate(row);
                              }}
                              className="px-2 py-0.5 font-mono text-[10px] bg-[#0F1E36] text-white rounded hover:bg-[#172B4D]"
                            >
                              Classify Flow
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="lg:col-span-6 p-3 bg-[#F8FAFC] border border-[#E8EDF3] rounded space-y-2">
                  {predictFlowMut.isPending ? (
                    <div className="text-slate-500 flex items-center gap-2">
                      <Loader2 className="w-3.5 h-3.5 animate-spin" /> Running trained classifier...
                    </div>
                  ) : predictFlowMut.data ? (
                    predictFlowMut.data.applicable ? (
                      <div className="space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="text-[10px] uppercase text-slate-500 block">
                              Predicted Category
                            </span>
                            <span className="font-mono text-sm font-semibold text-[#0F1E36]">
                              {predictFlowMut.data.predicted_label}
                            </span>
                          </div>
                          <span className="font-mono text-xs px-2 py-0.5 bg-white border border-[#D8DEE6] rounded">
                            Confidence:{" "}
                            {((predictFlowMut.data.confidence || 0) * 100).toFixed(2)}%
                          </span>
                        </div>

                        <div className="space-y-1">
                          <div className="text-[10px] uppercase font-semibold text-slate-500">
                            Top Class Probabilities
                          </div>
                          {(predictFlowMut.data.class_probabilities || []).map((cp) => (
                            <div key={cp.label} className="flex items-center gap-2 font-mono text-[10px]">
                              <span className="w-36 truncate">{cp.label}</span>
                              <div className="flex-1 h-2 bg-slate-200 rounded overflow-hidden">
                                <div
                                  className="h-full bg-[#25578A]"
                                  style={{ width: `${Math.round(cp.probability * 100)}%` }}
                                />
                              </div>
                              <span className="w-12 text-right">
                                {(cp.probability * 100).toFixed(1)}%
                              </span>
                            </div>
                          ))}
                        </div>

                        <div className="text-[10px] font-mono text-slate-600 pt-1 border-t border-[#E2E8F0]">
                          Top Contributing Features:{" "}
                          {(predictFlowMut.data.contributing_features || [])
                            .slice(0, 4)
                            .map((cf) => `${cf.feature}=${cf.value}`)
                            .join(" • ")}
                        </div>
                      </div>
                    ) : (
                      <div className="text-amber-900">{predictFlowMut.data.reason}</div>
                    )
                  ) : (
                    <div className="text-slate-500">
                      Click "Classify Flow" on any sample record on the left to inspect live model probability and top contributing features.
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="text-slate-500">No local CSV files detected in MachineLearningCVE/.</div>
            )}
          </div>

          {/* Visual Heatmap Confusion Matrix + Dataset Class Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="panel p-4 lg:col-span-7 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Visual Confusion Matrix (Held-Out Test Set, n={evalData.sample_count.toLocaleString()})
                </h3>
                <span className="text-[11px] text-slate-500">Rows: Actual | Cols: Predicted</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-xs">
                  <thead>
                    <tr>
                      <th className="p-1.5 text-left text-[10px] font-mono text-slate-500 border border-[#E2E8F0] bg-slate-50">
                        Actual \ Pred
                      </th>
                      {evalData.confusion_matrix.labels.map((lbl) => (
                        <th
                          key={lbl}
                          className="p-1.5 text-center font-mono text-[9px] text-slate-700 border border-[#E2E8F0] bg-slate-50 whitespace-nowrap"
                        >
                          {lbl}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {evalData.confusion_matrix.matrix.map((row, rIdx) => (
                      <tr key={rIdx}>
                        <td className="p-1.5 font-mono text-[10px] font-semibold text-slate-800 border border-[#E2E8F0] bg-slate-50 whitespace-nowrap">
                          {evalData.confusion_matrix.labels[rIdx]}
                        </td>
                        {row.map((cell, cIdx) => {
                          const intensity = cell / cmMax;
                          const isDiag = rIdx === cIdx;
                          const bg = isDiag
                            ? `rgba(37, 87, 138, ${0.12 + intensity * 0.72})`
                            : cell > 0
                            ? `rgba(185, 28, 28, ${0.08 + intensity * 0.45})`
                            : "#FFFFFF";
                          const textLight = isDiag && intensity > 0.55;
                          return (
                            <td
                              key={cIdx}
                              className="p-2 text-center font-mono text-[10px] font-semibold border border-[#E2E8F0]"
                              style={{ backgroundColor: bg, color: textLight ? "#FFFFFF" : "#0F1E36" }}
                            >
                              {cell}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="panel p-4 lg:col-span-5 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                Dataset Class Distribution
              </h3>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={classDistData} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 10 }} />
                    <YAxis dataKey="name" type="category" width={145} tick={{ fontSize: 9 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#172B4D" radius={[0, 2, 2, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* ROC Curves & Precision-Recall Curves */}
          {extra.roc_curves?.length || extra.pr_curves?.length ? (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="panel p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  ROC Curve (One-vs-Rest per Class)
                </h3>
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                      <XAxis
                        dataKey="fpr"
                        type="number"
                        domain={[0, 1]}
                        tick={{ fontSize: 10 }}
                        label={{ value: "False Positive Rate", position: "insideBottom", offset: -2, fontSize: 10 }}
                      />
                      <YAxis
                        dataKey="tpr"
                        type="number"
                        domain={[0, 1]}
                        tick={{ fontSize: 10 }}
                        label={{ value: "True Positive Rate", angle: -90, position: "insideLeft", fontSize: 10 }}
                      />
                      <Tooltip />
                      <Legend wrapperStyle={{ fontSize: 10 }} />
                      {(extra.roc_curves || []).map((rc, idx) => (
                        <Line
                          key={rc.class_name}
                          data={rc.points}
                          type="monotone"
                          dataKey="tpr"
                          name={`${rc.class_name} (AUC=${rc.auc})`}
                          stroke={CURVE_COLORS[idx % CURVE_COLORS.length]}
                          strokeWidth={2}
                          dot={false}
                        />
                      ))}
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="panel p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                  Precision-Recall Curve
                </h3>
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                      <XAxis
                        dataKey="recall"
                        type="number"
                        domain={[0, 1]}
                        tick={{ fontSize: 10 }}
                        label={{ value: "Recall", position: "insideBottom", offset: -2, fontSize: 10 }}
                      />
                      <YAxis
                        dataKey="precision"
                        type="number"
                        domain={[0, 1]}
                        tick={{ fontSize: 10 }}
                        label={{ value: "Precision", angle: -90, position: "insideLeft", fontSize: 10 }}
                      />
                      <Tooltip />
                      <Legend wrapperStyle={{ fontSize: 10 }} />
                      {(extra.pr_curves || []).map((pc, idx) => (
                        <Line
                          key={pc.class_name}
                          data={pc.points}
                          type="monotone"
                          dataKey="precision"
                          name={`${pc.class_name} (AP=${pc.average_precision})`}
                          stroke={CURVE_COLORS[idx % CURVE_COLORS.length]}
                          strokeWidth={2}
                          dot={false}
                        />
                      ))}
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          ) : null}

          {/* Per-Class Metrics & Feature Importance */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="panel p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                Per-Class Precision, Recall &amp; F1-Score
              </h3>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={evalData.per_class_metrics}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="class_name" tick={{ fontSize: 8 }} />
                    <YAxis domain={[0, 1]} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="precision" fill="#0F1E36" name="Precision" />
                    <Bar dataKey="recall" fill="#25578A" name="Recall" />
                    <Bar dataKey="f1_score" fill="#64748B" name="F1-Score" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
                Model Feature Importance (Top Features)
              </h3>
              {extra.feature_importance && extra.feature_importance.length > 0 ? (
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={extra.feature_importance} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                      <XAxis type="number" tick={{ fontSize: 10 }} />
                      <YAxis dataKey="feature" type="category" width={155} tick={{ fontSize: 9 }} />
                      <Tooltip />
                      <Bar dataKey="importance" fill="#25578A" radius={[0, 2, 2, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="p-6 text-xs text-slate-500">Feature importance not exposed by this estimator.</div>
              )}
            </div>
          </div>

          {/* Classification Report Table */}
          <div className="panel overflow-x-auto">
            <div className="px-4 py-2.5 border-b border-[#D8DEE6]">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                Per-Class Classification Report (Held-Out Test Set)
              </h3>
            </div>
            <table className="w-full table-grid">
              <thead>
                <tr>
                  <th>Class Label</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1-Score</th>
                  <th>False Positive Rate</th>
                  <th>Support (Test Samples)</th>
                </tr>
              </thead>
              <tbody>
                {evalData.per_class_metrics.map((row) => (
                  <tr key={row.class_name}>
                    <td className="font-mono text-xs font-semibold">{row.class_name}</td>
                    <td className="font-mono text-xs">{(row.precision * 100).toFixed(2)}%</td>
                    <td className="font-mono text-xs">{(row.recall * 100).toFixed(2)}%</td>
                    <td className="font-mono text-xs font-semibold">{(row.f1_score * 100).toFixed(2)}%</td>
                    <td className="font-mono text-xs">{(row.false_positive_rate * 100).toFixed(3)}%</td>
                    <td className="font-mono text-xs">{row.support}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
