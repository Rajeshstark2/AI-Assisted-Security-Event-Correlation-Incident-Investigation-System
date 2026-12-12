import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

interface SettingsPayload {
  detection: {
    brute_force_threshold: number;
    brute_force_window_seconds: number;
    prior_failures_threshold: number;
  };
  correlation: {
    window_seconds: number;
    min_score_for_incident: number;
  };
}

export const SettingsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const settingsQuery = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<SettingsPayload>("/api/settings"),
  });

  const [bfThreshold, setBfThreshold] = useState(5);
  const [bfWindow, setBfWindow] = useState(300);
  const [priorFailures, setPriorFailures] = useState(3);
  const [corrWindow, setCorrWindow] = useState(1800);
  const [minScore, setMinScore] = useState(0.45);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    if (settingsQuery.data) {
      setBfThreshold(settingsQuery.data.detection.brute_force_threshold);
      setBfWindow(settingsQuery.data.detection.brute_force_window_seconds);
      setPriorFailures(settingsQuery.data.detection.prior_failures_threshold);
      setCorrWindow(settingsQuery.data.correlation.window_seconds);
      setMinScore(settingsQuery.data.correlation.min_score_for_incident);
    }
  }, [settingsQuery.data]);

  const saveMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          brute_force_threshold: bfThreshold,
          brute_force_window_seconds: bfWindow,
          prior_failures_threshold: priorFailures,
          correlation_window_seconds: corrWindow,
          min_score_for_incident: minScore,
        }),
      }),
    onSuccess: () => {
      setSavedNotice(true);
      queryClient.invalidateQueries();
      setTimeout(() => setSavedNotice(false), 3000);
    },
  });

  return (
    <div className="space-y-5 max-w-3xl">
      <div className="panel p-5 space-y-5 text-xs">
        <div>
          <h2 className="font-semibold uppercase tracking-wide text-[#0F1E36] mb-3">
            Detection &amp; Correlation Parameters
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-slate-700 mb-1">Brute-Force Failure Threshold</label>
              <input
                type="number"
                value={bfThreshold}
                onChange={(e) => setBfThreshold(Number(e.target.value))}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Brute-Force Window (seconds)</label>
              <input
                type="number"
                value={bfWindow}
                onChange={(e) => setBfWindow(Number(e.target.value))}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Prior Failures Before Success Threshold</label>
              <input
                type="number"
                value={priorFailures}
                onChange={(e) => setPriorFailures(Number(e.target.value))}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Correlation Window (seconds)</label>
              <input
                type="number"
                value={corrWindow}
                onChange={(e) => setCorrWindow(Number(e.target.value))}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Minimum Correlation Score for Incident</label>
              <input
                type="number"
                step="0.05"
                min="0.1"
                max="1.0"
                value={minScore}
                onChange={(e) => setMinScore(Number(e.target.value))}
                className="w-full border border-[#D8DEE6] rounded px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3 pt-3 border-t border-[#E8EDF3]">
          <button
            type="button"
            disabled={saveMut.isPending}
            onClick={() => saveMut.mutate()}
            className="px-4 py-1.5 font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771] disabled:opacity-50"
          >
            {saveMut.isPending ? "Saving..." : "Save Configuration"}
          </button>
          {savedNotice && <span className="text-emerald-700 font-medium">Configuration saved.</span>}
        </div>
      </div>
    </div>
  );
};
