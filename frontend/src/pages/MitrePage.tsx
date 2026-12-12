import React, { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { apiFetch } from "../services/api";
import { SeverityBadge } from "../components/common/Badges";

interface MitreTech {
  technique_id: string;
  name: string;
  tactic: string;
  primary_tactic: string;
  is_subtechnique: boolean;
  description: string;
  url: string;
  data_source: string;
  mapped_rules: { rule_id: string; name: string; category: string; enabled: boolean }[];
  detection_count: number;
  severity_distribution: Record<string, number>;
  associated_incidents: { incident_id: string; title: string; severity: string; status: string }[];
  mapping_explanation: string;
  detections: {
    detection_id: string;
    rule_id: string;
    detection_name: string;
    severity: string;
    evidence_event_ids: string[];
    mapping_note: string;
  }[];
  supporting_evidence_ids: string[];
}

interface MitreOverviewResponse {
  knowledge_base: {
    name: string;
    version: string;
    source_url: string;
    rule_backed_techniques: number;
    detected_techniques: number;
  };
  tactics_order: string[];
  matrix: { tactic: string; techniques: MitreTech[] }[];
  techniques: MitreTech[];
}

export const MitrePage: React.FC = () => {
  const mitreQuery = useQuery({
    queryKey: ["mitre"],
    queryFn: () => apiFetch<MitreOverviewResponse>("/api/mitre"),
  });

  const [selectedTechId, setSelectedTechId] = useState<string | null>(null);
  const data = mitreQuery.data;

  useEffect(() => {
    if (!selectedTechId && data?.techniques?.length) {
      const detected = data.techniques.find((t) => t.detection_count > 0);
      setSelectedTechId((detected || data.techniques[0]).technique_id);
    }
  }, [data, selectedTechId]);

  if (mitreQuery.isLoading) {
    return <div className="panel p-6 text-xs text-slate-600">Loading MITRE ATT&amp;CK Enterprise Matrix...</div>;
  }
  if (mitreQuery.isError || !data) {
    return (
      <div className="panel p-6 bg-red-50 border-red-300 text-xs text-red-800">
        Failed to load MITRE ATT&amp;CK data.
      </div>
    );
  }

  const selectedTech = data.techniques.find((t) => t.technique_id === selectedTechId) || null;

  return (
    <div className="space-y-4">
      {/* Knowledge Base Header Strip */}
      <div className="panel px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-semibold text-[#0F1E36]">
            {data.knowledge_base.name} ({data.knowledge_base.version})
          </span>
          <a
            href={data.knowledge_base.source_url}
            target="_blank"
            rel="noreferrer"
            className="text-[#25578A] hover:underline font-mono text-[11px]"
          >
            {data.knowledge_base.source_url}
          </a>
        </div>
        <div className="flex items-center gap-4 font-mono text-[11px]">
          <span>
            Rule-Backed: <strong className="text-[#0F1E36]">{data.knowledge_base.rule_backed_techniques}</strong>
          </span>
          <span>
            Active Detections:{" "}
            <strong className="text-[#B91C1C]">{data.knowledge_base.detected_techniques}</strong> technique(s)
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Interactive Enterprise Matrix Grid */}
        <div className="panel p-4 xl:col-span-8 overflow-x-auto">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-[#0F1E36]">
              Enterprise ATT&amp;CK Matrix (Tactic -&gt; Technique -&gt; Evidence)
            </h2>
            <div className="flex items-center gap-3 text-[11px] text-slate-600">
              <span className="flex items-center gap-1">
                <span className="w-2.5 h-2.5 bg-red-100 border border-red-400 rounded-sm inline-block" /> Detected
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2.5 h-2.5 bg-[#EBF2F8] border border-[#25578A] rounded-sm inline-block" /> Rule-Backed
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2.5 h-2.5 bg-slate-50 border border-slate-300 rounded-sm inline-block" /> Catalog Only
              </span>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-7 gap-2 min-w-[740px]">
            {data.matrix.map((col) => {
              const colHits = col.techniques.reduce((acc, t) => acc + t.detection_count, 0);
              return (
                <div key={col.tactic} className="border border-[#D8DEE6] rounded bg-[#F8FAFC] flex flex-col">
                  <div className="px-2 py-2 bg-[#0F1E36] text-white rounded-t text-[11px] font-semibold leading-tight">
                    <div>{col.tactic}</div>
                    <div className="text-[10px] font-mono text-slate-300 mt-0.5">
                      {col.techniques.length} tech • {colHits} hit(s)
                    </div>
                  </div>
                  <div className="p-1.5 space-y-1.5 flex-1">
                    {col.techniques.map((t) => {
                      const isDetected = t.detection_count > 0;
                      const isRuleBacked = t.mapped_rules.length > 0;
                      const isSelected = selectedTechId === t.technique_id;
                      return (
                        <button
                          key={t.technique_id}
                          type="button"
                          onClick={() => setSelectedTechId(t.technique_id)}
                          className={`w-full text-left p-2 rounded border transition-colors ${
                            t.is_subtechnique ? "ml-1.5 w-[calc(100%-6px)]" : ""
                          } ${
                            isDetected
                              ? "bg-red-50 border-red-400 text-red-950"
                              : isRuleBacked
                              ? "bg-[#EBF2F8] border-[#93C5FD] text-[#0F1E36]"
                              : "bg-white border-[#D8DEE6] text-slate-700"
                          } ${isSelected ? "ring-2 ring-[#0F1E36]" : ""}`}
                        >
                          <div className="flex items-center justify-between gap-1 font-mono text-[10px]">
                            <span className="font-semibold">{t.technique_id}</span>
                            {isDetected && (
                              <span className="px-1 py-0 bg-red-700 text-white rounded text-[9px]">
                                {t.detection_count}
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] font-medium leading-snug mt-0.5">{t.name}</div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Technique Detail Drill-Down Panel */}
        <div className="panel p-4 xl:col-span-4 space-y-3">
          {!selectedTech ? (
            <div className="text-xs text-slate-500">Click a technique cell in the matrix to inspect details.</div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-[#E8EDF3]">
                <div>
                  <span className="font-mono text-xs font-semibold px-2 py-0.5 bg-[#0F1E36] text-white rounded">
                    {selectedTech.technique_id}
                  </span>
                  <h3 className="mt-1.5 text-sm font-semibold text-slate-900">{selectedTech.name}</h3>
                  <div className="text-[11px] text-slate-500">Tactic: {selectedTech.tactic}</div>
                </div>
                <a
                  href={selectedTech.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-xs text-[#25578A] hover:underline shrink-0"
                >
                  ATT&amp;CK Spec
                </a>
              </div>

              <p className="text-xs text-slate-700 leading-relaxed">{selectedTech.description}</p>

              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="p-2 bg-slate-50 border border-[#D8DEE6] rounded">
                  <div className="text-[10px] uppercase text-slate-500">Detection Count</div>
                  <div className="font-mono text-base font-semibold text-[#0F1E36]">
                    {selectedTech.detection_count}
                  </div>
                </div>
                <div className="p-2 bg-slate-50 border border-[#D8DEE6] rounded">
                  <div className="text-[10px] uppercase text-slate-500">Severity Breakdown</div>
                  <div className="font-mono text-[11px] mt-0.5">
                    {Object.entries(selectedTech.severity_distribution)
                      .map(([k, v]) => `${k}:${v}`)
                      .join(" ") || "None"}
                  </div>
                </div>
              </div>

              <div className="text-xs space-y-1">
                <div className="text-[11px] font-semibold uppercase text-slate-500">Mapping Explanation</div>
                <p className="p-2 bg-slate-50 border border-[#E8EDF3] rounded text-slate-700">
                  {selectedTech.mapping_explanation} Candidate mapping only — requires analyst verification.
                </p>
              </div>

              <div className="text-xs space-y-1">
                <div className="text-[11px] font-semibold uppercase text-slate-500">
                  Responsible Detection Rules ({selectedTech.mapped_rules.length})
                </div>
                {selectedTech.mapped_rules.length === 0 ? (
                  <div className="text-slate-500">No active rule mapped to this reference technique.</div>
                ) : (
                  selectedTech.mapped_rules.map((r) => (
                    <div key={r.rule_id} className="p-2 border border-[#E8EDF3] rounded font-mono text-[11px]">
                      <span className="font-semibold text-[#0F1E36]">{r.rule_id}</span> — {r.name}
                    </div>
                  ))
                )}
              </div>

              <div className="text-xs space-y-1">
                <div className="text-[11px] font-semibold uppercase text-slate-500">
                  Associated Incidents ({selectedTech.associated_incidents.length})
                </div>
                {selectedTech.associated_incidents.length === 0 ? (
                  <div className="text-slate-500">No linked incidents.</div>
                ) : (
                  <div className="space-y-1">
                    {selectedTech.associated_incidents.map((inc) => (
                      <Link
                        key={inc.incident_id}
                        to={`/incidents?id=${inc.incident_id}`}
                        className="flex items-center justify-between p-2 border border-[#D8DEE6] rounded hover:bg-slate-50"
                      >
                        <span className="font-mono font-semibold text-[#25578A]">{inc.incident_id}</span>
                        <SeverityBadge severity={inc.severity} />
                      </Link>
                    ))}
                  </div>
                )}
              </div>

              <div className="text-xs space-y-1">
                <div className="text-[11px] font-semibold uppercase text-slate-500">
                  Supporting Evidence Events ({selectedTech.supporting_evidence_ids.length})
                </div>
                {selectedTech.supporting_evidence_ids.length === 0 ? (
                  <div className="text-slate-500">No evidence events recorded.</div>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {selectedTech.supporting_evidence_ids.map((eid) => (
                      <Link
                        key={eid}
                        to={`/events?search=${eid}`}
                        className="font-mono text-[10px] px-1.5 py-0.5 bg-slate-100 border border-[#D8DEE6] rounded hover:bg-[#EBF2F8]"
                      >
                        {eid}
                      </Link>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
