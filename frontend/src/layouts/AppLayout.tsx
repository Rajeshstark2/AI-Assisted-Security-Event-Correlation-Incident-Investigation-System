import React from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight } from "lucide-react";
import { apiFetch, HealthResponse } from "../services/api";
import {
  AssistantIcon,
  CorrelationIcon,
  DetectionIcon,
  EndpointIcon,
  EventSourceIcon,
  IncidentIcon,
  MitreIcon,
  ModelIcon,
  ReportIcon,
  ServerIcon,
  SettingsIcon,
} from "../components/icons/SecurityIcons";

const NAV_GROUPS = [
  {
    group: "OPERATIONS",
    items: [
      { to: "/", label: "Overview", icon: ServerIcon, end: true, subtitle: "Security operations telemetry & posture" },
      { to: "/events", label: "Event Explorer", icon: EndpointIcon, subtitle: "Normalized common-schema security events" },
      { to: "/sources", label: "Data Sources", icon: EventSourceIcon, subtitle: "File ingestion, validation & synthetic lab control" },
    ],
  },
  {
    group: "SECURITY ANALYSIS",
    items: [
      { to: "/detections", label: "Detections", icon: DetectionIcon, subtitle: "Rule triggers, distributions & matched evidence" },
      { to: "/correlations", label: "Correlation & Incidents", icon: CorrelationIcon, subtitle: "Multi-factor clustering, graph & incident cases" },
    ],
  },
  {
    group: "INVESTIGATION",
    items: [
      { to: "/investigation", label: "Investigation Workspace", icon: IncidentIcon, subtitle: "Unified case details, timeline, graph & notes" },
      { to: "/threat-intel", label: "MITRE ATT&CK & IOCs", icon: MitreIcon, subtitle: "Enterprise ATT&CK matrix & IOC intelligence" },
    ],
  },
  {
    group: "AI & MODEL EVALUATION",
    items: [
      { to: "/assistant", label: "AI Investigation", icon: AssistantIcon, subtitle: "Evidence-grounded threat analysis & ML correlation" },
      { to: "/ml-evaluation", label: "ML Evaluation", icon: ModelIcon, subtitle: "Supervised flow model metrics & confusion matrix" },
    ],
  },
  {
    group: "OUTPUT",
    items: [
      { to: "/reports", label: "Reports", icon: ReportIcon, subtitle: "Structured PDF & JSON investigation exports" },
    ],
  },
  {
    group: "SYSTEM",
    items: [
      { to: "/settings", label: "Settings", icon: SettingsIcon, subtitle: "Detection thresholds & correlation parameters" },
    ],
  },
];

export const AppLayout: React.FC = () => {
  const location = useLocation();
  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: () => apiFetch<HealthResponse>("/api/health"),
    refetchInterval: 30000,
    retry: 1,
  });

  const dbConnected = healthQuery.data?.database.connected;
  const aiStatus = healthQuery.data?.ai_model.status;

  let activeGroup = "OPERATIONS";
  let activePage = NAV_GROUPS[0].items[0];
  for (const grp of NAV_GROUPS) {
    for (const item of grp.items) {
      if (item.end ? location.pathname === item.to : location.pathname.startsWith(item.to)) {
        activeGroup = grp.group;
        activePage = item;
      }
    }
  }

  return (
    <div className="min-h-screen flex bg-[#F7F8FA] text-[#1E293B]">
      <aside className="w-60 shrink-0 bg-[#0F1E36] text-slate-200 flex flex-col border-r border-slate-800">
        <div className="px-4 py-3.5 border-b border-slate-800">
          <div className="text-white font-semibold text-[13px] tracking-tight leading-snug">
            Security Event Correlation &amp; Investigation
          </div>
          <p className="mt-1 text-[11px] text-slate-400 leading-snug">
            AI-Assisted Incident Research System
          </p>
        </div>

        <nav className="flex-1 py-2 overflow-y-auto space-y-3" aria-label="Primary Navigation">
          {NAV_GROUPS.map((section) => (
            <div key={section.group}>
              <div className="px-4 py-1 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                {section.group}
              </div>
              {section.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 px-4 py-1.5 text-[13px] transition-colors border-l-2 ${
                        isActive
                          ? "bg-[#172B4D] text-white border-[#60A5FA] font-medium"
                          : "text-slate-300 border-transparent hover:bg-[#172B4D]/60 hover:text-white"
                      }`
                    }
                  >
                    <Icon className="w-4 h-4 shrink-0 opacity-85" />
                    <span className="truncate">{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="px-4 py-3 border-t border-slate-800 text-[11px] space-y-1.5 bg-[#0B1628]">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Database</span>
            <span
              className={`font-mono ${
                healthQuery.isError
                  ? "text-red-300"
                  : dbConnected
                  ? "text-emerald-300"
                  : "text-amber-300"
              }`}
            >
              {healthQuery.isError
                ? "offline"
                : dbConnected
                ? healthQuery.data?.database.dialect
                : "checking"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-400">AI Model</span>
            <span
              className={`font-mono ${
                aiStatus === "local_ready" || aiStatus === "ready" || aiStatus === "cached_local"
                  ? "text-emerald-300"
                  : "text-amber-300"
              }`}
            >
              {healthQuery.isError ? "unknown" : aiStatus || "checking"}
            </span>
          </div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-12 bg-white border-b border-[#D8DEE6] px-6 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-1.5 text-xs">
            <span className="font-semibold tracking-wider text-slate-400 uppercase">{activeGroup}</span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
            <span className="font-semibold text-[#0F1E36]">{activePage.label}</span>
            <span className="hidden md:inline text-slate-400 mx-1.5">•</span>
            <span className="hidden md:inline text-slate-500">{activePage.subtitle}</span>
          </div>

          <div className="flex items-center gap-4 text-xs text-slate-500">
            <span>
              TZ:{" "}
              <span className="font-mono text-slate-700">
                {Intl.DateTimeFormat().resolvedOptions().timeZone}
              </span>
            </span>
          </div>
        </header>

        <main className="flex-1 p-5 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
