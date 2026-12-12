import React, { useState } from "react";
import { MitrePage } from "./MitrePage";
import { IocExplorerPage } from "./IocExplorerPage";

interface Props {
  defaultTab?: "mitre" | "iocs";
}

export const ThreatIntelPage: React.FC<Props> = ({ defaultTab = "mitre" }) => {
  const [tab, setTab] = useState<"mitre" | "iocs">(defaultTab);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between border-b border-[#D8DEE6] bg-white px-4 rounded-t">
        <div className="flex text-xs">
          <button
            type="button"
            onClick={() => setTab("mitre")}
            className={`px-4 py-2.5 font-medium border-b-2 transition-colors ${
              tab === "mitre"
                ? "border-[#25578A] text-[#0F1E36]"
                : "border-transparent text-slate-600 hover:text-slate-900"
            }`}
          >
            MITRE ATT&amp;CK Enterprise Matrix
          </button>
          <button
            type="button"
            onClick={() => setTab("iocs")}
            className={`px-4 py-2.5 font-medium border-b-2 transition-colors ${
              tab === "iocs"
                ? "border-[#25578A] text-[#0F1E36]"
                : "border-transparent text-slate-600 hover:text-slate-900"
            }`}
          >
            IOC Intelligence &amp; Relationships
          </button>
        </div>
      </div>

      {tab === "mitre" ? <MitrePage /> : <IocExplorerPage />}
    </div>
  );
};
