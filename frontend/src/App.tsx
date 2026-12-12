import React from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AppLayout } from "./layouts/AppLayout";
import { OverviewPage } from "./pages/OverviewPage";
import { EventExplorerPage } from "./pages/EventExplorerPage";
import { DataSourcesPage } from "./pages/DataSourcesPage";
import { DetectionsPage } from "./pages/DetectionsPage";
import { CorrelationsPage } from "./pages/CorrelationsPage";
import { InvestigationWorkspacePage } from "./pages/InvestigationWorkspacePage";
import { ThreatIntelPage } from "./pages/ThreatIntelPage";
import { MlEvaluationPage } from "./pages/MlEvaluationPage";
import { AssistantPage } from "./pages/AssistantPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SettingsPage } from "./pages/SettingsPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

export const App: React.FC = () => {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route element={<AppLayout />}>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/events" element={<EventExplorerPage />} />
            <Route path="/sources" element={<DataSourcesPage />} />
            <Route path="/detections" element={<DetectionsPage />} />
            <Route path="/correlations" element={<CorrelationsPage />} />
            <Route path="/investigation" element={<InvestigationWorkspacePage />} />
            <Route path="/incidents" element={<InvestigationWorkspacePage defaultTab="overview" />} />
            <Route path="/timeline" element={<InvestigationWorkspacePage defaultTab="timeline" />} />
            <Route path="/threat-intel" element={<ThreatIntelPage />} />
            <Route path="/mitre" element={<ThreatIntelPage defaultTab="mitre" />} />
            <Route path="/iocs" element={<ThreatIntelPage defaultTab="iocs" />} />
            <Route path="/ml-evaluation" element={<MlEvaluationPage />} />
            <Route path="/assistant" element={<AssistantPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
};

export default App;
