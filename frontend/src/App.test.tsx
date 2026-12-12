import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";

const mockOverviewEmpty = {
  kpis: {
    total_ingested_events: 0,
    events_processed: 0,
    active_detections: 0,
    total_correlations: 0,
    total_incidents: 0,
    open_incidents: 0,
    critical_high_incidents: 0,
    extracted_iocs: 0,
    data_sources: 0,
  },
  interval_used: "minute",
  provenance_summary: { counts: {}, contains_demonstration_data: false, demonstration_only: false },
  charts: {
    event_volume: [],
    source_distribution: [],
    category_distribution: [],
    detections_by_category: [],
    detections_by_severity: [],
    incidents_by_status: [],
    incidents_by_severity: [],
    incident_trends: [],
  },
  top_detected_threats: [],
  data_source_health: [],
  geoip: {
    geoip_configured: false,
    geoip_source: "none_configured",
    status_message: "No security events ingested yet; geographic distribution is empty.",
    ip_summary: {
      total_unique_source_ips: 0,
      private_or_local: 0,
      documentation_test_net: 0,
      public_routable: 0,
      unresolved_public: 0,
      resolved_locations: 0,
    },
    locations: [],
  },
  recent_incidents: [],
  recent_detections: [],
  latest_imports: [],
  model_status: { available: false, version_id: null, algorithm: null, dataset_name: null, f1_macro: null },
  local_ai: { enabled: true, status: "local_ready", model: "local-analytical-ml-engine" },
};

const mockIncidents = {
  total: 1,
  valid_statuses: ["New", "Under Investigation", "Escalated", "Resolved", "False Positive"],
  incidents: [
    {
      incident_id: "INC-0001",
      title: "Correlated authentication / process activity on app-srv-01",
      description: "Test incident description",
      severity: "critical",
      status: "New",
      first_observed: "2026-12-10T09:15:00Z",
      last_observed: "2026-12-10T09:20:00Z",
      affected_users: ["deploy"],
      affected_hosts: ["app-srv-01"],
      source_ips: ["198.51.100.77"],
      destination_ips: ["203.0.113.45"],
      mitre_techniques: ["T1110", "T1078"],
      event_count: 10,
      note_count: 0,
      provenance: "synthetic_lab",
    },
  ],
};

const mockIncidentDetail = {
  incident: {
    ...mockIncidents.incidents[0],
    correlation_id: "corr-123",
    correlation_explanation: "Shared user deploy and host app-srv-01 within 300s",
    recommended_actions: ["Verify SSH origin"],
    created_at: "2026-12-10T09:21:00Z",
    updated_at: "2026-12-10T09:21:00Z",
  },
  valid_statuses: ["New", "Under Investigation", "Escalated", "Resolved", "False Positive"],
  timeline: [],
  detections: [
    {
      detection_id: "det-01",
      rule_id: "RULE-AUTH-001",
      detection_name: "Repeated Failed Authentication Attempts",
      category: "authentication",
      severity: "high",
      confidence: 0.9,
      explanation: "Observed 6 failed attempts",
    },
  ],
  iocs: [],
  mitre_mappings: [],
  notes: [],
  audit_history: [
    {
      id: 1,
      actor: "correlation_engine",
      action: "incident_created",
      previous_value: null,
      new_value: "New",
      detail: "Auto-grouped",
      created_at: "2026-12-10T09:21:00Z",
    },
  ],
};

const mockMitre = {
  knowledge_base: {
    name: "MITRE ATT&CK Enterprise",
    version: "v16 Reference Subset",
    source_url: "https://attack.mitre.org/",
    rule_backed_techniques: 1,
    detected_techniques: 1,
  },
  tactics_order: ["Credential Access"],
  matrix: [
    {
      tactic: "Credential Access",
      techniques: [
        {
          technique_id: "T1110",
          name: "Brute Force",
          tactic: "Credential Access",
          primary_tactic: "Credential Access",
          is_subtechnique: false,
          description: "Adversaries may use brute force techniques.",
          url: "https://attack.mitre.org/techniques/T1110/",
          data_source: "MITRE ATT&CK Enterprise v16 Reference",
          mapped_rules: [{ rule_id: "RULE-AUTH-001", name: "Repeated Failed Auth", category: "authentication", enabled: true }],
          detection_count: 1,
          severity_distribution: { high: 1 },
          associated_incidents: [{ incident_id: "INC-0001", title: "Test", severity: "critical", status: "New" }],
          mapping_explanation: "Backed by rule RULE-AUTH-001.",
          detections: [],
          supporting_evidence_ids: ["evt-001"],
        },
      ],
    },
  ],
  techniques: [
    {
      technique_id: "T1110",
      name: "Brute Force",
      tactic: "Credential Access",
      primary_tactic: "Credential Access",
      is_subtechnique: false,
      description: "Adversaries may use brute force techniques.",
      url: "https://attack.mitre.org/techniques/T1110/",
      data_source: "MITRE ATT&CK Enterprise v16 Reference",
      mapped_rules: [{ rule_id: "RULE-AUTH-001", name: "Repeated Failed Auth", category: "authentication", enabled: true }],
      detection_count: 1,
      severity_distribution: { high: 1 },
      associated_incidents: [{ incident_id: "INC-0001", title: "Test", severity: "critical", status: "New" }],
      mapping_explanation: "Backed by rule RULE-AUTH-001.",
      detections: [],
      supporting_evidence_ids: ["evt-001"],
    },
  ],
};

const mockAiReport = {
  incident_id: "INC-0001",
  investigations: [
    {
      session_id: "inv-local-1",
      provider: "local_python_analytical_engine",
      model_name: "local-analytical-ml-engine",
      created_at: "2026-12-10T09:22:00Z",
      report: {
        report_type: "local_evidence_investigation",
        incident: {
          incident_id: "INC-0001",
          title: "Correlated authentication / process activity on app-srv-01",
          severity: "critical",
          status: "New",
          provenance: "synthetic_lab",
          first_observed_utc: "2026-12-10T09:15:00Z",
          last_observed_utc: "2026-12-10T09:20:00Z",
          affected_users: ["deploy"],
          affected_hosts: ["app-srv-01"],
          source_ips: ["198.51.100.77"],
          destination_ips: ["203.0.113.45"],
          correlation_explanation: "Shared user and host",
          correlation_score: 0.92,
        },
        executive_summary: "External brute force preceded valid login and suspicious execution.",
        threat_classification: {
          primary_classification: "Credential Brute Force & Suspicious Execution",
          detection_categories: ["authentication"],
          rule_ids: ["RULE-AUTH-001"],
          ml_flow_classifications: [],
          ml_applicability_note: "No compatible network-flow events; host/authentication events evaluated via deterministic rules.",
        },
        severity_reasoning: "Critical severity due to brute-force followed by valid authentication.",
        attack_sequence: [
          {
            event_id: "evt-001",
            timestamp: "2026-12-10T09:15:00Z",
            category: "authentication",
            action: "ssh_login_failed",
            outcome: "failure",
            severity: "medium",
            hostname: "app-srv-01",
            username: "deploy",
            source_ip: "198.51.100.77",
            description: "Failed SSH",
            detections: [{ rule_id: "RULE-AUTH-001", detection_name: "Brute Force" }],
          },
        ],
        confirmed_observations: [
          { label: "Detection RULE-AUTH-001", detail: "Observed repeated SSH failures.", event_ids: ["evt-001"] },
        ],
        suspicious_activity_analysis: "Credential reuse followed repeated SSH failures.",
        evidence_linked_findings: [
          { title: "Brute Force Sequence", severity: "high", analysis: "Multiple failures detected.", event_ids: ["evt-001"] },
        ],
        possible_attack_hypotheses: [
          { hypothesis: "Password guessing intrusion", confidence: "high", rationale: "Same IP succeeded.", supporting_event_ids: ["evt-001"] },
        ],
        mitre_techniques: [],
        ioc_summary: [],
        recommended_actions: ["Rotate deploy credentials"],
        evidence_gaps_and_limitations: ["Memory image unavailable"],
        confidence_assessment: {
          level: "high",
          correlation_score: 0.92,
          matched_rule_count: 1,
          verified_event_count: 1,
        },
        graph: { nodes: [], edges: [] },
        graph_summary: { node_count: 5, edge_count: 6 },
        metadata: {
          engine: "local_analytical_ml_engine",
          model_id: "local-analytical-ml-engine",
          provider: "local_python_scikit_learn",
          external_api_used: false,
          generated_at_utc: "2026-12-10T09:22:00Z",
          duration_ms: 12,
          verified_event_count: 1,
        },
      },
    },
  ],
};

describe("Security Event Correlation & Investigation Frontend Tests", () => {
  beforeEach(() => {
    window.history.pushState({}, "", "/");
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes("/api/health")) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                status: "ok",
                timestamp_utc: "2026-12-10T00:00:00Z",
                database: { connected: true, dialect: "sqlite", error: null },
                ai_model: {
                  available: true,
                  status: "local_ready",
                  configured_model: "local-analytical-ml-engine",
                  runtime: "local_python_scikit_learn",
                },
              }),
          });
        }
        if (url.includes("/api/analytics/overview")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(mockOverviewEmpty) });
        }
        if (url.includes("/api/mitre")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(mockMitre) });
        }
        if (url.includes("/api/sources/imports")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ imports: [] }) });
        }
        if (url.includes("/api/sources")) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                supported_source_types: [{ source_type: "json", label: "JSON / NDJSON Security Events" }],
                sources: [],
              }),
          });
        }
        if (url.includes("/api/assistant/status")) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                available: true,
                status: "local_ready",
                engine: "local_analytical_ml_engine",
                runtime: "local_python_scikit_learn",
                model: "local-analytical-ml-engine",
                ml_model_algorithm: "RandomForestClassifier",
                ml_dataset: "CIC-IDS2017",
                external_api_used: false,
              }),
          });
        }
        if (url.includes("/api/assistant/investigations/INC-0001")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(mockAiReport) });
        }
        if (url.includes("/api/ml/local-datasets")) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                datasets: [{ filename: "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", directory: "MachineLearningCVE", size_bytes: 77123456 }],
              }),
          });
        }
        if (url.includes("/api/ml/sample-flows/")) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                filename: "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
                samples: [
                  { row_index: 2, actual_label: "BENIGN", features: { destination_port: 443, flow_duration: 1200 } },
                ],
              }),
          });
        }
        if (url.includes("/api/ml/models")) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                required_flow_features: ["destination_port", "flow_duration"],
                models: [
                  {
                    version_id: "ml-rando-436d2472",
                    algorithm: "RandomForestClassifier",
                    dataset_name: "CIC-IDS2017 Full Multi-File (8 CSVs)",
                    dataset_source: "Canadian Institute for Cybersecurity",
                    dataset_version: "CIC-IDS2017",
                    label_definition: "Attack label",
                    feature_columns: ["destination_port", "flow_duration"],
                    hyperparameters: { random_state: 42 },
                    split_strategy: "Stratified 60/20/20",
                    class_distribution: { BENIGN: 12000, DDoS: 12000 },
                    is_active: true,
                    created_at: "2026-12-11T13:52:00Z",
                    evaluation: {
                      sample_count: 16439,
                      accuracy: 0.988,
                      precision_macro: 0.9474,
                      recall_macro: 0.9165,
                      f1_macro: 0.9264,
                      false_positive_rate: 0.0008,
                      confusion_matrix: { labels: ["BENIGN", "DDoS"], matrix: [[2390, 10], [5, 2395]] },
                      per_class_metrics: [
                        { class_name: "BENIGN", precision: 0.99, recall: 0.99, f1_score: 0.99, false_positive_rate: 0.002, support: 2400 },
                      ],
                      extra_metrics: {
                        validation_metrics: { sample_count: 16439, accuracy: 0.985, precision_macro: 0.94, recall_macro: 0.91, f1_macro: 0.9164, false_positive_rate: 0.0009 },
                        training_time_seconds: 2.407,
                        inference_time_ms: 200.39,
                        excluded_features: { fwd_header_length_1: "Duplicate of Fwd Header Length in raw CIC-IDS2017 CSV" },
                        preprocessing: {
                          train_samples: 49316,
                          val_samples: 16439,
                          test_samples: 16439,
                          train_test_overlap: 0,
                          duplicates_removed: 308381,
                        },
                      },
                      notes: "Selected on validation macro F1",
                    },
                  },
                ],
              }),
          });
        }
        if (url.includes("/api/assistant/investigate") && init?.method === "POST") {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                session_id: "inv-local-2",
                incident_id: "INC-0001",
                provider: "local_python_scikit_learn",
                model_name: "local-analytical-ml-engine",
                is_llm_generated: false,
                evidence_refs: ["evt-001"],
                report: mockAiReport.investigations[0].report,
              }),
          });
        }
        if (url.includes("/api/incidents/INC-0001/status") && init?.method === "PATCH") {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ incident_id: "INC-0001", status: "Under Investigation" }),
          });
        }
        if (url.includes("/api/incidents/INC-0001/graph")) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ incident_id: "INC-0001", graph: { nodes: [], edges: [] } }),
          });
        }
        if (url.includes("/api/incidents/INC-0001/timeline")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ incident_id: "INC-0001", timeline: [] }) });
        }
        if (url.includes("/api/incidents/INC-0001")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(mockIncidentDetail) });
        }
        if (url.includes("/api/incidents")) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(mockIncidents) });
        }
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      })
    );
  });

  it("renders simplified grouped navigation and Overview empty state", async () => {
    render(<App />);
    expect(screen.getByText(/Security Event Correlation/)).toBeInTheDocument();
    expect(screen.queryByText("Backend Connected")).not.toBeInTheDocument();
    expect(screen.getAllByText("OPERATIONS").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("SECURITY ANALYSIS")).toBeInTheDocument();
    expect(screen.getByText("INVESTIGATION")).toBeInTheDocument();
    expect(screen.getByText("AI & MODEL EVALUATION")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText("No Security Events Ingested Yet")).toBeInTheDocument();
      expect(screen.queryByText("Load Synthetic Lab Scenario")).not.toBeInTheDocument();
      expect(screen.queryByText(/Provenance Notice/i)).not.toBeInTheDocument();
    });
  });

  it("navigates to Investigation Workspace, renders detections, and updates status", async () => {
    render(<App />);
    fireEvent.click(screen.getByText("Investigation Workspace"));
    await waitFor(() => {
      expect(screen.getAllByText("INC-0001").length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText("Repeated Failed Authentication Attempts")).toBeInTheDocument();
    });

    const select = screen.getByLabelText("Update incident status") as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "Under Investigation" } });
    await waitFor(() => {
      expect(fetch).toHaveBeenCalledWith(
        expect.stringContaining("/api/incidents/INC-0001/status"),
        expect.objectContaining({ method: "PATCH" })
      );
    });
  });

  it("navigates to MITRE ATT&CK & IOCs and displays Matrix drill-down", async () => {
    render(<App />);
    fireEvent.click(screen.getByText("MITRE ATT&CK & IOCs"));
    await waitFor(() => {
      expect(screen.getByText("MITRE ATT&CK Enterprise (v16 Reference Subset)")).toBeInTheDocument();
      expect(screen.getAllByText("Brute Force").length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText("evt-001")).toBeInTheDocument();
    });
  });

  it("navigates to AI Investigation and renders Visual Report without External API text", async () => {
    render(<App />);
    fireEvent.click(screen.getByText("AI Investigation"));
    await waitFor(() => {
      expect(screen.getByText("External brute force preceded valid login and suspicious execution.")).toBeInTheDocument();
      expect(screen.getByText("Confirmed Observations (Database Evidence)")).toBeInTheDocument();
      expect(screen.getByText("Analytical Attack Hypotheses (Rule & Graph Inference)")).toBeInTheDocument();
      expect(screen.getByText("Password guessing intrusion")).toBeInTheDocument();
      expect(screen.getByText("Run Investigation")).toBeInTheDocument();
      expect(screen.queryByText(/No External API/i)).not.toBeInTheDocument();
      expect(screen.getByLabelText("Confidence 92%")).toBeInTheDocument();
    });
  });

  it("navigates to ML Evaluation and renders CIC-IDS2017 metrics with dict excluded_features", async () => {
    render(<App />);
    fireEvent.click(screen.getByText("ML Evaluation"));
    await waitFor(() => {
      expect(screen.getByText("CIC-IDS2017 Multi-File Training & Model Selection")).toBeInTheDocument();
      expect(screen.getAllByText("ml-rando-436d2472").length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText(/1 excluded \(fwd_header_length_1\)/)).toBeInTheDocument();
      expect(screen.getByText(/Val=16,439/)).toBeInTheDocument();
    });
  });
});
