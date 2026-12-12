export interface SeverityCount {
  severity: string;
  count: number;
}

export interface GeoIpLocation {
  ip: string;
  country: string;
  country_code: string;
  region: string;
  lat: number;
  lon: number;
  event_count: number;
  detected_event_count: number;
  incident_ids: string[];
  approximate: boolean;
}

export interface OverviewAnalytics {
  kpis: {
    total_ingested_events: number;
    events_processed: number;
    active_detections: number;
    total_correlations: number;
    total_incidents: number;
    open_incidents: number;
    critical_high_incidents: number;
    extracted_iocs: number;
    data_sources: number;
  };
  interval_used: string;
  provenance_summary: {
    counts: Record<string, number>;
    contains_demonstration_data: boolean;
    demonstration_only: boolean;
  };
  charts: {
    event_volume: {
      bucket: string;
      count: number;
      total_events: number;
      detected_events: number;
      benign_events: number;
      unclassified_events: number;
    }[];
    source_distribution: { source_type: string; count: number }[];
    category_distribution: { category: string; count: number }[];
    detections_by_category: { category: string; count: number }[];
    detections_by_severity: SeverityCount[];
    incidents_by_status: { status: string; count: number }[];
    incidents_by_severity: SeverityCount[];
    incident_trends: { date: string; open: number; resolved: number }[];
  };
  top_detected_threats: {
    rule_id: string;
    detection_name: string;
    category: string;
    severity: string;
    mitre_technique_id: string | null;
    count: number;
  }[];
  data_source_health: {
    source_id: number;
    name: string;
    source_type: string;
    provenance: string;
    events_received: number;
    last_ingestion_time: string;
    ingestion_status: string;
    failed_imports: number;
    rejected_records: number;
    activity_series: { bucket: string; count: number }[];
  }[];
  geoip: {
    geoip_configured: boolean;
    geoip_source: string;
    status_message: string;
    ip_summary: {
      total_unique_source_ips: number;
      private_or_local: number;
      documentation_test_net: number;
      public_routable: number;
      unresolved_public: number;
      resolved_locations: number;
    };
    locations: GeoIpLocation[];
  };
  recent_incidents: {
    incident_id: string;
    title: string;
    severity: string;
    status: string;
    first_observed: string;
    last_observed: string;
    event_count: number;
    affected_hosts: string[];
    affected_users: string[];
    provenance: string;
  }[];
  recent_detections: {
    detection_id: string;
    rule_id: string;
    detection_name: string;
    severity: string;
    event_timestamp: string;
    mitre_technique_id: string | null;
    provenance: string;
  }[];
  latest_imports: DatasetImportItem[];
  model_status: {
    available: boolean;
    version_id: string | null;
    algorithm: string | null;
    dataset_name: string | null;
    f1_macro: number | null;
  };
  local_ai: {
    enabled: boolean;
    status: string;
    model: string;
  };
}

export interface DatasetImportItem {
  id: number;
  filename: string;
  file_sha256?: string;
  source_type: string;
  dataset_name: string;
  provenance: string;
  status: string;
  total_records: number;
  successful_records: number;
  rejected_records: number;
  duplicate_records: number;
  parsing_errors?: { line: number; error: string; raw_snippet: string }[];
  started_at: string;
  completed_at?: string | null;
}

export interface SecurityEventItem {
  event_id: string;
  source_id: number;
  import_id: number;
  source_type: string;
  event_timestamp: string;
  ingestion_timestamp: string;
  hostname: string | null;
  username: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  process_name: string | null;
  process_command: string | null;
  event_category: string;
  event_action: string;
  event_outcome: string;
  severity: string;
  dataset_name: string;
  provenance: string;
  parser_status: string;
  ml_prediction?: Record<string, unknown> | null;
  raw_event?: Record<string, unknown>;
  normalized_event?: Record<string, unknown>;
}

export interface DetectionItem {
  detection_id: string;
  rule_id: string;
  detection_name: string;
  category: string;
  severity: string;
  confidence: number;
  rule_match_status: string;
  triggered_conditions: string[];
  evidence_event_ids: string[];
  event_timestamp: string;
  mitre_technique_id: string | null;
  explanation: string;
  recommended_steps: string[];
  related_incident_id?: string | null;
  provenance: string;
}

export interface CorrelationItem {
  correlation_id: string;
  incident_id?: string | null;
  title: string;
  correlation_score: number;
  confidence_label: string;
  window_seconds: number;
  contributing_factors: { factor: string; weight: number; detail: string; shared_key?: string }[];
  explanation: string;
  shared_entities: Record<string, string[]>;
  event_ids: string[];
  detection_ids: string[];
  provenance: string;
  relationship_count: number;
  created_at: string;
}

export type GraphEntityType =
  | "event"
  | "detection"
  | "account"
  | "host"
  | "ip"
  | "process"
  | "domain"
  | "incident";

export interface GraphNode {
  id: string;
  node_type: GraphEntityType;
  label: string;
  subtitle?: string;
  severity?: string;
  ref_id: string;
  meta?: Record<string, unknown>;
}

export interface GraphEdge {
  source: string;
  target: string;
  relationship_type: string;
  reason: string;
  weight: number;
}

export interface IncidentItem {
  incident_id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  first_observed: string;
  last_observed: string;
  affected_users: string[];
  affected_hosts: string[];
  source_ips: string[];
  destination_ips: string[];
  mitre_techniques: string[];
  event_count: number;
  note_count: number;
  provenance: string;
}

export interface TimelineItem {
  event_id: string;
  timestamp: string;
  event_category: string;
  event_action: string;
  event_outcome: string;
  username: string | null;
  hostname: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  destination_port: number | null;
  process_name: string | null;
  process_command: string | null;
  severity: string;
  role: string;
  detections: {
    detection_id: string;
    rule_id: string;
    detection_name: string;
    severity: string;
    mitre_technique_id: string | null;
  }[];
  description: string;
  evidence_ref: string;
  provenance: string;
  raw_event: Record<string, unknown>;
}
