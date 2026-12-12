# Project Technical Documentation
## AI-Assisted Security Event Correlation & Incident Investigation System

**Document Scope:** Complete, source-verified engineering reference derived directly from inspecting the implemented backend, frontend, database ORM models, parsers, detection/correlation engines, machine-learning pipeline, automated tests, and configuration files.

---

## 1. Project Overview and Purpose

The **AI-Assisted Security Event Correlation & Incident Investigation System** is a full-stack cybersecurity research workbench designed to move a security analyst from isolated raw telemetry records to structured, evidence-backed incident investigation and reporting.

Modern environments emit heterogeneous log streams—SSH authentication failures, Windows Event logs, syslog messages, JSON event exports, and network-flow captures—whose significance is often invisible when inspected record by record. This platform implements a complete local pipeline that:

1. Ingests heterogeneous event files with strict validation, checksum tracking, and line-level parsing error auditability.
2. Normalizes all records into a unified UTC common event schema (`SecurityEvent`) while preserving raw payloads.
3. Evaluates explainable, configurable detection rules (`DetectionRule` -> `Detection`) mapped to MITRE ATT&CK Enterprise techniques.
4. Clusters related detections into correlated investigations (`Correlation`, `EventRelationship`) using multi-entity anchors and sliding time windows, creating trackable `Incident` cases.
5. Reconstructs chronological incident timelines, extracts and scope-classifies Indicators of Compromise (`IOC`), and visualizes entity topologies via interactive graphs and geographic/matrix views.
6. Trains and evaluates supervised network-flow intrusion classifiers (`RandomForestClassifier`, `ExtraTreesClassifier`, `GradientBoostingClassifier`) on the **CIC-IDS2017** dataset (`MachineLearningCVE/*.csv`) with strict schema boundaries so host/authentication logs are never forced through network-flow models.
7. Synthesizes structured incident investigation reports locally from verified database records and exports formal **PDF** and **JSON** investigation dossiers.

> **Engineering Boundary:** This is an academic cybersecurity research system. It does not claim to replace commercial SIEM, EDR, or SOAR platforms, performs zero automated blocking/remediation actions, and runs 100% locally without external paid LLM APIs.

---

## 2. Problem Statement and Objectives

### Problem Statement
Security analysts investigating multi-stage intrusions face three recurring challenges:
- **Telemetry fragmentation:** Linux auth logs, syslog, Windows Event IDs, JSON arrays, CSV exports, and flow statistics use incompatible schemas, timestamps, and field names.
- **Alert fatigue without causal context:** Standalone alerts (e.g., failed SSH logins followed by an unexpected interpreter launch and an outbound connection) lack automated multi-entity linking and chronological sequencing.
- **Unverified or black-box analysis:** Naive dashboards hide data provenance, mix synthetic lab tests with imported data, leak train/test duplicates during ML evaluation, or generate ungrounded conclusions without traceable `event_id` references.

### Primary Objectives
1. **Common-Schema Ingestion & Auditability:** Parse JSON/NDJSON, CSV, Linux `auth.log`, Linux `syslog`, Windows JSON/CSV exports, and synthetic lab feeds while recording malformed lines rather than silently dropping them.
2. **Explainable Rule Detection:** Implement transparent authentication, process, credential-command, and outbound-network rules parameterized by runtime settings.
3. **Anti-Coincidence Event Correlation:** Group related events into incidents using corroborated entity anchors (host, user, IP) inside configurable time windows while explicitly preventing naive grouping solely by shared NAT/source IP across unrelated accounts/hosts.
4. **Reproducible Network-Flow Machine Learning:** Implement chunked ingestion, deduplication, leakage-free stratified 60/20/20 splitting, model selection on validation Macro F1, held-out test metrics, and schema compatibility checks.
5. **Visual-First Investigation & Reporting:** Provide interactive correlation graphs, chronological attack tracks, a MITRE ATT&CK matrix, IOC scoping, local analytical investigation synthesis, and 15-section PDF/JSON exports.

---

## 3. Existing System Limitations vs. Proposed Solution

| Aspect | Traditional / Naive Log Inspection | Implemented System Solution |
| :--- | :--- | :--- |
| **Schema Handling** | Separate tools per log format; inconsistent local vs UTC times | Unified `SecurityEvent` ORM model normalizing timestamps to UTC while preserving original `raw_event` JSON |
| **Malformed Inputs** | Silent line skipping during batch ingestion | Every rejected line's line number, error reason, and snippet is persisted in `DatasetImport.parsing_errors` |
| **Alert Grouping** | Flat alert tables or naive single-IP grouping | Union-Find multi-anchor correlation requiring corroborated entities (`host+user`, `host+src_ip`, `user+src_ip`, or cross-category progression) |
| **ML Evaluation** | Train/test leakage, random synthetic benchmarks, forced predictions on auth logs | Chunked CIC-IDS2017 ingestion, row-hash deduplication, train-only imputer & variance filter, Validation Macro F1 selection, strict `applicable: false` guard for host/auth events |
| **Investigation Intelligence** | Generic external chatbot prompts or ungrounded summaries | Deterministic local analytical & ML engine citing verified DB `event_id`s, distinguishing Confirmed Observations from Analytical Hypotheses |
| **Data Integrity** | Unclear sample vs production origin | Explicit `provenance` (`real_import` vs `synthetic_lab`), SHA-256 file hashes, and immutable `IncidentAudit` records |

---

## 4. Complete Technology Stack (Verified Versions)

### Backend (`backend/requirements.txt` & Runtime)
- **Language Runtime:** Python `3.11.9`
- **Web Framework:** FastAPI `0.115.6` with Uvicorn (`uvicorn[standard]==0.32.1`)
- **Validation & Config:** Pydantic `2.10.3`, `pydantic-settings==2.6.1`, `python-dotenv==1.0.1`, `python-multipart==0.0.19`
- **ORM & Migrations:** SQLAlchemy `2.0.36`, Alembic `1.14.0`, PostgreSQL driver `psycopg[binary]==3.2.3` (plus SQLite support built into Python)
- **Machine Learning & Data Processing:** `pandas==2.2.3`, `numpy==2.1.3`, `scikit-learn==1.5.2`, `joblib==1.4.2`
- **Reporting & HTTP:** ReportLab `4.2.5`, `httpx==0.28.1`
- **Testing:** `pytest==8.3.4`

### Frontend (`frontend/package.json`)
- **Framework & Build:** React `^18.3.1`, React DOM `^18.3.1`, TypeScript `~5.6.2`, Vite `^6.0.3`, `@vitejs/plugin-react ^4.3.4`
- **Routing & State Management:** `react-router-dom ^7.0.2`, `@tanstack/react-query ^5.62.7`
- **Styling & Icons:** Tailwind CSS `^3.4.16`, PostCSS `^8.4.49`, Autoprefixer `^10.4.20`, `lucide-react ^1.89.0` + custom inline SVGs (`SecurityIcons.tsx`, `ThreatGeoMapSvg.tsx`, `CorrelationGraphSvg.tsx`)
- **Data Visualizations & Graphs:** Recharts `^2.15.0`, React Flow (`@xyflow/react ^13.1.0`)
- **Testing:** Vitest `^2.1.8`, `@testing-library/react ^16.1.0`, `@testing-library/jest-dom ^6.6.3`, `jsdom ^25.0.1`

### Database & Infrastructure
- **Configured Local Runtime (`.env`):** File-based SQLite (`sqlite:///./data/secinvest.db` with `PRAGMA foreign_keys=ON`)
- **Containerized Primary Target (`docker-compose.yml`):** PostgreSQL 16 (`postgres:16-alpine`) + Python 3.11 FastAPI container (`backend/Dockerfile`)

---

## 5. System Architecture and Component Interactions

The architecture follows a modular monolith pattern separating **React UI presentation**, **FastAPI REST routing**, **domain service engines**, **relational SQL storage**, **local filesystem artifact storage**, and **offline/on-demand ML training**.

```mermaid
flowchart TB
    subgraph Client["Frontend SPA (React 18 + Vite + TypeScript)"]
        UI["Pages: Overview, Events, Sources, Detections,\nCorrelations, Investigation, MITRE/IOCs, ML Eval,\nAI Investigation, Reports, Settings"]
        RQ["TanStack Query Client (apiFetch)"]
        VIZ["Recharts + React Flow (IncidentFlowGraph) + Custom SVG"]
        UI --> RQ
        UI --> VIZ
    end

    subgraph API["Backend API Layer (FastAPI / Uvicorn)"]
        ROUTES["13 API Route Modules (/api/*)"]
    end

    subgraph Services["Domain Service Engines (Python 3.11)"]
        ING["Ingestion & Parsers\n(JSON, CSV, Auth, Syslog, Win)"]
        NORM["Normalization & SHA-256 Dedup"]
        DET["Rule Detection Engine\n(5 Modular Rules)"]
        CORR["Correlation Engine & Graph Builder\n(Union-Find + Weighted Factors)"]
        INV["Incidents, Timeline, IOC & MITRE"]
        ML["CIC-IDS2017 ML Pipeline\n(RF / ExtraTrees / GBDT)"]
        AST["Local Investigation Engine\n(Evidence + ML + Rule Synthesis)"]
        REP["Report Generator (JSON + ReportLab PDF)"]
    end

    subgraph Storage["Persistence Layer"]
        DB[("SQLite / PostgreSQL 16\n19 Relational Tables")]
        FS_UP["data/imports/ (Raw Uploaded Files)"]
        FS_ML["ml/artifacts/ (.joblib Models)"]
        FS_REP["reports/ (.pdf & .json Dossiers)"]
        FS_DATA["MachineLearningCVE/ (8 CIC-IDS2017 CSVs)"]
    end

    RQ <-->|"HTTP / JSON / Multipart"| ROUTES
    ROUTES --> ING & DET & CORR & INV & ML & AST & REP
    ING --> NORM --> DB
    ING --> FS_UP
    DET & CORR & INV & AST --> DB
    ML <--> DB
    ML <--> FS_ML
    ML <--> FS_DATA
    REP <--> DB
    REP --> FS_REP
```

---

## 6. Frontend and Backend Architecture

### Backend Architecture (`backend/app/`)
- **Entrypoint (`backend/app/main.py`):** Initializes FastAPI with an `asynccontextmanager` lifespan hook that ensures runtime directories (`data/`, `reports/`, `ml/artifacts/`) exist and runs `ensure_reference_data(db)` to idempotently seed MITRE techniques, default detection rules, and default threshold settings. Configures CORS from `Settings.cors_origin_list()`.
- **Configuration (`backend/app/core/config.py`):** Pydantic `BaseSettings` reading `.env` with `ROOT_DIR` resolution and path helpers.
- **Database Session (`backend/app/database/session.py`):** Builds a SQLAlchemy `Engine` with `pool_pre_ping=True`. Normalizes relative `sqlite:///./...` paths against repository root and enforces SQLite `PRAGMA foreign_keys=ON` on every connection.
- **Separation of Concerns:** Routes in `app/api/routes/` perform HTTP parameter validation and dependency injection (`Depends(get_db)`), delegating business logic strictly to domain modules under `app/services/` and format-specific readers under `app/parsers/`.

### Frontend Architecture (`frontend/src/`)
- **Routing (`frontend/src/App.tsx`):** Wrapped in `QueryClientProvider` (`staleTime: 10_000`, `refetchOnWindowFocus: false`) and `BrowserRouter`. Uses one shared layout route (`AppLayout.tsx`) hosting 11 distinct page components across 15 URL paths (e.g., `/incidents` and `/timeline` alias cleanly into tabs of `InvestigationWorkspacePage`, while `/mitre` and `/iocs` alias into tabs of `ThreatIntelPage`).
- **Layout Shell (`frontend/src/layouts/AppLayout.tsx`):** Fixed dark-navy sidebar (`#0F1E36`) organized into 6 functional groups (`OPERATIONS`, `SECURITY ANALYSIS`, `INVESTIGATION`, `AI & MODEL EVALUATION`, `OUTPUT`, `SYSTEM`), footer displaying live database dialect and local engine readiness from `/api/health`, breadcrumb header with active browser timezone (`Intl.DateTimeFormat`), and main outlet pane.
- **API Client (`frontend/src/services/api.ts`):** Typed `apiFetch<T>()` wrapper targeting `VITE_API_BASE_URL` (default `http://127.0.0.1:8000`) that automatically handles FormData vs JSON content-type headers and parses FastAPI `detail` HTTP errors.

### Module Interaction Diagram

```mermaid
flowchart LR
    P["parsers/* + registry.py"] --> N["normalizer.py"]
    N --> ING["ingestion_service.py"]
    DEMO["demo_scenario.py"] --> ING
    ING --> PIPE["pipeline_service.py"]
    SEED["reference_seed.py"] --> DET["detection_engine.py"]
    PIPE --> DET --> CORR["correlation_engine.py"]
    PIPE --> IOC["ioc_extractor.py"]
    CORR --> GB["graph_builder.py"]
    CORR --> TL["timeline_service.py"]
    DET --> MITRE["mitre_service.py"]
    ML["ml_service.py"] --> AST["assistant_service.py"]
    TL & DET & IOC & MITRE & GB --> AST
    TL & DET & IOC & MITRE & GB & AST --> REP["report_service.py"]
    DET & CORR & GEO["geoip_service.py"] --> ANA["analytics_service.py"]
```

---

## 7. Implemented Modules and Source Locations

### Backend Modules

| Module | File Path(s) | Core Responsibility |
| :--- | :--- | :--- |
| **App & Config** | `backend/app/main.py`, `backend/app/core/config.py` | FastAPI initialization, CORS middleware, lifespan seeding, env settings |
| **Database & Migrations** | `backend/app/database/base.py`, `session.py`, `backend/app/models/entities.py`, `backend/alembic/versions/*` | 19 SQLAlchemy ORM models, FK constraints, JSON columns, 3 Alembic revisions |
| **Log Parsers** | `backend/app/parsers/registry.py`, `json_parser.py`, `csv_parser.py`, `linux_auth_parser.py`, `linux_syslog_parser.py`, `windows_event_parser.py` | Format-specific line/object extraction and malformed-record error capture |
| **Normalization** | `backend/app/services/normalization/normalizer.py` | UTC conversion, severity mapping, port/string bounds, SHA-256 `dedup_hash` |
| **Ingestion & Lab Seed** | `backend/app/services/ingestion/ingestion_service.py`, `demo_scenario.py`, `pipeline_service.py` | File validation, SHA-256 archiving, CIC feature CSV rejection guard, synthetic 10-event lab chain |
| **Reference Seed** | `backend/app/services/reference_seed.py` | Seeds 10 MITRE ATT&CK techniques, 5 detection rules, and default app settings |
| **Detection Engine** | `backend/app/services/detection/detection_engine.py` | Sliding-window brute force, post-failure success, process/command pattern match, outbound connection logic |
| **Correlation & Graph** | `backend/app/services/correlation/correlation_engine.py`, `graph_builder.py` | Union-Find clustering, pairwise `EventRelationship` scoring, `Incident` auto-creation, multi-entity graph builder |
| **Incident Management** | `backend/app/services/incidents/incident_service.py` | Status transitions (`VALID_INCIDENT_STATUSES`), analyst notes, immutable `IncidentAudit` logging |
| **Timeline Reconstruction** | `backend/app/services/timeline/timeline_service.py` | Chronological `SecurityEvent` ordering per incident with detection annotations & raw event lookup |
| **IOC Extraction** | `backend/app/services/ioc/ioc_extractor.py` | Regex + field extraction (IPv4, domain, URL, MD5, SHA1, SHA256, username, hostname, process) with RFC1918 scoping |
| **MITRE ATT&CK Mapping** | `backend/app/services/mitre/mitre_service.py` | Enterprise tactic matrix builder linking rules -> detections -> incidents -> evidence IDs |
| **ML Pipeline** | `backend/app/services/ml/ml_service.py`, `ml/training/train_cicids2017.py`, `train_baseline.py` | Chunked CIC-IDS2017 CSV loader, 60/20/20 split, RF/ET/GBDT training, validation winner selection, live flow prediction |
| **Local Investigation** | `backend/app/services/investigation/assistant_service.py` | Deterministic evidence + correlation + ML report synthesis (`local_evidence_investigation`) |
| **Reporting** | `backend/app/services/reporting/report_service.py` | 15-section JSON report snapshot and ReportLab PDF generation with vector charts |
| **Analytics & GeoIP** | `backend/app/services/analytics/analytics_service.py`, `geoip_service.py` | Time-bucketed KPIs, source health, GeoIP scope classification (honest unconfigured MMDB state) |

### Frontend Modules

| Component / Page | File Path | Core Responsibility |
| :--- | :--- | :--- |
| **Overview Dashboard** | `frontend/src/pages/OverviewPage.tsx` | KPI strip, time-bucketed event volume chart, severity/category bar charts, GeoIP map, top threats, recent incidents, source health |
| **Event Explorer** | `frontend/src/pages/EventExplorerPage.tsx` | Paginated/filtered event table, normalized vs raw JSON drawer, per-event ML prediction trigger |
| **Data Sources** | `frontend/src/pages/DataSourcesPage.tsx` | File upload form (up to 300 MB), provenance selector, import audit history with parsing errors, synthetic lab load/clear controls |
| **Detections** | `frontend/src/pages/DetectionsPage.tsx` | Detection trend/severity charts, top rules, rule enable/disable toggles, matched evidence inspection |
| **Correlation & Incidents** | `frontend/src/pages/CorrelationsPage.tsx` | Correlated cluster selector, weighted factor breakdown, interactive `IncidentFlowGraph` |
| **Investigation Workspace** | `frontend/src/pages/InvestigationWorkspacePage.tsx` | Unified case queue, status transitions, analyst notes, audit log, timeline, interactive React Flow entity graph |
| **MITRE ATT&CK & IOCs** | `frontend/src/pages/ThreatIntelPage.tsx`, `MitrePage.tsx`, `IocExplorerPage.tsx` | Interactive Enterprise tactic matrix drill-down + IOC trust-tier distribution and relationship graph |
| **ML Evaluation** | `frontend/src/pages/MlEvaluationPage.tsx` | Multi-file CIC-IDS2017 training/comparison controls, model comparison table, confusion matrix heatmap, ROC/PR/feature-importance charts, Live Flow Prediction tester |
| **Investigation Engine UI** | `frontend/src/pages/AssistantPage.tsx` | 4-stage pipeline progress UI, SVG confidence gauge, category/MITRE Recharts, kill-chain track, `IncidentFlowGraph`, 4-tab intelligence matrix, PDF export |
| **Reports & Settings** | `frontend/src/pages/ReportsPage.tsx`, `SettingsPage.tsx` | PDF/JSON report generation/download table + detection/correlation threshold configuration |
| **Visual Diagrams & Icons** | `frontend/src/diagrams/IncidentFlowGraph.tsx`, `CorrelationGraphSvg.tsx`, `ThreatGeoMapSvg.tsx`, `components/icons/SecurityIcons.tsx` | React Flow multi-entity graph, SVG topology, GeoIP world map, custom cybersecurity icons |

---

## 8. Detailed Working Process of Each Module

### 8.1 Ingestion & Normalization (`ingestion_service.py`, `parsers/`, `normalizer.py`)
1. `upload_security_file` reads the uploaded byte stream and verifies: supported `source_type`, allowed `provenance` (`real_import`, `synthetic_lab`, `demo_scenario`), non-empty payload, and size `<= max_upload_bytes` (default `314,572,800` bytes / 300 MiB).
2. Text is decoded as UTF-8 (falling back to Latin-1 with replacement). For `source_type == "csv"`, if header inspection detects CIC-IDS2017 flow vectors (`flow duration`, `total fwd packets`, `label`) without timestamp fields, ingestion aborts cleanly with HTTP 400 guiding the user to `/ml-evaluation`.
3. A SHA-256 digest prefixes the sanitized filename inside `data/imports/`, enforcing canonical path containment inside the imports root.
4. `parse_by_source_type` dispatches to the format parser:
   - `json_parser`: Supports JSON arrays, `{"events": [...]}`, `{"records": [...]}`, single JSON objects, or line-delimited NDJSON.
   - `csv_parser`: Uses `csv.DictReader`, capturing malformed extra-column rows and normalization failures in `errors`.
   - `linux_auth_parser`: Matches syslog prefix (`SYSLOG_PREFIX_RE`) and extracts SSH failures (`FAILED_SSH_RE`), SSH accepted logins (`ACCEPTED_SSH_RE`), or `sudo` commands (`SUDO_RE`).
   - `linux_syslog_parser`: Extracts outbound `DST`/`DPT` network events, `SRC`, `CMD`/`EXEC` process actions, or generic failure keywords.
   - `windows_event_parser`: Supports JSON or CSV Windows exports, mapping `EventID` codes (`4624`, `4625`, `4688`, `4672`, `5156`) and Windows field aliases (`Computer`, `TargetUserName`, `IpAddress`, `NewProcessName`, `CommandLine`).
5. `normalize_event_record` parses timestamps via `python-dateutil` into UTC `datetime`, maps severity aliases to `{critical, high, medium, low, info}`, bounds ports (`0..65535`), extracts unknown fields into `extra`, and generates `dedup_hash`.
6. Ingestion compares each record's `dedup_hash` against existing `SecurityEvent.dedup_hash` values in memory during the batch, skips duplicates (incrementing `duplicate_records`), stores `total_records`, `successful_records`, `rejected_records`, and `parsing_errors` on `DatasetImport`, and optionally invokes `run_full_analysis_pipeline`.

### 8.2 Rule-Based Detection Engine (`detection_engine.py`)
Evaluates enabled `DetectionRule` rows against `SecurityEvent` records ordered by `event_timestamp` ascending:
- **`RULE-AUTH-001` (Brute Force, `T1110`, High):** Filters `event_category == "authentication"` and `event_outcome == "failure"`, groups by `(hostname, username, source_ip)`, and uses a two-pointer sliding window (`window_seconds`, default `300s`) to detect bursts where count `>= threshold` (default `5`). Confidence scales from `0.70 + 0.04 * count` capped at `0.96`.
- **`RULE-AUTH-002` (Success After Failures, `T1078`, Critical):** Groups authentication events by `(username, source_ip)`. Whenever `event_outcome == "success"` occurs after `>= prior_failures_threshold` (default `3`) failures within `window_seconds` (`600s`), creates a critical detection (`confidence = 0.92`) linking all prior failure events plus the success event.
- **`RULE-PROC-001` (Suspicious Process/Interpreter Execution, `T1059`, High):** Case-insensitive scan of `process_command` against seeded risk flags (`-enc`, `-encodedcommand`, `frombase64string`, `iex(`, `invoke-expression`, `| sh`, `| bash`, `/dev/tcp/`, `bash -i`, `nc -e`), recording matched patterns as `triggered_conditions`.
- **`RULE-CMD-001` (Sensitive Credential Access / Privilege Command, `T1003`, High):** Matches sensitive targets (`/etc/shadow`, `lsass`, `sekurlsa`, `procdump`, `reg save hklm\sam`, `chmod 4755`, `chmod u+s`, `cat ~/.ssh/id_rsa`) while avoiding generic false positives on routine administrative commands.
- **`RULE-NET-001` (Unusual Outbound Connection, `T1071`, Medium/High):** Requires `destination_ip` to pass `_is_external_ip()` (excluding RFC1918, loopback, link-local, `0.0.0.0/8`, and multicast) **AND** at least one additional indicator from: flagged port (`4444, 5555, 6666, 1337, 31337, 9001, 8443, 8081`), high outbound bytes (`>= 10,485,760` from `extra.bytes_out`/`BytesSent`), or an interpreter process (`python`, `python3`, `bash`, `sh`, `powershell.exe`, `pwsh`, `nc`, `ncat`, `curl`). Severity upgrades to `high` when 3+ conditions match.
- **Idempotency:** Each detection hashes `(rule_id, sorted(evidence_event_ids))` into `Detection.fingerprint` (`unique=True`) so repeated runs do not duplicate alerts.

### 8.3 Correlation & Incident Grouping (`correlation_engine.py`, `graph_builder.py`)
1. Reads active detections and links them via Union-Find when two detections occur within `window_seconds` (default `1800s`) and satisfy a corroborated anchor condition: `(shared_hosts & shared_users)` OR `(shared_hosts & shared_src)` OR `(shared_users & shared_src)` OR `(shared_hosts & different category)` OR `(shared_dst & shared_hosts)`. Detections sharing *only* a source IP across different users and different hosts are intentionally kept separate.
2. Pulls contextual non-trigger events matching `(cluster_hosts & cluster_users)` within `+/- 300s` of cluster bounds.
3. Evaluates every event pair inside the cluster within `window_seconds` using weighted factors:
   - `shared_username`: `0.30`
   - `shared_hostname`: `0.25`
   - `post_auth_activity` (auth followed by process/command/network on same host): `0.25`
   - `shared_source_ip`: `0.20`
   - `shared_destination_ip`: `0.15`
4. Calculates `correlation_score = min(0.99, round(sum(factor_weights) * 0.55 + 0.15 * max(0, distinct_categories - 1) + min(0.35, 0.12 * num_detections), 2))` (single-detection cluster floor `0.48` if `< min_score` and `len == 1`).
5. Persists `Correlation` + `EventRelationship` edge records. If `raw_score >= min_score_for_incident` (default `0.45`), generates an `INC-XXXX` `Incident`, `IncidentEvent` junction links (`role="trigger" | "context"`), and an initial `IncidentAudit` row.
6. `graph_builder.py` materializes nodes across 8 typed entity layers (`ip`, `account`, `host`, `process`, `domain`, `event`, `detection`, `incident`) with explainable edge reasons.

### 8.4 IOC Extraction & MITRE Mapping (`ioc_extractor.py`, `mitre_service.py`)
- **IOC Extractor:** Validates IPv4 addresses via `ipaddress.ip_address()`, URLs (`http`/`https` via `urllib.parse.urlparse`), domains (filtering file extensions like `.exe`, `.sh`, `.py`, `.ps1`, `.log`, `.json`, `.csv`, `.txt`, `.dll`, `.conf`), MD5 (`32` hex), SHA1 (`40` hex), and SHA256 (`64` hex). Classifies RFC1918/local/internal TLDs (`.local`, `.localhost`, `.internal`, `.corp`, `.lan`, `.home`, `.arpa`) separately from external indicators (`is_private_or_internal`), and assigns display trust tiers dynamically (`observed_internal`, `observed_external`, `suspicious_rule_linked`, with `external_intel_validated` explicitly remaining `0`).
- **MITRE Mapping:** Serves an embedded v16 Reference Subset of 10 techniques across tactics (`Initial Access`, `Execution`, `Persistence`, `Privilege Escalation`, `Credential Access`, `Command and Control`, `Exfiltration`), dynamically joining rules -> detections -> incidents -> evidence IDs.

### 8.5 CIC-IDS2017 Machine Learning Pipeline (`ml_service.py`)
- **Local Dataset Discovery:** Scans `MachineLearningCVE/`, `../MachineLearningCSV/MachineLearningCVE/`, and `data/datasets/` for CSVs.
- **Chunked Streaming Loader (`load_cicids2017_chunked`):** Reads CSVs in 50,000-row Latin-1 chunks, strips header whitespace, drops `Fwd Header Length.1`, normalizes Latin-1 `0x96`/U+FFFD en-dashes in Web Attack labels, coerces numeric types, converts `+/-inf` to `NaN`, computes row hashes via `pd.util.hash_pandas_object` to deduplicate across chunks, and applies optional balanced per-class capping.
- **Leakage-Free 3-Way Stratified Split (`train_and_compare_cicids_models`):**
  1. Excludes classes with `< 5` deduplicated samples (`excluded_rare_classes`) before splitting.
  2. Splits 80% Train+Val / 20% strictly Held-Out Test (`StratifiedShuffleSplit`), then splits the 80% into 75% Train (60% overall) / 25% Validation (20% overall).
  3. Fits zero-variance / all-NaN feature pruning **strictly on `X_train_raw`**.
  4. Verifies exact row hash overlap (`train_val_overlap`, `train_test_overlap`).
  5. Trains candidate pipelines (`SimpleImputer(strategy="median")` + `RandomForestClassifier`, `ExtraTreesClassifier`, or `GradientBoostingClassifier` using `class_weight="balanced_subsample"` on tree ensembles), selects the active model strictly by **Validation Macro F1**, and evaluates on Held-Out Test (confusion matrix, accuracy, macro precision/recall/F1, macro FPR, OvR ROC curves + AUC, PR curves + AP, top-20 feature importances, training time, inference time).
- **Schema Compatibility Check (`predict_for_security_event`):** Checks whether an event has `event_category == "network"` (or `"network_flow"`) AND at least `min(4, ceil(len(features) * 0.25))` matching numeric flow features (`destination_port`, `flow_duration`, `total_fwd_packets`, `total_backward_packets`, `flow_bytes_s`, etc.); otherwise immediately returns `{"applicable": false, "reason": ...}` without invoking `.predict()`.

### 8.6 Local Investigation Engine & Report Generation (`assistant_service.py`, `report_service.py`)
- **Local Investigation (`run_investigation_assistant`):** Retrieves DB incident metadata, timeline, detections, IOCs, MITRE mappings, entity graph, and any schema-applicable flow ML predictions. Builds a structured JSON payload separating **Confirmed Observations** (backed by verified DB `event_id`s) from **Analytical Attack Hypotheses** (rule/graph inference requiring analyst review), along with threat classification, severity reasoning, correlation confidence assessment, recommended actions, and evidence gaps. Persists `InvestigationSession` and `InvestigationMessage` (`is_llm_generated = False`).
- **Report Export (`report_service.py`):** Compiles a 15-section JSON document directly from DB records (including the latest saved investigation report if available). For `report_format == "pdf"`, uses ReportLab (`SimpleDocTemplate` + `Table` + vector `HorizontalBarChart` and timeline sequence `Drawing`) saved under `reports/`.

---

## 9. Database Design, Tables, and Relationships

All 19 tables are defined in `backend/app/models/entities.py` and versioned with Alembic (`b1815c160419` initial schema, `6c46164c80d2` model extra metrics, `07ff8f72a9a0` assistant structured payload).

| Table | Primary Key | Key Foreign Keys / Uniques | Purpose |
| :--- | :--- | :--- | :--- |
| `data_sources` | `id` | `name` (Unique) | Registered ingestion sources and default provenance |
| `dataset_imports` | `id` | FK `data_source_id -> data_sources.id` | Batch upload metadata, SHA-256 checksum, counts, `parsing_errors` JSON |
| `security_events` | `id` | `event_id` (Unique), FKs `import_id`, `source_id`, idx `dedup_hash` | Normalized UTC common-schema telemetry + `raw_event` & `normalized_event` JSON |
| `detection_rules` | `id` | `rule_id` (Unique) | Modular rule definitions, `enabled` toggle, thresholds, MITRE ID |
| `detections` | `id` | `detection_id` (Unique), `fingerprint` (Unique), FK `rule_id` | Triggered alerts with conditions, confidence, and `evidence_event_ids` |
| `correlations` | `id` | `correlation_id` (Unique), `fingerprint` (Unique) | Clustered event/detection groups, `correlation_score`, `contributing_factors` |
| `event_relationships` | `id` | FK `correlation_id -> correlations.id` | Directed pairwise edges between `source_event_id` and `target_event_id` |
| `incidents` | `id` | `incident_id` (Unique), FK `correlation_id -> correlations.id` | Investigation cases (`INC-XXXX`), status lifecycle, affected entities |
| `incident_events` | `id` | FKs `incident_id`, `event_id`, `detection_id`; Unique `(incident_id, event_id)` | M:N bridge between incidents and security events (`role`: trigger/context) |
| `incident_notes` | `id` | FK `incident_id -> incidents.id` | Analyst investigation notes |
| `incident_audits` | `id` | FK `incident_id -> incidents.id` | Immutable audit trail of creation, status transitions, and notes |
| `iocs` | `id` | FKs `source_event_id`, `incident_id`; Unique `(ioc_type, ioc_value, source_event_id)` | Validated indicators with private/internal scoping and extraction method |
| `mitre_techniques` | `id` | `technique_id` (Unique) | Local MITRE ATT&CK Enterprise reference definitions |
| `model_versions` | `id` | `version_id` (Unique) | Registered ML models, `artifact_path`, features, hyperparameters, `is_active` |
| `model_evaluations` | `id` | FK `model_version_id -> model_versions.id` | Test metrics, confusion matrix, per-class metrics, ROC/PR/feature importance JSON |
| `investigation_sessions` | `id` | `session_id` (Unique), FK `incident_id` | Investigation run header (`provider`, `model_name`) |
| `investigation_messages` | `id` | FK `session_id -> investigation_sessions.id` | Saved structured investigation report payload (`structured_payload` JSON) |
| `reports` | `id` | `report_id` (Unique), FK `incident_id` | Generated PDF/JSON report paths and summary snapshots |
| `app_settings` | `id` | `key` (Unique) | Persisted runtime detection and correlation JSON settings |

*(All 19 ORM tables in `entities.py` map 1:1 to relational tables managed via Alembic.)*

```mermaid
erDiagram
    data_sources ||--o{ dataset_imports : owns
    dataset_imports ||--o{ security_events : ingests
    data_sources ||--o{ security_events : provides
    detection_rules ||--o{ detections : triggers
    correlations ||--o{ event_relationships : contains
    correlations ||--o| incidents : creates
    incidents ||--o{ incident_events : links
    security_events ||--o{ incident_events : referenced_by
    incidents ||--o{ incident_notes : tracks
    incidents ||--o{ incident_audits : logs
    incidents ||--o{ iocs : associates
    security_events ||--o{ iocs : yields
    incidents ||--o{ investigation_sessions : investigated_in
    investigation_sessions ||--o{ investigation_messages : stores
    incidents ||--o{ reports : exports
    model_versions ||--o{ model_evaluations : measured_by
```

---

## 10. API Endpoints Reference

Verified against the active FastAPI router (`app.main.app`, 41 application endpoints):

| Group | Method & Path | Function |
| :--- | :--- | :--- |
| **Health** | `GET /api/health` | Returns DB connectivity, SQL dialect, active ML model ID, and local engine status |
| **Sources & Ingestion** | `GET /api/sources` | Lists supported source types, registered `DataSource`s, and event counts |
| | `GET /api/sources/imports` | Lists `DatasetImport` history, SHA-256 hashes, counts, and parsing error logs |
| | `POST /api/sources/upload` | Multipart file upload, validation, normalization, and optional auto-analysis |
| | `POST /api/sources/demo/load` | Ingests 10-event synthetic intrusion chain and runs detection/correlation/IOC pipeline |
| | `DELETE /api/sources/demo/clear` | Deletes synthetic lab records only (requires query param `confirm=true`) |
| **Events** | `GET /api/events` | Filtered, searched, paginated (`limit`, `offset`) list of normalized events |
| | `GET /api/events/{event_id}` | Full normalized event including original `raw_event` JSON |
| | `POST /api/events/{event_id}/ml-predict` | Runs trained ML flow prediction if compatible; returns `applicable: false` otherwise |
| **Detections** | `GET /api/detections` | Lists detections plus trend, severity, category, and top-rule analytics |
| | `GET /api/detections/rules` | Lists seeded detection rules and match counts |
| | `PATCH /api/detections/rules/{rule_id}` | Enables or disables a detection rule |
| | `POST /api/detections/run` | Manually runs the rule-based detection engine |
| **Correlations** | `GET /api/correlations` | Lists correlated clusters, scores, contributing factors, and linked entities |
| | `GET /api/correlations/{correlation_id}` | Returns correlation details plus full multi-entity relationship graph JSON |
| | `POST /api/correlations/run` | Manually executes Union-Find correlation clustering & incident grouping |
| **Incidents** | `GET /api/incidents` | Filterable, searchable, sortable, paginated incident queue |
| | `GET /api/incidents/{incident_id}` | Full case detail (detections, timeline, IOCs, MITRE, notes, audit log) |
| | `GET /api/incidents/{incident_id}/timeline` | Chronological incident timeline filterable by category and severity |
| | `GET /api/incidents/{incident_id}/graph` | Entity relationship graph for the selected incident |
| | `PATCH /api/incidents/{incident_id}/status` | Analyst status update with immutable audit entry |
| | `POST /api/incidents/{incident_id}/notes` | Appends analyst note and records audit entry |
| **IOCs & MITRE** | `GET /api/iocs` | Lists IOCs with trust-tier counts, type distribution, top indicators, and bipartite graph |
| | `POST /api/iocs/extract` | Re-runs IOC extraction across stored events |
| | `GET /api/mitre` | Returns Enterprise tactic matrix, rule coverage, detection counts, and supporting evidence |
| **Machine Learning** | `GET /api/ml/local-datasets` | Lists CSV files discovered in `MachineLearningCVE/` and `data/datasets/` |
| | `GET /api/ml/models` | Lists registered `ModelVersion`s, feature lists, evaluations, ROC/PR curves, and timings |
| | `POST /api/ml/train-cicids2017` | Trains and compares models across all discovered CIC-IDS2017 CSVs via chunking |
| | `POST /api/ml/train-local` | Trains a selected algorithm on a single local CSV dataset |
| | `POST /api/ml/train-csv` | Multipart upload and training on custom labelled network-flow CSVs |
| | `GET /api/ml/sample-flows/{filename}` | Samples real flow feature rows from a local CSV for live UI testing |
| | `POST /api/ml/predict-flow` | Runs inference on a submitted feature dictionary returning probabilities & feature weights |
| **Investigation** | `GET /api/assistant/status` | Reports local investigation engine readiness and active ML model details |
| | `POST /api/assistant/investigate` | Generates and persists a local evidence-grounded investigation report |
| | `GET /api/assistant/investigations/{incident_id}` | Lists saved investigation reports for an incident |
| **Reports** | `GET /api/reports` | Lists generated PDF and JSON report records |
| | `POST /api/reports/generate` | Builds and stores a 15-section JSON or ReportLab PDF report for an incident |
| | `GET /api/reports/{report_id}/download` | Streams the generated JSON or PDF file download |
| **Analytics & Settings** | `GET /api/analytics/overview` | Supplies Overview KPIs, time-series buckets (`minute`/`hour`/`day`), GeoIP summary, source health |
| | `GET /api/settings` | Retrieves runtime detection and correlation threshold configuration |
| | `PUT /api/settings` | Updates runtime detection and correlation parameters in `app_settings` |

---

## 11. Important Algorithms, Processing Logic, and Data Flow

1. **Deduplication Across Pipelines:**
   - *Event Ingestion:* SHA-256 over canonical fields (`source_type`, UTC timestamp, host, user, src/dst IPs, destination port, process name/command, category/action/outcome, dataset, provenance).
   - *ML Streaming Loader:* Per-row `pd.util.hash_pandas_object` computed chunk-by-chunk across `chunksize=50,000` batches before stratified splitting.
2. **Sliding-Window Brute Force (`RULE-AUTH-001`):** $O(N)$ two-pointer sweep per `(hostname, username, source_ip)` failure group sorting timestamps UTC ascending and checking span `<= window_seconds`.
3. **Union-Find Multi-Anchor Clustering (`correlation_engine.py`):** Path-compressed Disjoint Set Union merges detection pairs only within `window_seconds` and only when sharing corroborated entity tuples (preventing single-IP false merges across independent accounts/hosts), followed by $O(E^2)$ pairwise relationship weighting inside each cluster.
4. **Stratified 3-Way ML Model Selection:** Outer `StratifiedShuffleSplit` (80/20) holds out the final Test split completely untouched. Inner `StratifiedShuffleSplit` (75/25 of 80% -> 60/20/20 overall) produces Train and Validation splits. Feature variance filtering and median imputation fit solely on Train; Validation Macro F1 chooses between `RandomForestClassifier` and `ExtraTreesClassifier`.

---

## 12. Authentication, Authorization, and Security Mechanisms

- **User Authentication / RBAC Status (Explicit Gap):** Interactive user login, JWT/session authentication, and role-based access control (RBAC) are **not implemented** in this version. API routes are designed for single-host localhost research deployment with static `"analyst"` actor attribution defaults unless overridden in JSON bodies.
- **Implemented Defensive Controls:**
  - **CORS Restriction:** Allowed origins strictly controlled by `CORS_ORIGINS` (`http://localhost:5173`, `http://127.0.0.1:5173`).
  - **Upload Bounds & Path Containment:** File uploads capped by `MAX_UPLOAD_BYTES` (`314,572,800` bytes / 300 MiB), filenames sanitized with regex (`SAFE_FILENAME_RE`), and resolved save paths asserted to remain inside `data/imports/`.
  - **SQL Injection Prevention:** All queries use parameterized SQLAlchemy ORM expressions (`filter`, `ilike`, bound parameters); no raw user-concatenated SQL is executed.
  - **Untrusted Log Isolation & Zero Command Execution:** Uploaded logs are parsed purely in memory/Python without invoking shell subprocesses or automated OS firewall/blocking actions.
  - **Report XSS/XML Escaping:** ReportLab Paragraph builders escape `&`, `<`, and `>` characters via `esc()` before PDF rendering.
  - **Destructive Action Guard:** Clearing demonstration records requires explicit `confirm=true` on `DELETE /api/sources/demo/clear`.

---

## 13. External Integrations, Datasets, and Dependencies

- **External Cloud AI APIs:** **None.** All Hugging Face Inference Providers and Ollama client calls were removed; the investigation engine runs entirely offline in Python.
- **CIC-IDS2017 Dataset (`MachineLearningCVE/`):** Contains all 8 official CSV files totaling `2,830,743` raw rows (`~884 MB` total):
  - `Monday-WorkingHours.pcap_ISCX.csv` (176.9 MB)
  - `Tuesday-WorkingHours.pcap_ISCX.csv` (135.1 MB)
  - `Wednesday-workingHours.pcap_ISCX.csv` (225.2 MB)
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` (52.0 MB)
  - `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (83.1 MB)
  - `Friday-WorkingHours-Morning.pcap_ISCX.csv` (58.3 MB)
  - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (77.1 MB)
  - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (76.9 MB)
- **Optional GeoIP MMDB:** `geoip_service.py` checks the `GEOIP_MMDB_PATH` environment variable; when unset (default), private/RFC1918 and documentation test-net (`198.51.100.0/24`, `203.0.113.0/24`) IPs are accurately classified without fabricating coordinates, and `ThreatGeoMapSvg.tsx` displays an honest unconfigured state.

---

## 14. Main User Workflows (Input to Output)

```mermaid
sequenceDiagram
    actor Analyst
    participant UI as React Workbench
    participant API as FastAPI Backend
    participant Pipe as Detection + Correlation + IOC
    participant ML as CIC-IDS2017 Model
    participant DB as SQLite / PostgreSQL

    Analyst->>UI: Upload log file or Load Lab Scenario (/sources)
    UI->>API: POST /api/sources/upload or /demo/load
    API->>DB: Store DataSource, DatasetImport, normalized SecurityEvents
    API->>Pipe: Execute Detection -> Correlation -> IOC Pipeline
    Pipe->>DB: Persist Detections, Correlations, EventRelationships, Incidents, IOCs
    Analyst->>UI: Open Investigation Workspace (/investigation)
    UI->>API: GET /api/incidents/INC-0001 + /timeline + /graph
    Analyst->>UI: Update Status & Add Analyst Note
    UI->>API: PATCH /status & POST /notes (logs IncidentAudit)
    Analyst->>UI: Run Local Investigation (/assistant)
    UI->>API: GET /timeline -> GET /graph -> POST /api/assistant/investigate
    API->>ML: Check flow event compatibility / classify if applicable
    API->>DB: Save structured InvestigationSession & Message
    Analyst->>UI: Export Report (/reports or Assistant Export PDF)
    UI->>API: POST /api/reports/generate -> GET /download
```

1. **Telemetry Ingestion & Correlation:** Analyst uploads `.json`, `.csv`, `.log`, or `.txt` files on **Data Sources** (or triggers the synthetic lab scenario), inspects normalized/raw fields in **Event Explorer**, reviews triggered rule alerts on **Detections**, and examines entity relationships on **Correlation & Incidents**.
2. **Case Triage & Threat Intelligence:** Analyst updates incident lifecycle (`New` -> `Under Investigation` -> `Escalated` -> `Resolved` / `False Positive`), adds notes in **Investigation Workspace**, drills down into tactics on **MITRE ATT&CK & IOCs**, and exports a 15-section PDF/JSON report.
3. **Supervised ML Evaluation & Flow Prediction:** Analyst trains/compares Random Forest vs. Extra Trees across `MachineLearningCVE/*.csv` on **ML Evaluation**, inspects confusion matrices, OvR ROC/PR curves, excluded features, and tests live classification probabilities on sample network-flow rows.

---

## 15. Testing Mechanisms and Actual Test Coverage

### Backend Tests (`backend/.venv/Scripts/pytest.exe -v`)
All tests run against isolated temporary SQLite databases with foreign keys enabled (`backend/app/tests/conftest.py` using FastAPI `dependency_overrides[get_db]`):
1. `test_health_endpoint` (`test_health.py`) — Health payload, DB dialect, `ai_model` local readiness.
2. `test_json_parser_and_malformed_line_handling` (`test_parsers_normalization.py`) — NDJSON valid vs malformed line capture.
3. `test_csv_parser_with_optional_fields` (`test_parsers_normalization.py`) — Missing optional columns handled gracefully.
4. `test_linux_auth_and_syslog_parsers` (`test_parsers_normalization.py`) — SSH failure/success, sudo, and outbound syslog parsing.
5. `test_windows_event_parser` (`test_parsers_normalization.py`) — Windows JSON/CSV event mapping.
6. `test_detection_correlation_incident_timeline_ioc_mitre_flow` (`test_detection_correlation_incidents.py`) — Full detection/correlation/incident/timeline/IOC/MITRE integration chain.
7. `test_ml_flow_training_and_prediction_applicability` (`test_security_and_ml_flow.py`) — Training, zero train/test overlap, and compatible flow prediction.
8. `test_correlation_does_not_merge_unrelated_hosts_on_same_ip_only` (`test_security_and_ml_flow.py`) — Verifies anti-coincidence host/user isolation when sharing only source IP.
9. `test_end_to_end_demo_pipeline_ml_local_investigation_and_reports` (`test_ml_assistant_reports_e2e.py`) — Demo scenario -> overview KPIs -> CIC CSV training -> live flow prediction + auth rejection -> local investigation -> JSON/PDF generation -> demo clear confirmation check.
10. `test_visual_intelligence_backend_payloads` (`test_visual_intelligence_apis.py`) — Interval analytics, graph entities, MITRE matrix, IOC tiers, local CIC-IDS2017 CSV sampling and training (`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`).

*Latest observed run result:* **10 passed, 1 Starlette deprecation warning in 38.54s**.

### Frontend Tests & Build (`frontend/src/App.test.tsx`)
Uses Vitest (`jsdom` + `@testing-library/react`) with mocked `fetch` responses covering 5 UI integration specs:
1. Renders grouped navigation, verifies absence of `Backend Connected`, and renders Overview empty state without `Load Synthetic Lab Scenario` or `Provenance Notice`.
2. Navigates to **Investigation Workspace**, renders incident detections, and verifies `PATCH /status`.
3. Navigates to **MITRE ATT&CK & IOCs** and renders Enterprise matrix + supporting `evt-001` evidence.
4. Navigates to **AI Investigation** and renders visual summary, SVG Confidence Gauge (`92%`), observations vs hypotheses, and ensures `"No External API"` text is absent.
5. Navigates to **ML Evaluation** and verifies CIC-IDS2017 metrics render cleanly when `excluded_features` is a dictionary and `val_samples` is provided.

*Latest observed run results:* **5 passed (5)** in Vitest; `tsc -b && vite build` exited `0` (`dist/assets/index-CY6OnfL-.js` built cleanly).

---

## 16. Deployment Architecture and Execution Requirements

### Local Windows Startup (`scripts/start_local.ps1`)
1. Executes Alembic migrations (`backend\.venv\Scripts\alembic.exe upgrade head`) using `DATABASE_URL` from `.env` (`sqlite:///./data/secinvest.db` by default in `.env`).
2. Launches FastAPI backend via Uvicorn on `http://127.0.0.1:8000`.
3. Launches Vite development server on `http://127.0.0.1:5173`.

### Container Deployment (`docker-compose.yml` + `backend/Dockerfile`)
- Defines `postgres` (`postgres:16-alpine` on port `5432`) with healthcheck and `backend` container running `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000` with persistent volumes `./data`, `./reports`, `./ml`.
- **Configuration Drift Note:** `docker-compose.yml` and `.env.example` still contain legacy `OLLAMA_*` / `LOCAL_HF_*` environment variables that are ignored by `backend/app/core/config.py` (`extra="ignore"`), and `docker-compose.yml` does not include a separate frontend Nginx/Vite container service (frontend runs natively via Node/Vite or static build).

---

## 17. Actual Implementation Achievements and Limitations

### Verified Achievements
- Complete relational persistence across 19 ORM classes and 3 Alembic revisions.
- End-to-end ingestion, normalization, deduplication, detection, correlation, timeline, IOC, MITRE ATT&CK, local investigation synthesis, and ReportLab PDF/JSON reporting all connected to real database records.
- Real multi-file training across all 8 CIC-IDS2017 CSV files (`2,830,743` raw rows -> `308,381` duplicates removed -> `82,194` stratified rows at `max_per_class=12000`), persisting active winner `RandomForestClassifier` (`ml-rando-436d2472`, Val F1 `0.9164`, Test Acc `0.988`, Test Macro F1 `0.9264`, Test FPR `0.0008`, 67 features) over `ExtraTreesClassifier` (`ml-extra-0823c9c9`, Test Macro F1 `0.8598`).

### Verified Limitations & Incomplete Scope
1. **No User Authentication / RBAC:** Anyone on localhost with network access to ports `5173`/`8000` has full analyst control.
2. **File-Based Ingestion Only:** No live Windows Event Forwarding, Syslog UDP/TCP daemon listener, or OS endpoint agent is implemented.
3. **Host vs. Network Schema Disjointness:** The trained CIC-IDS2017 ML classifier only evaluates numeric network-flow feature vectors and explicitly rejects SSH/Windows endpoint logs.
4. **Rare Class Exclusion:** Minority CIC-IDS2017 classes with `< 5` deduplicated samples are excluded prior to 3-way stratified splitting and recorded in `excluded_rare_classes` rather than oversampled.
5. **GeoIP Lookup Library Unbundled:** `geoip_service.py` checks for an external MMDB path, but `geoip2` reader lookup is not wired into live IP resolution (`resolved_locations: 0`), so geographic markers remain empty unless implemented.
6. **Single-Bundle Vite Build Warning:** Production bundle JS (`~1,068 kB`) triggers Vite's 500 kB chunk warning due to Recharts + React Flow combined without route-level `React.lazy()` code splitting.

---

## 18. Possible Future Enhancements

1. **Authentication & Role-Based Access Control:** Add OAuth2/JWT login (`analyst`, `admin`, `auditor` roles) feeding real authenticated usernames into `IncidentAudit` and `IncidentNote`.
2. **Real-Time Telemetry Receivers:** Add optional Syslog UDP/TCP collector or local log-tailer worker feeding `ingest_content()`.
3. **Host-Based Anomaly Models:** Train dedicated sequence/NLP models on labelled host audit logs (e.g., LANL or ADFA-LD) alongside network-flow CIC-IDS2017 models.
4. **MaxMind GeoLite2 Integration:** Wire `geoip2.database.Reader` into `geoip_service.py` when `GEOIP_MMDB_PATH` is supplied, plus optional STIX/TAXII threat-feed validation.
5. **Frontend Code Splitting & Compose Service:** Add `React.lazy` per-route imports in `App.tsx` and add a `frontend` Nginx service to `docker-compose.yml`.

---

## Glossary of Technical Terms

- **Alembic:** Database schema migration tool for SQLAlchemy used to version structural changes under `backend/alembic/versions/`.
- **Anti-Leakage Split:** Ensuring duplicate removal happens prior to splitting and that preprocessing steps (median imputation, zero-variance column removal) compute parameters strictly on the training fold.
- **CIC-IDS2017 (`MachineLearningCVE`):** Public intrusion detection benchmark dataset from the Canadian Institute for Cybersecurity containing labeled network-flow CSVs (`BENIGN`, `DoS Hulk`, `PortScan`, `DDoS`, `FTP-Patator`, `SSH-Patator`, `Web Attack`, etc.).
- **Correlation Fingerprint (`SHA-256`):** Deterministic hash of sorted detection IDs and event IDs preventing duplicate correlation clusters on re-runs.
- **Deduplication Hash (`dedup_hash`):** Canonical SHA-256 hash of key normalized event attributes preventing duplicate ingestion of identical records.
- **IOC (Indicator of Compromise):** Observable artifact (IPv4, domain, URL, file hash, username, hostname, process name) scoped explicitly as internal/context vs external.
- **Macro F1-Score:** Unweighted arithmetic mean of F1-scores across all classes—used as the primary model-selection criterion so rare attack classes carry equal weight to majority `BENIGN` traffic.
- **MITRE ATT&CK Enterprise:** Standardized knowledge base mapping adversary tactics (e.g., Credential Access, Execution) and techniques (`T1110`, `T1078`, `T1059`, `T1003`, `T1071`).
- **Provenance:** Explicit metadata separating `real_import` logs from controlled `synthetic_lab` demonstration telemetry.
- **Schema Applicability Guard:** Runtime validation checking whether an event contains numeric network-flow features before running ML inference (`applicable: false` for host/auth events).
- **Union-Find (Disjoint Set Union):** Graph clustering algorithm merging correlated detection alerts sharing multi-entity anchors within the configured time window.
