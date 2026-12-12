# Technical Architecture

## 1. End-to-End Processing Pipeline

1. **Collection & Validation (`app/services/ingestion/ingestion_service.py`)**
   - Accepts file uploads up to `MAX_UPLOAD_BYTES` (300 MiB default), sanitizes filenames, verifies path containment inside `data/imports/`, computes SHA-256 checksums, and records `DataSource` and `DatasetImport` metadata.
   - Never silently discards malformed lines: every rejected record's line number, error reason, and bounded raw snippet is persisted in `DatasetImport.parsing_errors`.
   - Deduplicates identical normalized events via `dedup_hash` (SHA-256 of canonical event attributes).

2. **Common Event Normalization (`app/services/normalization/normalizer.py`)**
   - Converts JSON/NDJSON, CSV, Linux `auth.log`, Linux `syslog`, Windows JSON/CSV exports, and controlled synthetic lab events into `SecurityEvent`.
   - Converts all timestamps to UTC (`DateTime(timezone=True)`), maps severities into `{critical, high, medium, low, info}`, preserves optional missing fields cleanly, and retains the original `raw_event` JSON for auditability.

3. **Rule-Based Detection Engine (`app/services/detection/detection_engine.py`)**
   - Modular rule definitions stored in `detection_rules`:
     - `RULE-AUTH-001`: Repeated failed authentication attempts grouped by `(host, username, source_ip)` within configurable sliding window (`T1110`).
     - `RULE-AUTH-002`: Successful authentication following repeated failures (`T1078`).
     - `RULE-PROC-001`: Suspicious interpreter/script execution flags (`T1059`).
     - `RULE-CMD-001`: Sensitive credential-store / elevation targets without flagging routine benign admin commands (`T1003`).
     - `RULE-NET-001`: Outbound connections to non-RFC1918 external IPs paired with flagged ports, high byte volume, or interpreter processes (`T1071`).
   - Deterministic `fingerprint` prevents duplicate detections on re-evaluation.

4. **Explainable Correlation & Incident Grouping (`app/services/correlation/correlation_engine.py`)**
   - Clusters related detections inside `window_seconds` only when corroborated by multi-entity anchors (e.g., `host + user`, `host + src_ip`, `user + src_ip`, or cross-stage progression on the same host)—never grouping unrelated hosts solely because they share an IP.
   - Records pairwise `EventRelationship` edges (`shared_username`, `shared_hostname`, `shared_source_ip`, `post_auth_activity`) and computes a weighted `correlation_score` with explicit `contributing_factors`.
   - Creates `Incident` cases (`New`, `Under Investigation`, `Escalated`, `Resolved`, `False Positive`), `IncidentEvent` links, and immutable `IncidentAudit` records.

5. **Investigation Layer**
   - **Chronological Timeline (`timeline_service.py`):** Ordered solely from persisted `SecurityEvent` records linked to an incident, with raw-event inspection and category/severity filters.
   - **IOC Extraction (`ioc_extractor.py`):** Extracts validated IPv4, domain, URL, MD5/SHA1/SHA256, username, hostname, and process indicators while separating RFC1918/local/internal entities from external indicators.
   - **MITRE ATT&CK (`mitre_service.py`):** Maps rule detections to reference techniques as candidate indicators requiring analyst verification.
   - **Reporting (`report_service.py`):** Generates 15-section structured JSON and ReportLab PDF reports strictly from database records.

6. **Local CIC-IDS2017 Machine Learning Pipeline (`app/services/ml/ml_service.py` & `ml/training/train_cicids2017.py`)**
   - Reads all CSV files in `MachineLearningCVE/` in 50,000-row Latin-1 chunks, normalizes header whitespace, drops duplicate `Fwd Header Length.1`, cleans Web Attack en-dash encoding, converts `Inf` to `NaN`, and deduplicates streams before splitting.
   - Performs stratified **60% Train / 20% Validation / 20% Held-Out Test** splitting with zero overlap (`train_test_overlap = 0`).
   - Drops zero-variance features and fits `SimpleImputer(strategy="median")` exclusively on training data to prevent leakage.
   - Trains and compares `RandomForestClassifier` vs. `ExtraTreesClassifier` (and supports `GradientBoostingClassifier`), selecting the active deployed model solely by **Validation Macro F1**.
   - Persists `joblib` pipelines and reports held-out Test metrics (Accuracy, Macro Precision/Recall/F1, Macro FPR, Confusion Matrix, ROC/PR curves, Feature Importance, Training Time, Inference Time).
   - Explicitly refuses to apply network-flow models to incompatible host/authentication logs (`applicable: false`).

7. **Local Analytical & ML Investigation Engine (`app/services/investigation/assistant_service.py`)**
   - Operates 100% locally with zero external cloud/LLM API calls or paid tokens.
   - Retrieves verified incident events, detections, correlation score/factors, entity graph topology, IOCs, MITRE ATT&CK mappings, and schema-checked ML network-flow classifications.
   - Produces structured investigation reports separating **Confirmed Observations** (backed by exact DB `event_id`s) from **Analytical Attack Hypotheses** (backed by rule/correlation reasoning), alongside threat classification, severity reasoning, confidence assessment, recommended actions, and evidence limitations.
