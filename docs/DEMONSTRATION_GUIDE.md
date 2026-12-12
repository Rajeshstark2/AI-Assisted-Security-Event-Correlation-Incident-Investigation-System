# Project Demonstration & Technical Evaluation Guide

Follow this end-to-end walkthrough to demonstrate every implemented capability locally:

1. **Verify Health & Local Engines:**
   - Start backend (`cd backend; .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000`) and frontend (`cd frontend; npm run dev`).
   - Confirm the top bar shows **Backend Connected** and the sidebar displays the active SQLite/PostgreSQL dialect and **AI Model: ready** (zero external API dependency).

2. **Load Controlled Synthetic Laboratory Scenario (or Import Sample Files):**
   - Open **Data Sources** (`/sources`) or **Overview** (`/`).
   - Click **Load Synthetic Lab Scenario** (or upload `data/samples/sample_auth.log` as `linux_auth` and `data/samples/sample_windows_events.json` as `windows_event`).
   - Observe the provenance banner clearly distinguishing `SYNTHETIC LAB` records from `REAL IMPORT` data.

3. **Inspect Normalized Events & Schema Applicability Guard:**
   - Open **Event Explorer** (`/events`), filter by category (`authentication`, `process`, `command`, `network`), and click any row to inspect the normalized schema alongside the original `raw_event`.
   - Click **Check ML Prediction** on an authentication event to verify that the system refuses to force a CIC-IDS2017 network-flow ML prediction onto incompatible host logs (`applicable: false`).

4. **Review Rule-Based Detections & Correlated Incident Workspace:**
   - Open **Detections** (`/detections`) to inspect triggered conditions, confidence scores, MITRE ATT&CK references, and evidence event IDs (`RULE-AUTH-001`, `RULE-AUTH-002`, `RULE-PROC-001`, `RULE-CMD-001`, `RULE-NET-001`).
   - Open **Correlation & Incidents** (`/correlations` / `/incidents`) to inspect weighted contributing factors, update incident status, add analyst notes, and review the immutable audit log.
   - Open **Investigation Workspace** (`/investigation`) to inspect the chronological attack timeline and interactive React Flow entity relationship graph.

5. **Inspect MITRE ATT&CK & IOC Explorer:**
   - Open **MITRE ATT&CK & IOCs** (`/threat-intel`) to browse detected Enterprise tactics/techniques and private vs. external indicator classifications.

6. **CIC-IDS2017 ML Training, Comparison & Live Flow Prediction:**
   - Open **ML Evaluation** (`/ml-evaluation`).
   - Select **RandomForestClassifier** and **ExtraTreesClassifier** and click **Train & Compare on All CIC-IDS2017 CSVs** to run the real multi-file pipeline across `MachineLearningCVE/`.
   - Inspect the Validation Macro F1 winner selection table, excluded zero-variance features, leakage check (`Overlap=0`), confusion matrix heatmap, ROC/PR curves, and feature importances.
   - Use **Live Network-Flow Prediction** at the bottom of the page to load real CIC-IDS2017 flow rows and inspect live class probabilities and top contributing features.

7. **Local Analytical & ML Investigation Report & PDF Export:**
   - Open **AI Investigation** (`/assistant`).
   - Select the active incident and click **Run Local Investigation** (100% local analytical + ML engine, zero external API calls).
   - Inspect Executive Summary, Threat Classification, Severity & Correlation Reasoning, Attack Sequence Track, embedded Entity Relationship Graph, Confirmed Database Observations vs. Analytical Attack Hypotheses, clickable `evt-...` raw log evidence chips, MITRE ATT&CK & IOC breakdowns, and click **Export PDF**.

8. **Export Structured Investigation Reports:**
   - Open **Reports** (`/reports`) to generate, preview, and download formal **PDF** and **JSON** investigation reports directly from verified database records.
