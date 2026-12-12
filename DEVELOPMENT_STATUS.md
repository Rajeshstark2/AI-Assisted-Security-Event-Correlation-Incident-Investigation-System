# Development Status — AI-Assisted Security Event Correlation & Incident Investigation System

Last Updated: 2026-12-11

## Environment Findings
- OS: Windows
- Python: 3.11.9 (`uv` available) — virtual environment at `backend/.venv` with `fastapi==0.115.6`, `scikit-learn==1.5.2`, `pandas==2.2.3`, `numpy==2.1.3`, `joblib==1.4.2`, `reportlab==4.2.5`, `pytest==8.3.4`
- Node.js: v22.13.0, npm: 11.0.0
- Git: 2.47.1
- Database: `.env` explicitly configures `sqlite:///./data/secinvest.db` for local execution (`docker-compose.yml` provides PostgreSQL 16 when Docker is available).
- External AI / Paid APIs: **Removed**. Zero external API tokens, zero Hugging Face Inference Providers, zero Ollama dependencies.
- Local Dataset Available: All 8 CIC-IDS2017 CSV files present in `MachineLearningCVE/` (2,830,743 total raw rows).

## Completed Enhancements
- [x] **CIC-IDS2017 Multi-File Preprocessing Pipeline (`backend/app/services/ml/ml_service.py`, `ml/training/train_cicids2017.py`):**
  - Chunked reader (`chunksize=50_000`, `latin-1`) across all 8 CSVs in `MachineLearningCVE/`.
  - Column whitespace canonicalization, duplicate `Fwd Header Length.1` column drop, Web Attack en-dash encoding cleanup, `NaN`/`Inf` cleaning, and stream hash deduplication (removed 308,381 exact duplicate rows; 82,194 stratified rows selected at `max_per_class=12000`).
  - Zero target/preprocessing leakage: zero-variance feature exclusion and `SimpleImputer(strategy="median")` fit exclusively on the training split after stratified 60% Train / 20% Validation / 20% Held-Out Test splitting (`train_test_overlap = 0`).
- [x] **Supervised Model Training & Selection:**
  - Trained and compared **RandomForestClassifier** (`ml-rando-436d2472`) vs. **ExtraTreesClassifier** (`ml-extra-0823c9c9`) on 67 retained numeric CIC-IDS2017 features:
    - **Winner (`RandomForestClassifier`, selected strictly by Validation Macro F1):** Val Macro F1 `0.9164`, Held-Out Test Accuracy `0.988`, Macro Precision `0.9474`, Macro Recall `0.9165`, Held-Out Macro F1 `0.9264`, Macro FPR `0.0008`, Train Time `2.407s`, Test Inference `200.39ms`.
    - **Comparison (`ExtraTreesClassifier`):** Val Macro F1 `0.8471`, Held-Out Test Accuracy `0.9794`, Macro Precision `0.8487`, Macro Recall `0.9266`, Held-Out Macro F1 `0.8598`, Macro FPR `0.0014`, Train Time `0.987s`, Test Inference `168.56ms`.
  - Saved `joblib` pipeline bundles and metadata under `ml/artifacts/`.
- [x] **Live Flow Prediction & Schema Applicability Guard:**
  - Added `POST /api/ml/predict-flow` and `GET /api/ml/sample-flows/{filename}` alongside `/api/events/{event_id}/ml-predict`.
  - Enforces compatibility: authentication and host endpoint logs explicitly return `applicable: false` rather than forcing predictions through a network-flow classifier.
- [x] **Local Evidence-Driven Investigation Engine (`backend/app/services/investigation/assistant_service.py`):**
  - Completely local Python analytical + ML engine producing structured incident reports (`local_evidence_investigation`): Executive Summary, Threat Classification, Severity Reasoning, Confidence Assessment, Chronological Attack Sequence, React Flow Entity Relationship Graph (`graph`), Confirmed DB Observations vs. Analytical Attack Hypotheses, Suspicious Activity & Rule Findings, MITRE ATT&CK Mappings, IOC Summary, Recommendations, and Evidence Gaps.
  - Every factual claim cites verified database `event_id`s; no generative LLM or external API calls are used.
- [x] **Frontend Pages & Visual Analytics (`MlEvaluationPage.tsx`, `AssistantPage.tsx`, `SettingsPage.tsx`, `AppLayout.tsx`):**
  - Removed all Hugging Face Settings inputs and error banners; retained `Security Event Correlation & Investigation` title and custom SVG `SystemBrandMark`.
  - Added multi-file CIC-IDS2017 training/comparison controls, Validation vs. Held-Out Test comparison table, timing metrics, and interactive Live Flow Classifier Tester in `/ml-evaluation`.
  - Updated `/assistant` to display Threat Classification, Severity Reasoning, Confidence Assessment, embedded `IncidentFlowGraph`, Confirmed Observations vs. Analytical Hypotheses, and clickable event inspection + PDF export.

## Verification Summary
- CIC-IDS2017 Multi-File CLI Training (`..\ml\training\train_cicids2017.py --max-per-class 12000`): Exited 0; persisted `ml-rando-436d2472` (active winner) and `ml-extra-0823c9c9` in `data/secinvest.db` and `ml/artifacts/`.
- Backend `pytest -v`: **10/10 tests passing** (`38.54s`), covering parsers, normalization, detection, correlation isolation, CIC-IDS2017 schema ML training/applicability, local `/api/ml/local-datasets` + `/api/ml/sample-flows/{filename}` + `/api/ml/train-local`, local `/api/assistant/investigate`, JSON/PDF report exports, and synthetic demo load/clear.
- Frontend `vitest run` (`4/4 tests passing`) + `tsc -b && vite build` clean.
- Live DB API check: `/api/health`, `/api/assistant/status`, and `/api/ml/models` verified connected and returning active `ml-rando-436d2472` (`external_api_used: false`).

## Known Limitations
- Very small minority CIC-IDS2017 classes with fewer than 5 unique rows after deduplication (or insufficient support across stratified 3-way splits) are excluded cleanly and documented inside `evaluation.extra_metrics.excluded_rare_classes` rather than fabricating synthetic oversampling records.
- GeoIP enrichment remains unconfigured without an external MMDB path (`GEOIP_MMDB_PATH`); private/RFC1918 and documentation test-net IPs are transparently excluded from coordinate mapping.
