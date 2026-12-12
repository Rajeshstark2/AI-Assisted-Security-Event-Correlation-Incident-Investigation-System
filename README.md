# AI-Assisted Security Event Correlation & Incident Investigation System

An integrated cybersecurity research workbench for multi-source security event ingestion, common-schema normalization, explainable rule-based threat detection, reproducible CIC-IDS2017 machine-learning network-flow classification, multi-factor alert correlation, chronological incident timeline reconstruction, IOC extraction, MITRE ATT&CK mapping, completely local evidence-driven incident investigation, and structured PDF/JSON report generation.

> **Research Scope & Integrity:** This system is an academic cybersecurity research implementation. It does not claim to replace commercial SIEM, EDR, or SOAR platforms, requires zero external paid APIs or cloud LLM keys, performs no automated blocking or remediation, clearly distinguishes real imported records from controlled synthetic laboratory scenarios, and preserves analyst authority over all incident classifications.

---

## Technology Stack

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Recharts, React Flow (`@xyflow/react`), Custom Inline SVG Diagrams, React Router, TanStack Query
- **Backend:** Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2.0, Alembic, ReportLab
- **Database:** PostgreSQL 16 (via Docker Compose for primary deployment) and explicit SQLite DSN support (`sqlite:///./data/secinvest.db`)
- **Machine Learning:** scikit-learn (`RandomForestClassifier`, `ExtraTreesClassifier`, `GradientBoostingClassifier`), pandas, NumPy, joblib
- **Local Investigation Intelligence:** Deterministic Python evidence-synthesis, rule + ML + correlation graph reasoning, and explainable hypothesis generation (100% local, no external LLM APIs)

---

## Project Structure

```text
.
├── backend/
│   ├── alembic/                # Database migrations
│   ├── app/
│   │   ├── api/routes/         # FastAPI endpoints (overview, events, sources, detections, correlations, incidents, timeline, iocs, mitre, ml, assistant, reports, settings, health)
│   │   ├── core/               # Settings & environment config
│   │   ├── database/           # SQLAlchemy engine & session management
│   │   ├── models/             # Relational ORM tables
│   │   ├── parsers/            # JSON, CSV, Linux auth/syslog, Windows event parsers
│   │   ├── services/           # Ingestion, normalization, detection, correlation,
│   │   │                       # incidents, timeline, IOC, MITRE, ML, local investigation, reporting, analytics
│   │   └── tests/              # Automated pytest unit, integration, and E2E suite
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   └── src/
│       ├── components/         # Original SVG symbols, badges, empty states
│       ├── diagrams/           # React Flow relationship graph, SVG correlation & geo maps
│       ├── layouts/            # Fixed research workbench shell
│       ├── pages/              # Overview, Events, Sources, Detections, Correlations, Investigation Workspace, MITRE & IOCs, ML Evaluation, Local AI Investigation, Reports, Settings
│       ├── services/           # Typed API client
│       └── types/              # TypeScript domain contracts
├── MachineLearningCVE/         # Official CIC-IDS2017 CSV files (8 files, 2.83M rows)
├── ml/training/                # Reproducible CLI training scripts (`train_cicids2017.py`, `train_baseline.py`)
├── ml/artifacts/               # Versioned joblib pipelines
├── data/samples/               # Sample auth.log and Windows event exports
├── docs/                       # Architecture, dataset guide, and demo instructions
├── scripts/                    # Local startup script (`start_local.ps1`)
├── docker-compose.yml
├── .env.example
└── DEVELOPMENT_STATUS.md
```

---

## Installation & Startup Commands

### 1. Environment Configuration

Copy `.env.example` to `.env` and adjust `DATABASE_URL` as needed:
```powershell
Copy-Item .env.example .env
```
- **PostgreSQL (Docker Compose primary target):**
  `DATABASE_URL=postgresql+psycopg://secinvest:secinvest_dev@localhost:5432/secinvest`
- **Local file SQLite (default in `.env.example`):**
  `DATABASE_URL=sqlite:///./data/secinvest.db`

### 2. Backend Setup (`Python 3.11+`) & Database Migrations

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
cd ..
```
*(Or using `uv`: `uv venv .venv --python 3.11` and `uv pip install --python .venv\Scripts\python.exe -r requirements.txt`.)*

### 3. (Optional) Train CIC-IDS2017 ML Models

Copy `MachineLearningCVE\` (all 8 CSVs) into the project root if setting up on a new machine, then run:
```powershell
cd backend
.\.venv\Scripts\python.exe ..\ml\training\train_cicids2017.py --max-per-class 12000
cd ..
```

### 4. Frontend Setup (`Node.js 20+`)

```powershell
cd frontend
npm install
cd ..
```

### 5. Start Both Backend & Frontend

```powershell
# Quick start via helper script:
.\scripts\start_local.ps1
```

Or run manually in two separate PowerShell terminals from the repository root:
- **Terminal 1 (Backend):** `cd backend; .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000`
- **Terminal 2 (Frontend):** `cd frontend; npm run dev`

Open `http://127.0.0.1:5173` in your browser.

---

## Key API Endpoints

- `GET /api/health` — Database connectivity & local ML/investigation engine availability.
- `GET /api/ml/local-datasets` — Lists detected CSV files under `MachineLearningCVE/` or `data/datasets/`.
- `POST /api/ml/train-cicids2017` — Runs chunked multi-file loading, 60/20/20 Train/Val/Test split, algorithm comparison, and persists winning model.
- `GET /api/ml/sample-flows/{filename}` & `POST /api/ml/predict-flow` — Real network-flow sampling and live probability + feature contribution inference.
- `POST /api/events/{event_id}/ml-predict` — Classifies compatible network-flow events; rejects non-flow auth/host logs cleanly (`applicable: false`).
- `GET /api/assistant/status` & `POST /api/assistant/investigate` — Runs deterministic local evidence, correlation, IOC, MITRE, and ML synthesis for a selected incident.

---

## Running Automated Tests

**Backend (`pytest`):**
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

**Frontend (`vitest` + TypeScript + Vite build):**
```powershell
cd frontend
npm test
npm run build
```

---

## Documentation

- [Technical Architecture](docs/ARCHITECTURE.md)
- [Dataset Preparation & ML Guide](docs/DATASET_PREPARATION.md)
- [Project Demonstration & Evaluation Guide](docs/DEMONSTRATION_GUIDE.md)
- [Development Status](DEVELOPMENT_STATUS.md)
