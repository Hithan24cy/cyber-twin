# CYBER TWIN
**An AI-Driven Digital Twin Framework for Cyberattack Simulation, Early Threat Prediction, and Defence Validation**

> **Tagline:** *Simulate. Predict. Defend.*

CYBER TWIN creates an isolated virtual replica of a computer network where security administrators can model virtual topologies, run safe simulated cyberattacks strictly within RFC 5737 / private documentation ranges, detect statistical anomalies using **Isolation Forest** and **Random Forest** models, test defensive controls before deployment, and export PDF/CSV assessment reports.

---

## Core Workflow
`Simulate → Monitor → Detect → Predict Risk → Defend → Validate`

- **Strict Virtual Isolation:** All devices and simulated attack sources are validated against RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private lab ranges. Public IP scanning or live exploitation is blocked at the schema and API layer.
- **Transparent AI Risk Estimation:** Anomaly detection indicates statistical deviation from learned baseline traffic—not definitive proof of compromise. Risk scores (0–100) are computed deterministically from telemetry features and model outputs.

---

## Project Structure
```text
cyber-twin/
├── frontend/               # React + Vite + TypeScript + Tailwind + React Flow + Recharts
├── backend/                # FastAPI + SQLAlchemy + NetworkX + WebSockets + ReportLab
│   ├── app/
│   │   ├── ai/             # ThreatDetectionEngine (Isolation Forest + Random Forest)
│   │   ├── api/            # REST endpoints (auth, dashboard, network, simulations, ai, defence, reports)
│   │   ├── core/           # Settings & environment configuration
│   │   ├── database/       # SQLAlchemy session & demo seed initializer
│   │   ├── models/         # 11 relational tables (SQLite local / PostgreSQL-ready)
│   │   ├── schemas/        # Pydantic validation & RFC 5737 IP checks
│   │   ├── security/       # Bcrypt password hashing & JWT bearer protection
│   │   ├── services/       # Audit logger & PDF/CSV report generator
│   │   └── simulator/      # NetworkX twin graph & async WebSocket attack engine
│   └── tests/              # Automated Pytest integration suite
├── ml/
│   ├── datasets/           # Generated reproducible synthetic telemetry CSV
│   ├── training/           # train_models.py training & evaluation pipeline
│   ├── models/             # Serialized scaler, IsolationForest & RandomForest joblib files
│   └── evaluation/         # metrics.json evaluation summary
├── reports/                # Generated downloadable PDF and CSV security reports
├── docs/                   # Architecture & demonstration notes
├── .env.example
└── docker-compose.yml
```

---

## Windows 11 Local Setup (PowerShell)

### 1. Python Environment & Backend Dependencies
Open PowerShell in the project root (`d:\min project`):
```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```

### 2. Train the AI/ML Models
```powershell
.\backend\.venv\Scripts\python.exe ml\training\train_models.py
```
This generates `ml\datasets\cyber_twin_telemetry.csv`, trains the Isolation Forest & Random Forest models in `ml\models\`, and writes evaluation metrics to `ml\evaluation\metrics.json`.

### 3. Initialize Database & Start FastAPI Backend
*(Database tables and the local demo administrator account are initialized automatically on startup.)*
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
- Backend API Docs (Swagger UI): `http://127.0.0.1:8000/docs`

### 4. Install & Start the Frontend (New PowerShell Window)
```powershell
cd frontend
npm install
npm run dev
```
- Web Application URL: `http://localhost:5173`

### 5. Local Development Demo Account
On the Login page (`/login`), click **Use Demo Credentials** or enter:
- **Email:** `admin@cybertwin.dev`
- **Password:** `CyberTwin!Demo2026`

*(Seeded sample topology/baseline records are clearly labeled `DEMO DATA` in the UI.)*

---

## Running Automated Tests (PowerShell)

### Backend Pytest Suite
```powershell
.\backend\.venv\Scripts\pytest.exe backend\tests -v
```

### Frontend TypeScript & Production Build Check
```powershell
cd frontend
npm run build
```

---

## Stopping the Application
Press `Ctrl + C` in each PowerShell terminal running `uvicorn` and `vite`.
