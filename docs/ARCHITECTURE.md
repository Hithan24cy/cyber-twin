# CYBER TWIN — Architecture & Demonstration Guide

## 1. System Architecture
CYBER TWIN uses a three-tier event-driven architecture:
1. **Presentation Layer (React + TypeScript + Tailwind + React Flow + Recharts):**
   - Landing page, authenticated admin session, interactive topology canvas, live simulation console, AI workbench, defence validation comparator, threat ledger, and PDF/CSV report exporter.
2. **Application & Simulation Layer (FastAPI + NetworkX + WebSockets):**
   - `network_twin.py` models virtual hosts and connections as a NetworkX graph and computes shortest virtual attack paths and betweenness centrality chokepoints.
   - `attack_engine.py` executes asynchronous tick-by-tick simulated attacks (`brute_force`, `port_scan`, `ddos_traffic`, `data_exfiltration`) and broadcasts updates over `/ws/telemetry`.
3. **AI/ML & Persistence Layer (Scikit-learn + SQLAlchemy):**
   - `IsolationForest` (unsupervised anomaly detector fitted on normal baseline telemetry) + `RandomForestClassifier` (multi-class category classifier).
   - 11 relational tables stored in SQLite for local development (`DATABASE_URL` switchable to PostgreSQL).

## 2. Live Demonstration Walkthrough
1. Sign in with the local demo credentials (`admin@cybertwin.dev` / `CyberTwin!Demo2026`).
2. Inspect the **Command Dashboard** and notice seeded records are explicitly tagged `DEMO DATA`.
3. Open **Digital Twin Network** to view the virtual topology (`192.0.2.0/24`), add a new device, or click any node to inspect its status.
4. Open **Attack Simulation Lab**, pick **DDoS-Like Traffic Simulation** targeting `Web Application Server (192.0.2.20)`, and click **Start Simulation**. Watch live packets, risk scores, and WebSocket logs update every second.
5. Open **Defence Validation**, select that simulation session, apply **Rate Limiting**, and click **Apply & Validate Defence** to view the verified before-and-after risk reduction.
6. Open **Security Reports**, generate a PDF report, and download it.
