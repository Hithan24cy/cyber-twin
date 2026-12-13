# CYBER TWIN — User Manual & Operations Guide

> **Tagline:** *Simulate. Predict. Defend.*
> **Core Workflow:** `Simulate → Monitor → Detect → Predict Risk → Defend → Validate`

CYBER TWIN is an isolated virtual network cybersecurity platform. Every simulation runs exclusively inside virtual RFC 5737 / private lab subnets (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)—it never sends traffic to real public websites or external networks.

---

## 1. Starting the Application (Windows 11 PowerShell)

Open two PowerShell terminals in `d:\min project`:

**Terminal 1 — Backend API (port 8000):**
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — Frontend Web App (port 5173):**
```powershell
cd frontend
npm run dev
```

Open **`http://localhost:5173`** (or `http://127.0.0.1:5173`) in your browser.

---

## 2. Signing In

1. On the Landing Page (`/`), click **Start Simulation** or **Explore Dashboard** (or navigate to `/login`).
2. Use **Admin Sign In** or switch to **Create Account** to register a new administrator.
3. For local demonstration, click **Use Demo Credentials** to auto-fill:
   - **Email:** `admin@cybertwin.dev`
   - **Password:** `CyberTwin!Demo2026`
4. Click **Sign In to Command Center**.

---

## 3. Navigation & Module Guide

Once signed in, use the left sidebar to switch between the 8 modules:

### A. Command Dashboard (`/app/dashboard`)
Provides an executive overview of the active virtual network:
- **7 KPI Cards:** Virtual Devices, Active Links, Simulations Done, Anomalies, Critical Threats, Network Risk (`0–100`), and Defences Passed.
- **5 Live Charts:** Network Traffic Over Time, Simulations by Category, Threat Severity Distribution, Anomaly Detection History, and Defence Effectiveness Comparison.
- **Live Feeds:** Security Activity Feed and Administrator Audit Log.
- **DEMO DATA Badge:** Seeded baseline examples are explicitly tagged `DEMO DATA` so you can distinguish sample baseline records from live simulations you run.

### B. Digital Twin Network (`/app/topology`)
Interactive React Flow topology editor backed by NetworkX:
- **Color Indicators:**
  - **Green:** Normal virtual device
  - **Red:** Suspicious device (elevated risk from simulated attack or AI detection)
  - **Grey:** Isolated / quarantined device
- **Add Device:** Click **Add Device**, enter a name, select a type (`gateway`, `firewall`, `router`, `web_server`, `database_server`, `admin_workstation`, `client`), and enter a virtual IP (e.g., `192.0.2.60`). Public IPs are automatically blocked.
- **Connect Devices:** Drag from one node's right handle to another node's left handle, or click **Connect**.
- **Inspect / Edit / Delete:** Click any node to open the right-hand inspector panel, edit its name/IP/status, or delete it.
- **Save & Load Configurations:** Use **Save JSON** to export the topology and **Load JSON** to import a saved network configuration, or click **New Network** to create a fresh virtual twin.

### C. Attack Simulation Lab (`/app/simulations`)
Run controlled virtual cyberattack scenarios:
1. **Select Attack Scenario:**
   - **Brute-Force Login Simulation** (`brute_force`)
   - **Port Scanning Simulation** (`port_scan`)
   - **DDoS-Like Traffic Simulation** (`ddos_traffic`)
   - **Suspicious Data Transfer Simulation** (`data_exfiltration`)
2. **Select Target Virtual Device**, **Intensity** (`low`, `medium`, `high`, `critical`), and **Duration** (`5–30s`).
3. *(Optional)* Toggle pre-enabled defences (Rate Limiting, Firewall Filtering, Account Lockout, Traffic Filtering).
4. Click **Start Simulation**. Watch the progress bar, real-time telemetry chart, and live console log stream update every second via WebSockets. Use **Pause/Resume** or **Stop** at any time.
5. Click any past row in **Simulation History** to review its logs and summary.

### D. AI Threat Engine (`/app/ai-engine`)
Inspect and test the machine learning detection pipeline (**Isolation Forest** + **Random Forest Classifier**):
- **Load Sample Telemetry Profile:** Click presets (`Normal Traffic`, `Brute Force`, `Port Scan`, `DDoS Spike`, `Data Exfiltration`) or enter custom values (`Packet Rate`, `Failed Logins`, `Conn Freq`, `Unusual Ports`, `Data Volume`, `Session Freq`, `Deviation`).
- Click **Run AI Threat Analysis** to view:
  - **Estimated Risk Score (`0–100`)** and band (`0–29` Low, `30–59` Medium, `60–79` High, `80–100` Critical).
  - **Isolation Forest Anomaly Score (%)** — statistical deviation from baseline traffic.
  - **Random Forest Confidence (%)** — predicted attack-category probability.
  - **Suspicious Feature Explanation** and **Suggested Security Action**.
- Click **Retrain ML Models** to regenerate synthetic training data and re-evaluate model accuracy/F1 metrics.
- *Limitation:* Statistical anomaly detection highlights elevated risk and is not definitive proof of compromise.

### E. Defence Validation (`/app/defence`)
Prove whether a countermeasure works before trusting it:
1. Choose a **Detected Attack / Simulation Baseline** from the dropdown (or choose **Run Custom Attack Baseline**).
2. Select one of the **6 Defensive Mechanisms**:
   - **Rate Limiting**
   - **Firewall Filtering**
   - **Account Lockout Policy**
   - **Suspicious Device Isolation** *(quarantines the target node and blocks its virtual links)*
   - **Connection Restrictions**
   - **Deep Traffic Filtering**
3. Click **Apply & Validate Defence**. The engine re-runs the same attack conditions with the defence enabled and displays:
   - **Traffic (Before → After)** in `pkt/s`
   - **Blocked Requests** vs Total Requests
   - **Remaining Suspicious Activity (%)**
   - **Server Load (Before → After)**
   - **Defence Effectiveness (%)**, **Risk Reduction**, **Verdict**, and a side-by-side comparison bar chart.
4. If you isolated a device, click **Restore [Device Name]** in the Quarantined Virtual Nodes banner to bring it back online.

### F. Threat Intelligence (`/app/threats`)
Review all recorded anomalies and alerts:
- Filter by keyword, **Severity** (`Critical`, `High`, `Medium`, `Low`), or **Attack Type**.
- Click any row to inspect feature evidence and recommended actions.
- Click **Mark Investigated** or **Mark Mitigated** (marking mitigated resets a suspicious device back to normal).
- Click **Export Events CSV** to download filtered threat events.

### G. Security Reports (`/app/reports`)
Export audit-ready documentation:
1. Enter a **Report Title**.
2. Choose **PDF (With Embedded Charts)** or **CSV (Structured Tables)**.
3. Click **Generate Report**, then click **Download PDF** or **Download CSV** in the archive list.

### H. Settings (`/app/settings`)
Manage your administrator profile, theme preference, threat notifications, and inspect database health (`SQLite` / `PostgreSQL`-ready) and simulation isolation policy.

### I. Adaptive Network Builder & Live Demo (`/app/builder`)
Build, import, or discover topologies visually and execute the full end-to-end live demonstration:
1. **3 Input Modes:**
   - **Manual Network Mode:** Drag and drop any of the 8 device types (`Router`, `Firewall`, `Switch`, `Server`, `Desktop PC`, `Laptop`, `Database`, `Access Point`) onto the React Flow canvas and wire connections visually.
   - **Import Network Mode:** Upload `.json` or `.csv` topology files (with downloadable sample CSV) to auto-generate a Digital Twin.
   - **Live Discovery Mode:** Run the authorized local Python discovery agent (`discovery_agent/local_discovery.py` using ARP / SNMP / authorized inventory) or trigger local ARP discovery directly. Discovered (`DISC`), Imported (`IMP`), and Simulated (`SIM`) devices are tagged separately.
2. **Preconfigured Live Demo Network:** Click **Load Demo Network (192.168.1.x)** to spawn `Router R1` (`192.168.1.1`), `Firewall FW1` (`192.168.1.2`), `PC-01`–`PC-05` (`192.168.1.10`–`14`), and `Server-01` (`192.168.1.100`) with seeded vulnerabilities and a suspicious traffic scenario on `PC-04`.
3. **Full Workflow:** Click **FULL NETWORK SECURITY SCAN** → run a **Virtual Attack Simulation** → click **AUTO FIX & PROTECT** (requires approval) → click **VERIFY NETWORK SECURITY** → download the final **Report PDF**.

---

## 4. Recommended Live Demo Flow (3 Minutes)
1. **Sign In** with `admin@cybertwin.dev` / `CyberTwin!Demo2026`.
2. Open **Digital Twin Network** (`/app/topology`) to show the virtual enterprise network (`192.0.2.0/24`).
3. Open **Attack Simulation Lab** (`/app/simulations`), run a 10s **DDoS-Like Traffic Simulation** against `Web Application Server (192.0.2.20)`, and watch live risk & traffic spike.
4. Switch briefly to **Digital Twin Network** to see `Web Application Server` flagged in **Red (Suspicious)**, or inspect the new alert in **Threat Intelligence** (`/app/threats`).
5. Open **Defence Validation** (`/app/defence`), select that simulation, choose **Rate Limiting** or **Deep Traffic Filtering**, and click **Apply & Validate Defence** to demonstrate the quantified before-and-after risk drop.
6. Open **Security Reports** (`/app/reports`), generate a **PDF**, and download it.
