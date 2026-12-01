<<<<<<< HEAD
# AlgoSafe — Privacy-First Hybrid Cloud & Edge AIOps Platform

**Autonomous Infrastructure Monitoring · Pre-flight Privacy Enforcement · Local Machine Learning · Root-Cause Analysis**  
*Supports Local Standalone Development & Live Public Cloud Deployment (PostgreSQL + Vercel/Render)*

[![Python Tests](https://img.shields.io/badge/pytest-311%20passed-brightgreen.svg)](tests/)
[![Frontend Tests](https://img.shields.io/badge/node%20test-34%20passed-brightgreen.svg)](frontend/)
[![Database Safety](https://img.shields.io/badge/DB%20Integrity-Preserved-blue.svg)](data/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## What is AlgoSafe?

AlgoSafe is a secure, privacy-preserving AIOps and observability platform engineered for high-security environments. It provides real-time system metrics collection, unsupervised Isolation Forest anomaly detection, multi-signal alert correlation, and policy-gated safe remediation.

AlgoSafe operates in **two seamless modes**:
1. **Local-First Standalone**: 100% offline, storing data in SQLite (`data/algosafe.db`) with zero external network dependencies.
2. **Hybrid Cloud & Edge**: Deployed to the cloud (Render/PostgreSQL + Vercel) while lightweight edge agents collect hardware telemetry, scrub secrets locally via the Privacy Gate, and stream sanitized metrics over authenticated HTTPS.

---

## System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                          Web User Interface                            │
│                 React 18 + Vite SPA (Deployed on Vercel)               │
│   - 10 Operational Views & Scenarios (A through H)                     │
│   - Scoped Role-Based Authentication (Judge / Admin)                   │
│   - Live Judge Scenario Demonstration Panel                            │
│   - Connected Agent Ledger & Token Generation                          │
└───────────────────────────────────▲────────────────────────────────────┘
                                    │ HTTPS (Bearer JWT)
┌───────────────────────────────────▼────────────────────────────────────┐
│                         Cloud REST API Engine                          │
│                   Flask + Gunicorn (Render / Docker)                   │
│   - Database Abstraction Layer (Transparent SQLite & PostgreSQL)       │
│   - Pure-Python HMAC-SHA256 JWTs & PBKDF2 Password Security            │
│   - In-Memory Sliding-Window Rate Limiter                              │
│   - OWASP Security Headers (Strict CSP, nosniff, DENY, no-store)       │
│   - Root-Cause Analysis (RCA) & 6-Cycle Recovery Correlation Engine   │
│   - Local Isolation Forest Telemetry Anomaly Detector                  │
└───────────────────▲───────────────────────────────▲────────────────────┘
                    │ SQL Queries                   │ Authenticated Telemetry
                    │ (? / %s)                      │ (X-Agent-Token + Allowlist)
┌───────────────────▼───────────────┐   ┌───────────┴────────────────────┐
│      Cloud Managed PostgreSQL /   │   │     AlgoSafe Edge Agent        │
│      Local Persistent SQLite DB   │   │  (Windows / Linux / macOS)     │
│   - Zero Leaks                    │   │   - Real psutil Hardware Stats │
│   - Schema & Data Preserved       │   │   - Pre-flight Privacy Gate    │
│   - Baseline SHA-256 Verified     │   │   - Persistent SQLite Outbox   │
└───────────────────────────────────┘   └────────────────────────────────┘
```

---

## 10 Operational Observability Sections

AlgoSafe satisfies all 8 End-to-End Evaluation Scenarios plus complete platform management:

| Tab / Scenario | Name | Key Guarantees & Features |
| :--- | :--- | :--- |
| **All Observability** | Master Dashboard | Real-time CPU, RAM, Disk, Network rates, historical charts, open alerts. |
| **Infrastructure** | Telemetry & Alerts | Live thresholds (CPU > 85%, RAM > 85%, Disk > 90%), collector heartbeat. |
| **AI Anomalies (E)** | Isolation Forest | Multi-variate divergence (+4.2σ CPU, +3.8σ Upload), contributor ranking. |
| **Incident RCA (F)** | Event Correlation | Signal clustering into root-cause incident; independent 6-cycle recovery. |
| **Privacy Center (A)** | Secret Scrubbing | Real-time redaction of API keys, JWTs, Bearer tokens; zero-credential audit ledger. |
| **SaaS Outbox (B)** | Resilient Delivery | Buffers telemetry locally in SQLite during upstream outage; exponential backoff. |
| **Security Events (C)**| Auth Pseudonyms | Repeated failed logins escalate risk to HIGH; HMAC user & IP pseudonymization. |
| **Latency Monitor (D)**| Network Probes | RTT measurement, baseline comparison (+235%), clear operational hypotheses. |
| **Remediation (H)** | Policy Engine | Blocks unsafe actions; models cgroup synthetic throttle dry-run & clean rollback. |
| **Agent Management** | Edge Fleet | Enrolls host agents via single-use tokens; heartbeat ledger; instant revocation. |

---

## Quick Start (Local Development)

### 1. Prerequisites
- **Python 3.9+** (`python --version`)
- **Node.js 18+** (`node --version`)

### 2. One-Click Windows Startup
Run the included PowerShell orchestration script:
```powershell
.\start_algosafe.ps1
```
This automatically starts:
- Flask REST API on `http://127.0.0.1:5000`
- React Vite Dashboard on `http://localhost:5173`
- Local Collector Agent monitoring your CPU/RAM/Disk/Network

### 3. Manual Startup

**Terminal 1 — REST API**:
```bash
python run_api.py
```

**Terminal 2 — Frontend**:
```bash
cd frontend
npm install
npm run dev
```

**Terminal 3 — Metric Collector**:
```bash
python main.py
```

---

## Fast Judge Evaluation (1-Click)

1. Open the web app at `http://localhost:5173` (or your public Vercel URL).
2. Click **"Sign In"** in the top-right header and select **"1-Click Sign in as Judge"** (or use your configured credentials).
3. Click the red **"Judge Demo"** button to open the **Demonstration Control Panel**.
4. Click **"Trigger Scenario X"** to execute any scenario (A through H) live against the isolated test engine.

---

## Cloud Deployment (Render + Vercel)

See [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md) for full instructions.

### 1. Backend on Render (Web Service + PostgreSQL)
1. Fork or push this repository to GitHub.
2. In Render, select **"New +"** $\to$ **"Blueprint"** and point to the repo. Render will automatically parse [`render.yaml`](render.yaml) to provision a managed PostgreSQL database and the Python Gunicorn web service.

### 2. Frontend on Vercel
1. Import the repository in Vercel.
2. Set Root Directory to `frontend`.
3. Set environment variable `VITE_API_URL` to your Render backend URL (e.g. `https://algosafe-api.onrender.com`).
4. Deploy!

### 3. Verify Deployment
Run the automated deployment checker:
```bash
python check_deployment.py --url https://your-backend.onrender.com
```

---

## Connecting an Edge Host Agent

To forward live physical machine metrics from your workstation to the cloud platform:

```powershell
# In Windows PowerShell:
.\start_agent.ps1 -CloudUrl "https://your-backend.onrender.com" -EnrollToken "enr_..."
```

Or via Python CLI:
```bash
python run_agent.py --cloud https://your-backend.onrender.com --enroll enr_...
```

The agent runs the **Pre-flight Privacy Gate** locally before forwarding. If network connectivity is lost, metrics are automatically queued in the local SQLite outbox and flushed upon reconnection.

---

## Automated Test Suites

### Backend Unit & Regression Suite (Pytest)
```bash
python -m pytest tests/
```
**Results**: **311 / 311 passed** across 18 test files (100% pass rate).

### Frontend Formatters & Transform Tests (Node.js ESM)
```bash
node frontend/test_frontend_logic.mjs
```
**Results**: **34 / 34 passed** (100% pass rate).

### End-to-End Evaluation Scenario Runner
```bash
python demo.py
```
**Results**: **8 / 8 Scenarios passed** with strict database preservation.

---

## Production Database Preservation Contract

AlgoSafe guarantees that historical metrics, alerts, anomalies, and incidents stored in `data/algosafe.db` are strictly protected:
- **Baseline SHA-256**: `8DE682398481B58B4748FC552D876E0EC4FFDD986253527EC515DC2E5EB32A99`
- All automated unit, integration, and scenario tests execute exclusively against `:memory:` or isolated temporary databases.
- After all 311 tests and 8 live scenarios, the database checksum is guaranteed identical.

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
#   a l g o s a f e  
 #   a l g o s a f e  
 
=======
# Algo
>>>>>>> 464e605f300f09fbe33612085c42c5dedd82e2d1
