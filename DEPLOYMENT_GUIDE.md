# AlgoSafe — Live Cloud & Hybrid Edge Deployment Guide

This guide provides end-to-end instructions for deploying AlgoSafe as a publicly accessible, production-ready, hybrid cloud-and-edge AIOps web application for hackathon judges and evaluation teams.

---

## Architecture Overview

AlgoSafe operates in a **Hybrid Edge + Cloud** topology:

```
┌───────────────────────────────────────────────┐
│              Browser Client                   │
│   React 18 + Vite SPA (Hosted on Vercel)      │
│   - 10 Operational Views & Scenarios          │
│   - 1-Click Judge & Admin Login               │
│   - Interactive Judge Scenario Controller     │
│   - Agent Ledger & Live Enrollment UI         │
└───────────────────────▲───────────────────────┘
                        │ HTTPS / REST API
┌───────────────────────▼───────────────────────┐
│            Cloud REST API Engine              │
│       Flask + Gunicorn (Render / Docker)      │
│   - Database Abstraction Layer (SQLite/PG)    │
│   - Pure-Python HMAC-SHA256 JWT & PBKDF2 Auth │
│   - In-Memory Sliding-Window Rate Limiting    │
│   - OWASP Security Headers (CSP, nosniff)     │
│   - Root-Cause Analysis & 6-Cycle Recovery    │
│   - Isolation Forest Anomaly Detection        │
└───────────▲───────────────────────────▲───────┘
            │ SQL Queries               │ Authenticated Ingestion
            │ (? / %s)                  │ (X-Agent-Token + Privacy Gate)
┌───────────▼───────────┐   ┌───────────┴───────────────┐
│ Managed PostgreSQL /  │   │  AlgoSafe Edge Agent      │
│ Persistent SQLite DB  │   │  (Local Host / Windows)   │
│ - Zero Leaks          │   │  - psutil OS Telemetry    │
│ - Atomicity           │   │  - Pre-flight Privacy Gate│
│ - Strict Preservation │   │  - Persistent Outbox      │
└───────────────────────┘   └───────────────────────────┘
```

---

## 1. Fast Judge Evaluation (1-Click)

Judges can evaluate AlgoSafe in **under 2 minutes** without installing any local software:

1. **Open Frontend Web Application**: Navigate to the deployed Vercel URL (or `http://localhost:5173` in local dev).
2. **Sign In as Judge**: Click **"Sign In"** in the top navigation bar, then click **"1-Click Sign in as Judge"** (or use the configured judge credentials).
3. **Launch Demonstration Panel**: Click the glowing red **"Judge Demo"** button in the header.
4. **Trigger Any Scenario (A through H)**: Click **"Trigger Scenario X"** to execute live synthetic tests against the isolated engine and observe the immediate real-time output.
5. **Inspect Tabs**: Explore the 10 dedicated scenario tabs:
   - **All Observability**: Live system metrics, charts, and open alerts.
   - **AI Anomalies**: Isolation Forest unsupervised divergence analysis.
   - **Incident RCA**: Grouped multi-signal incidents and 6-cycle clean recovery.
   - **Privacy Center (Scenario A)**: Live secret redaction and zero-credential audit ledger.
   - **SaaS Outbox (Scenario B)**: Resilient offline buffering and flush mechanics.
   - **Security Events (Scenario C)**: Failed logins risk escalation and HMAC pseudonymization.
   - **Network Latency (Scenario D)**: Deviation comparison and operational hypothesis.
   - **Remediation (Scenario H)**: Safety policy gating and dry-run cgroup simulation.
   - **Agent Management**: Connected edge host agents, heartbeat monitors, and revocation controls.

---

## 2. Cloud Deployment (Render + Vercel)

### Backend Deployment on Render (Web Service + PostgreSQL)

Render provides a free tier suitable for running Python web services and managed PostgreSQL databases.

1. **Fork or Push** the AlgoSafe repository to GitHub.
2. Log in to [Render Dashboard](https://dashboard.render.com/) and click **"New +"** $\to$ **"Blueprint"**.
3. Select your GitHub repository. Render automatically reads [`render.yaml`](./render.yaml).
4. Render will provision:
   - **`algosafe-db`**: Free managed PostgreSQL database.
   - **`algosafe-api`**: Python web service running `gunicorn "api.app:create_app()"`.
5. Environment variables auto-configured by the blueprint:
   - `DATABASE_URL`: Automatically populated from `algosafe-db`.
   - `ENV`: `production`
   - `FLASK_ENV`: `production`
   - `SECRET_KEY`: Automatically generated cryptographically secure string.
   - `CORS_ALLOWED_ORIGINS`: `*` (or lock down to your Vercel domain).
6. Note your live backend URL (e.g. `https://algosafe-api.onrender.com`).

### Frontend Deployment on Vercel

1. Log in to [Vercel](https://vercel.com/) and click **"Add New Project"**.
2. Import the GitHub repository.
3. Configure project settings:
   - **Framework Preset**: `Vite`
   - **Root Directory**: `frontend`
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
4. Add Environment Variable:
   - `VITE_API_URL` = `https://your-algosafe-api.onrender.com`
5. Click **"Deploy"**. Vercel will build the React SPA and serve it globally with edge CDN caching.

---

## 3. Containerized Deployment (Docker)

To run the entire AlgoSafe backend in Docker:

```bash
# Build the container image
docker build -t algosafe-api:latest .

# Run container (SQLite local mode)
docker run -d -p 5000:5000 \
  -e ENV=production \
  -e SECRET_KEY="your-production-secret-key" \
  --name algosafe-backend \
  algosafe-api:latest

# Or run with external PostgreSQL
docker run -d -p 5000:5000 \
  -e ENV=production \
  -e DATABASE_URL="postgresql://user:pass@postgres-host:5432/algosafe" \
  -e SECRET_KEY="your-production-secret-key" \
  --name algosafe-backend \
  algosafe-api:latest
```

Verify deployment health:
```bash
curl http://localhost:5000/api/health
```

---

## 4. Edge Agent Execution (Streaming Real Machine Metrics)

To connect a real physical or virtual host (Windows, Linux, macOS) to the Cloud AlgoSafe Platform:

### On Windows (PowerShell)

1. In the Web Dashboard, sign in as **Admin** (using your configured `ADMIN_PASSWORD`).
2. Go to the **Agent Management** tab and click **"Enroll New Agent"**.
3. Copy the generated single-use enrollment token (e.g., `enr_...`).
4. On your Windows host, open PowerShell in the project directory and run:
   ```powershell
   .\start_agent.ps1 -CloudUrl "https://your-algosafe-api.onrender.com" -EnrollToken "enr_..."
   ```
5. The agent will:
   - Authenticate with the Cloud backend.
   - Securely receive a revocable agent token (`agt_...`) and save credentials in `data/agent_credentials.json`.
   - Sample CPU, RAM, disk, and network stats via `psutil` every 5 seconds.
   - Run the Pre-flight Privacy Gate before transmission.
   - Forward sanitized telemetry over HTTPS.
   - Buffer in local SQLite outbox if network connectivity drops.

### On Linux / macOS (Python CLI)

```bash
# 1. Install edge dependencies
pip install psutil requests

# 2. Enroll and start forwarding
python run_agent.py \
  --cloud https://your-algosafe-api.onrender.com \
  --enroll enr_YOUR_SINGLE_USE_TOKEN \
  --interval 5
```

---

## 5. Local Standalone Execution (Offline Dev / Demo)

AlgoSafe can also run completely offline on a single machine:

```powershell
# 1. Start the Flask REST API (in terminal 1)
python run_api.py

# 2. Start the React Frontend (in terminal 2)
cd frontend
npm run dev

# 3. Start the Local Metric Collector (in terminal 3)
python main.py
```

Open `http://localhost:5173` in your browser.

---

## 6. Pre-Deployment Verification

Before presenting to judges, run the built-in deployment checker:

```bash
# Validate local environment and build assets
python check_deployment.py

# Validate live cloud deployment
python check_deployment.py --url https://your-algosafe-api.onrender.com
```

Expected output:
```
[PASS] Python Version >= 3.9
[PASS] Dependency: psutil
[PASS] Dependency: flask
[PASS] Dependency: flask_cors
[PASS] Dependency: sklearn
[PASS] Dependency: numpy
[PASS] Dependency: requests
[PASS] Database Connection & Integrity Verified
[PASS] Table schema: metrics, alerts, ai_anomalies, incidents, ...
[PASS] JWT Token Generation & Pure-Python Decoding
[PASS] PBKDF2 Password Hashing & Verification
[PASS] Sliding-Window Rate Limiter Enforcement
[PASS] Privacy Scanner: Secret Token Detection & Redaction
[PASS] Agent Strict Privacy Gate Allowlist Verification
[PASS] Vite Production Dist Built
[SUCCESS] AlgoSafe is 100% READY FOR DEPLOYMENT AND JUDGE EVALUATION!
```

---

## 7. Configuration Reference Table

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `ENV` | `development` | Environment mode (`development`, `production`, `testing`) |
| `DATABASE_URL` | *None* | PostgreSQL URI; if unset, falls back to local SQLite |
| `SQLITE_PATH` | `data/algosafe.db` | Local SQLite database file path |
| `PORT` | `5000` | Port for the REST API server |
| `HOST` | `0.0.0.0` | Network interface binding |
| `SECRET_KEY` | *auto* | Secret key for JWT signature and HMAC password hashing |
| `CORS_ALLOWED_ORIGINS` | `*` | Comma-separated list of allowed frontend origins |
| `RATE_LIMIT_PER_MINUTE`| `120` | Max API requests per IP per minute |
| `AGENT_TIMEOUT_SECONDS`| `30` | Inactivity threshold before marking agent offline |
| `VITE_API_URL` | *relative* | Backend URL used by the React client |

---

## 8. User Accounts & Production Credential Security

AlgoSafe implements environment-driven credential management:

- **Production Mode (`ENV=production` or `FLASK_ENV=production`)**:
  * Default passwords are **never** seeded.
  * The administrator credential is set via the `ADMIN_PASSWORD` environment variable.
  * If `ADMIN_PASSWORD` is unset on first launch, a cryptographically secure 24-character random password is generated and printed to the server startup log once.
  * The `judge` account is only created if `JUDGE_PASSWORD` is explicitly configured by the administrator.
  * Demo 1-click evaluation is disabled by default in production; sign-in requires explicitly provisioned credentials.

- **Development / Evaluation Mode (`ENV=development`)**:
  * For local testing and rapid hackathon demo setups, standard development accounts are initialized if unset:

| Username | Dev Password | Role | Capabilities |
| :--- | :--- | :--- | :--- |
| **`judge`** | `algosafe_judge_2026` *(dev only)* | `judge` | Execute demo scenarios A-H (isolated), review all observability data |
| **`admin`** | `AdminSecureAIOps2026!` *(dev only)* | `admin` | Issue agent enrollment tokens, revoke agents, approve remediations, configure system |
