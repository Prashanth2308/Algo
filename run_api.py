"""
AlgoSafe — run_api.py
Entry point for the AlgoSafe Phase 2A local REST API.

HOW TO RUN:
    python run_api.py

WHAT IT DOES:
    - Starts the Flask REST API on http://127.0.0.1:5000
    - Strictly bound to localhost (127.0.0.1) — never exposed to external networks
    - Exposes existing SQLite data from data/algosafe.db in read-only mode
    - Provides endpoints for health, metrics history, and alerts

HOW IT RUNS ALONGSIDE PHASE 1:
    - Terminal 1: python main.py     (collector agent writes to data/algosafe.db every 5s)
    - Terminal 2: python run_api.py  (REST API reads from data/algosafe.db on request)
"""

from api.app import create_app


def main():
    app = create_app()
    print("=========================================================")
    print(" AlgoSafe Local REST API (Phase 2A)")
    print(" Serving at: http://127.0.0.1:5000")
    print(" Access strictly restricted to localhost.")
    print(" Press Ctrl+C to stop.")
    print("=========================================================")
    # Strictly bind to 127.0.0.1, debug disabled for safe production/local execution
    app.run(host="127.0.0.1", port=5000, debug=False)


if __name__ == "__main__":
    main()
