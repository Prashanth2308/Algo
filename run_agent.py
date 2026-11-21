"""
AlgoSafe — run_agent.py
Entry point to run the AlgoSafe Local Monitoring Agent.

Usage:
  # Local-only mode (identical to main.py):
  python run_agent.py

  # Cloud-forwarding mode (sends to public HTTPS cloud backend):
  python run_agent.py --cloud https://algosafe-api.onrender.com --token agt_your_token

  # Auto-enrollment mode with single-use enrollment token:
  python run_agent.py --cloud https://algosafe-api.onrender.com --enroll enr_token_from_dashboard
"""

import sys
import argparse
from local_collector.agent import AlgoSafeAgent


def main():
    parser = argparse.ArgumentParser(description="AlgoSafe Local Monitoring Agent")
    parser.add_argument("--cloud", type=str, default=None, help="Cloud API URL (e.g. https://algosafe-api.onrender.com)")
    parser.add_argument("--token", type=str, default=None, help="Agent authentication token (X-Agent-Token)")
    parser.add_argument("--enroll", type=str, default=None, help="Single-use admin enrollment token")
    parser.add_argument("--interval", type=float, default=5.0, help="Collection interval in seconds (default: 5.0)")
    args = parser.parse_args()

    agent = AlgoSafeAgent(
        cloud_url=args.cloud,
        agent_token=args.token,
        enrollment_token=args.enroll,
        interval_seconds=args.interval,
    )
    agent.run()


if __name__ == "__main__":
    main()
