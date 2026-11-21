"""
AlgoSafe — Pre- & Post-Deployment Readiness Verification Tool
Validates environment, database layer, security engine, REST API routes,
agent enrollment system, and frontend build assets.
"""

import os
import sys
import tempfile
import argparse
import hashlib

def print_section(title):
    print(f"\n{'=' * 65}\n  {title}\n{'=' * 65}")

def check_mark(status, desc, details=""):
    symbol = "[PASS]" if status else "[FAIL]"
    color_start = "\033[92m" if status else "\033[91m"
    color_end = "\033[0m"
    detail_str = f" ({details})" if details else ""
    print(f"{color_start}{symbol}{color_end} {desc}{detail_str}")
    return status

def main():
    parser = argparse.ArgumentParser(description="AlgoSafe Deployment Readiness Checker")
    parser.add_argument("--url", help="Live backend URL to test (e.g., https://algosafe-api.onrender.com)")
    args = parser.parse_args()

    all_passed = True
    print_section("AlgoSafe Deployment Readiness Verification")

    # 1. Python Environment & Core Packages
    print_section("1. Python Runtime & Core Dependencies")
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    all_passed &= check_mark(sys.version_info >= (3, 9), "Python Version >= 3.9", py_ver)

    deps = [
        ("psutil", "System metrics collection"),
        ("flask", "REST API web framework"),
        ("flask_cors", "Cross-Origin Resource Sharing"),
        ("sklearn", "Isolation Forest ML engine"),
        ("numpy", "Numerical array operations"),
        ("requests", "HTTP client for edge agent"),
    ]
    for mod, desc in deps:
        try:
            __import__(mod)
            all_passed &= check_mark(True, f"Dependency: {mod}", desc)
        except ImportError as e:
            all_passed &= check_mark(False, f"Dependency: {mod}", f"Missing: {e}")

    # 2. Database Abstraction Layer & Schema (Isolated Test DB)
    print_section("2. Database Abstraction Layer & Schema")
    try:
        from local_collector.storage import Storage
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            test_db_path = tf.name

        storage = Storage(db_path=test_db_path)
        is_conn_ok = storage.check_connection()
        is_integ_ok, integ_diag = storage.check_integrity()
        all_passed &= check_mark(is_conn_ok and is_integ_ok, "Database Connection & Integrity Verified", integ_diag)

        conn = storage._get_connection()
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row[0] for row in cur.fetchall()}
        conn.close()

        expected_tables = [
            "metrics", "alerts", "ai_anomalies", "incidents",
            "processed_events", "agents", "enrollment_tokens", "users"
        ]
        for t in expected_tables:
            exists = t in tables
            all_passed &= check_mark(exists, f"Table schema: {t}")

        # Cleanup temp db
        try:
            os.remove(test_db_path)
        except Exception:
            pass
    except Exception as e:
        all_passed &= check_mark(False, "Database Layer Verification", str(e))

    # 3. Authentication & Security Engine
    print_section("3. Authentication & Security Engine")
    try:
        from api.auth import create_jwt_token, verify_jwt_token, generate_password_hash, check_password_hash
        test_payload = {"sub": "test_judge", "role": "judge"}
        token = create_jwt_token(test_payload, secret="test-deployment-secret")
        decoded = verify_jwt_token(token, secret="test-deployment-secret")
        token_valid = decoded is not None and decoded.get("sub") == "test_judge"
        all_passed &= check_mark(token_valid, "JWT Token Generation & Pure-Python Decoding")

        pwd = "TestPassword2026!"
        hsh = generate_password_hash(pwd)
        pwd_valid = check_password_hash(hsh, pwd) and not check_password_hash(hsh, "WrongPwd")
        all_passed &= check_mark(pwd_valid, "PBKDF2 Password Hashing & Verification")

        from api.security import RateLimiter
        rl = RateLimiter()
        passes = all(rl.is_allowed("test-client", max_requests=5, window_seconds=60)[0] for _ in range(5))
        blocked = not rl.is_allowed("test-client", max_requests=5, window_seconds=60)[0]
        all_passed &= check_mark(passes and blocked, "Sliding-Window Rate Limiter Enforcement")
    except Exception as e:
        all_passed &= check_mark(False, "Security Engine Verification", str(e))

    # 4. Agent Architecture & Privacy Allowlist
    print_section("4. Local Agent & Privacy Verification")
    try:
        from privacy_engine.log_scanner import SafeLogScanner
        scanner = SafeLogScanner()
        scan_res = scanner.scan_log_entry("Bearer eyJhbGciOiJIUzI1Ni.api_key_secret")
        has_redaction = scan_res.get("has_secrets") or "[REDACTED" in scan_res.get("redacted_text", "")
        all_passed &= check_mark(has_redaction, "Privacy Scanner: Secret Token Detection & Redaction")

        metric_ok = scanner.test_export_allowlist({"timestamp": "2026-11-21T00:00:00Z", "cpu_percent": 12.5})
        metric_leak = scanner.test_export_allowlist({"password": "leak", "cpu_percent": 12.5})
        allowlist_ok = metric_ok.get("allowed", False) and not metric_leak.get("allowed", True)
        all_passed &= check_mark(allowlist_ok, "Agent Strict Privacy Gate Allowlist Verification")
    except Exception as e:
        all_passed &= check_mark(False, "Agent & Privacy Verification", str(e))

    # 5. Frontend Production Bundle
    print_section("5. Frontend Production Assets")
    dist_html = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frontend", "dist", "index.html")
    dist_exists = os.path.isfile(dist_html)
    size_kb = os.path.getsize(dist_html) / 1024 if dist_exists else 0
    all_passed &= check_mark(dist_exists, "Vite Production Dist Built", f"frontend/dist/index.html ({size_kb:.1f} KB)")

    # 6. Live Backend Health (if --url provided)
    if args.url:
        print_section(f"6. Live Cloud Backend Verification ({args.url})")
        import requests
        try:
            r = requests.get(f"{args.url.rstrip('/')}/api/health", timeout=10)
            all_passed &= check_mark(r.status_code == 200, "GET /api/health", f"Status: {r.status_code}")
            health_json = r.json()
            all_passed &= check_mark("status" in health_json, "Health Payload Response", f"Mode: {health_json.get('mode')}")

            # Check seed login
            login_r = requests.post(
                f"{args.url.rstrip('/')}/api/auth/login",
                json={"username": "judge", "password": "algosafe_judge_2026"},
                timeout=10
            )
            all_passed &= check_mark(login_r.status_code == 200, "Judge 1-Click Login", f"Status: {login_r.status_code}")
        except Exception as e:
            all_passed &= check_mark(False, f"Cloud Endpoint Connection Error", str(e))

    print_section("Summary")
    if all_passed:
        print("\033[92m[SUCCESS] AlgoSafe is 100% READY FOR DEPLOYMENT AND JUDGE EVALUATION!\033[0m")
        return 0
    else:
        print("\033[91m[WARNING] One or more deployment readiness checks failed. Review output above.\033[0m")
        return 1

if __name__ == "__main__":
    sys.exit(main())
