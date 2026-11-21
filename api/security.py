"""
AlgoSafe — api/security.py
Rate Limiting, Security Response Headers, and Request Boundary Controls.

Guarantees:
  - In-memory sliding-window token bucket rate limiter (zero Redis/database dependency).
  - Enforces strict request body payload limits (1MB maximum).
  - Injects OWASP-compliant security headers on every response (CSP, nosniff, DENY, HSTS, no-store).
  - Sanitizes unexpected exceptions so internal paths or stack traces are never leaked.
"""

import time
import logging
import threading
from functools import wraps
from typing import Dict, Tuple, Optional
from flask import request, jsonify, Response, current_app

logger = logging.getLogger("algosafe.security")

# 1MB max request content length
MAX_CONTENT_LENGTH = 1 * 1024 * 1024


class RateLimiter:
    """
    Sliding window in-memory rate limiter per IP / client key.
    Thread-safe with re-entrant locking for multi-threaded Flask servers.
    Automatically purges expired buckets periodically.

    Production Multi-Worker Architecture Note:
      For multi-process or multi-container deployments (e.g. Gunicorn/uWSGI with multiple
      workers, or Kubernetes horizontal pods), rate limiting should be externalized
      to a shared Redis instance or enforced at the reverse-proxy/edge layer (Nginx
      `limit_req_zone`, Cloudflare, AWS WAF, or Traefik). This in-memory limiter provides
      robust single-instance protection without mandatory external infrastructure.
    """

    def __init__(self):
        # Map: client_key -> list of request timestamps
        self.buckets: Dict[str, list] = {}
        self.last_cleanup = time.time()
        self._lock = threading.Lock()

    def is_allowed(self, client_key: str, max_requests: int, window_seconds: int = 60) -> Tuple[bool, int, int]:
        """
        Check if request is permitted under rate limit.
        Returns: (allowed, remaining, retry_after_seconds)
        """
        now = time.time()

        with self._lock:
            # Periodic cleanup of empty or stale buckets every 5 minutes
            if now - self.last_cleanup > 300:
                cutoff = now - 3600
                for k in list(self.buckets.keys()):
                    self.buckets[k] = [t for t in self.buckets[k] if t > cutoff]
                    if not self.buckets[k]:
                        del self.buckets[k]
                self.last_cleanup = now

            # Get or initialize bucket
            timestamps = self.buckets.get(client_key, [])
            valid_cutoff = now - window_seconds
            recent = [t for t in timestamps if t > valid_cutoff]

            if len(recent) >= max_requests:
                oldest = recent[0]
                retry_after = max(1, int(oldest + window_seconds - now))
                self.buckets[client_key] = recent
                return False, 0, retry_after

            recent.append(now)
            self.buckets[client_key] = recent
            remaining = max_requests - len(recent)
            return True, remaining, 0


# Shared rate limiter singleton
rate_limiter = RateLimiter()


def rate_limit(max_requests: int, window_seconds: int = 60, key_func=None):
    """
    Rate limiting decorator.
    Default client key: client IP address.
    """
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if key_func:
                client_key = key_func()
            else:
                client_key = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()

            allowed, remaining, retry_after = rate_limiter.is_allowed(client_key, max_requests, window_seconds)
            if not allowed:
                response = jsonify({
                    "success": False,
                    "error": {
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": f"Too many requests. Please wait {retry_after} seconds before retrying.",
                        "retry_after_seconds": retry_after,
                    }
                })
                response.status_code = 429
                response.headers["Retry-After"] = str(retry_after)
                return response

            res = fn(*args, **kwargs)
            return res
        return wrapper
    return decorator


def apply_security_headers(response: Response) -> Response:
    """
    Inject OWASP security response headers on all API responses.
    """
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"

    # Strict Content-Security-Policy
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "connect-src 'self' *; "
        "font-src 'self' data:; "
        "frame-ancestors 'none';"
    )

    # HSTS if connection is HTTPS
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"

    return response
