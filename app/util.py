import ipaddress, time
from datetime import datetime, timezone
from flask import request, current_app

_hits = {}

def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")

def hits(key, window):
    t = time.time()
    _hits[key] = [x for x in _hits.get(key, []) if t - x < window]
    return len(_hits[key])

def record(key):
    _hits.setdefault(key, []).append(time.time())

def client_ip():
    if current_app.config.get("TRUST_PROXY"):
        first = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"
