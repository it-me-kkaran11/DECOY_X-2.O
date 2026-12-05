"""Explainable threat classification + risk scoring.
Every score is the sum of named factors, so the dashboard can show WHY."""
import json, re

# event_type -> (base score, plain-language reason)
BASE = {
    "page_probe":       (25, "Visitor requested a decoy page that no real user needs"),
    "login_attempt":    (40, "Credential attempt against the decoy admin login"),
    "malformed_input":  (45, "Input was malformed or exceeded expected limits"),
    "terminal_command": (35, "Command typed into the simulated terminal"),
    "db_query":         (50, "Query sent to the decoy database"),
    "canary_access":    (90, "A bait file or canary token with a unique ID was triggered"),
    "honeyuser_auth":   (95, "Authentication attempt with a planted honey-user account"),
}

# (regex, points, label) applied to command / query / path text
PATTERNS = [
    (re.compile(r"\b(wget|curl)\b", re.I), 20, "Download tool used to fetch remote content"),
    (re.compile(r"/etc/(passwd|shadow)", re.I), 25, "Reads system credential files"),
    (re.compile(r"(\bnc\b|\bncat\b|bash\s+-i|/dev/tcp)", re.I), 30, "Reverse-shell pattern"),
    (re.compile(r"(union\s+select|or\s+1\s*=\s*1|;\s*drop\s|--\s*$)", re.I), 30, "SQL injection pattern"),
    (re.compile(r"\.\./"), 20, "Path traversal pattern"),
    (re.compile(r"\b(sudo|chmod|chown|useradd)\b", re.I), 10, "Privilege or permission change attempt"),
]

def severity_for(score):
    return "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 40 else "Low"

def normalize(raw):
    """Validate and clamp untrusted input. Raises ValueError on bad shape."""
    et = raw.get("event_type")
    if et not in BASE:
        raise ValueError("unsupported event_type")
    source = str(raw.get("source", ""))[:64]
    if not source:
        raise ValueError("source required")
    details = raw.get("details", {})
    if not isinstance(details, dict):
        details = {"value": str(details)}
    clean = {str(k)[:40]: str(v)[:500] for k, v in list(details.items())[:20]}
    return {"event_type": et, "source": source, "asset": str(raw.get("asset", "unknown"))[:80],
            "details": clean, "canary_id": (str(raw["canary_id"])[:40] if raw.get("canary_id") else None)}

def classify(ev, recent_count=0, intel=None):
    base, why = BASE[ev["event_type"]]
    factors = [{"label": why, "points": base}]
    text = " ".join(ev["details"].values())
    for rx, pts, label in PATTERNS:
        if rx.search(text):
            factors.append({"label": label, "points": pts})
    if recent_count:
        factors.append({"label": f"{recent_count} earlier event(s) from this source recently",
                        "points": min(recent_count * 5, 25)})
    abuse = (intel or {}).get("abuse_score")
    if isinstance(abuse, (int, float)) and abuse >= 50:
        factors.append({"label": f"Source has a bad reputation (AbuseIPDB confidence {int(abuse)}%)",
                        "points": 20 if abuse >= 80 else 10})
    score = min(sum(f["points"] for f in factors), 100)
    reason = "; ".join(f["label"] for f in factors)
    return {"score": score, "severity": severity_for(score), "reason": reason, "factors": factors}
