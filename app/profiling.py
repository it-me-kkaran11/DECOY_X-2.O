"""Attacker skill scoring. Heuristic and explainable: every point comes with a stated reason."""
import statistics
from datetime import datetime
from .detection import PATTERNS

RECON = ("whoami", "id", "uname", "ls", "pwd", "hostname", "ps", "ss", "netstat", "ip")

def _t(e):
    return datetime.fromisoformat(e["ts"]).timestamp()

def profile(events):
    n = len(events)
    if n < 3:
        return {"label": "Insufficient data", "confidence": 0, "evidence": ["Fewer than 3 events from this source"], "events": n}
    ts = [_t(e) for e in events]
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    med = statistics.median(gaps)
    mean = statistics.mean(gaps)
    cv = (statistics.pstdev(gaps) / mean) if mean > 0 else 0
    texts = [" ".join(e["details"].values()) for e in events]
    techniques = {label for t in texts for rx, _, label in PATTERNS if rx.search(t)}
    cmds = [e["details"].get("command", "") for e in events if e["event_type"] == "terminal_command"]
    assets = {e["asset"] for e in events}
    logins = sum(e["event_type"] in ("login_attempt", "honeyuser_auth") for e in events)
    recon = sum(1 for c in cmds if c.split() and c.split()[0] in RECON)
    reached = any(e["event_type"] in ("canary_access", "honeyuser_auth") for e in events)
    cps = []
    for i, e in enumerate(events[1:], 1):
        if e["event_type"] == "terminal_command" and gaps[i - 1] > 0:
            cps.append(len(e["details"].get("command", "")) / gaps[i - 1])
    bot, kid, op = [], [], []
    if med < 1.0: bot.append((3, f"Median {med:.1f}s between actions is faster than a human"))
    if n >= 5 and cv < 0.35: bot.append((2, f"Very regular timing (variation {cv:.2f})"))
    if logins >= 4: bot.append((2, f"{logins} credential attempts looks like password spraying"))
    if cps and statistics.median(cps) > 15: bot.append((1, "Commands arrive faster than anyone types"))
    if 1 <= len(techniques) <= 3: kid.append((2, f"Uses {len(techniques)} well-known attack pattern(s): {', '.join(sorted(techniques))}"))
    if any("Download tool" in t or "Reverse-shell" in t for t in techniques): kid.append((1, "Fetches or runs a public tool"))
    if 1.0 <= med < 6 and cv < 0.8: kid.append((1, "Moderate, fairly steady pace"))
    if 1.5 <= med <= 180 and cv >= 0.5: op.append((3, f"Human-paced and irregular timing (median {med:.1f}s, variation {cv:.2f})"))
    if len(techniques) >= 3: op.append((2, f"Combines {len(techniques)} different techniques"))
    if len(assets) >= 3: op.append((1, f"Explored {len(assets)} different decoy assets"))
    if recon >= 2: op.append((1, "Runs reconnaissance commands before acting"))
    if reached and len(assets) >= 3: op.append((1, "Moved on to credentials or bait data after exploring"))
    score = {"Automated Bot": bot, "Script Kiddie": kid, "Targeted Human Operator": op}
    pts = {k: sum(p for p, _ in v) for k, v in score.items()}
    best = max(pts, key=pts.get)
    total = sum(pts.values()) or 1
    return {"label": best if pts[best] else "Unclassified", "confidence": round(pts[best] / total, 2),
            "evidence": [r for _, r in score[best]], "events": n, "scores": pts}
