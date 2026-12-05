"""Aggregation for the dashboard's charts. Read-only, no side effects.

Kept separate from routes.py so the SQL that feeds visualisations is easy to find,
test and extend without touching the ingest/scoring path.
"""
from . import db
from .profiling import profile as _profile


def score_wave(limit=120):
    """Most recent events, oldest first, as (ts, score, severity) — the raw material
    for the live 'attack wavelength' oscilloscope and the score-over-time line chart."""
    rows = db.q("SELECT ts, score, severity, source FROM events ORDER BY id DESC LIMIT ?", (limit,))
    rows.reverse()
    return [{"ts": r["ts"], "score": r["score"], "severity": r["severity"], "source": r["source"]} for r in rows]


def timeseries(minutes=30):
    """Event count and average score per minute bucket, for the last `minutes` minutes."""
    rows = db.q(
        """SELECT substr(ts,1,16) bucket, COUNT(*) n, AVG(score) avg_score, MAX(score) max_score
           FROM events GROUP BY bucket ORDER BY bucket DESC LIMIT ?""",
        (minutes,),
    )
    rows.reverse()
    return [
        {"minute": r["bucket"][11:16], "events": r["n"], "avg_score": round(r["avg_score"] or 0, 1), "max_score": r["max_score"]}
        for r in rows
    ]


def profile_distribution():
    """Run the profiler over every distinct source seen so far and bucket the results.
    O(sources * events-per-source); fine at demo/hackathon scale, and it's the same
    profiler already used per-incident, so the chart and the incident view never disagree."""
    sources = [r["source"] for r in db.q("SELECT DISTINCT source FROM events")]
    counts = {"Automated Bot": 0, "Script Kiddie": 0, "Targeted Human Operator": 0, "Unclassified": 0, "Insufficient data": 0}
    for src in sources:
        rows = db.q("SELECT * FROM events WHERE source=? ORDER BY id", (src,))
        for r in rows:
            r["details"] = __import__("json").loads(r["details"])
        label = _profile(rows)["label"]
        counts[label] = counts.get(label, 0) + 1
    return counts


def severity_funnel():
    """How many distinct attacker sources ever reached each severity tier (a source that
    hit Critical once still counts once, under its own tier) — shows escalation depth."""
    rows = db.q(
        """SELECT source, MAX(CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END) tier
           FROM events GROUP BY source"""
    )
    names = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
    out = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for r in rows:
        out[names[r["tier"]]] += 1
    return out


def summary():
    return {
        "wave": score_wave(),
        "timeseries": timeseries(),
        "profiles": profile_distribution(),
        "funnel": severity_funnel(),
    }
