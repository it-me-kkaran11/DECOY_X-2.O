"""Block recommendations. NOTHING here executes a firewall command.
Rules are text for an administrator to review and apply themselves."""
import ipaddress
from . import db
from .config import Config

from .util import now

def build_rules(source):
    ip = ipaddress.ip_address(source)  # raises ValueError -> prevents rule-text injection
    return {"ufw": f"sudo ufw deny from {ip} to any", "iptables": f"sudo iptables -I INPUT -s {ip} -j DROP"}

def maybe_recommend(source, event_id, score):
    if score < Config.RECOMMEND_THRESHOLD:
        return None
    try:
        rules = build_rules(source)
    except ValueError:
        return None  # not a valid IP, nothing safe to recommend
    if db.q("SELECT id FROM recommendations WHERE source=? AND status IN ('pending','approved')", (source,)):
        return None
    rid = db.x("INSERT INTO recommendations(ts,source,score,reason,ufw,iptables,event_id) VALUES(?,?,?,?,?,?,?)",
               (now(), source, score, f"Risk score {score} reached the {Config.RECOMMEND_THRESHOLD} threshold",
                rules["ufw"], rules["iptables"], event_id))
    db.audit(f"rec:{rid}", "recommended", source)
    return rid

def review(rid, decision, actor="system"):
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be approve or reject")
    rows = db.q("SELECT status FROM recommendations WHERE id=?", (rid,))
    if not rows or rows[0]["status"] != "pending":
        raise LookupError("recommendation not found or already reviewed")
    status = "approved" if decision == "approve" else "rejected"
    db.x("UPDATE recommendations SET status=?, reviewed_ts=? WHERE id=?", (status, now(), rid))
    db.audit(f"rec:{rid}", status, "reviewed by administrator", actor)
    return status
