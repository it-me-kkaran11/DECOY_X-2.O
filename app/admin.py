import hashlib, hmac, json, re
from flask import Blueprint, Response, current_app, jsonify, request
from . import adaptive, auth, canary_tokens as ct, db, integrations, lifecycle, response
from .auth import actor, require
from .routes import process
from .util import client_ip, hits, now, record

bp = Blueprint("admin", __name__)

def _ingest_ok():
    return hmac.compare_digest(request.headers.get("X-Ingest-Key", ""), current_app.config["INGEST_KEY"])

# ---- canary tokens ----
@bp.get("/api/tokens")
@require("analyst")
def tokens():
    rows = db.q("""SELECT t.*, (SELECT COUNT(*) FROM events e WHERE e.canary_id=t.token) hits,
                   (SELECT MAX(ts) FROM events e WHERE e.canary_id=t.token) last_hit FROM canary_tokens t ORDER BY id DESC""")
    base = current_app.config["PUBLIC_BASE_URL"]
    for r in rows:
        r["value"] = ct.api_key(r["token"]) if r["kind"] == "apikey" else ct.url_for(base, r["token"])
    return jsonify(rows)

@bp.post("/api/tokens")
@require("admin")
def token_create():
    d = request.get_json(silent=True) or {}
    kind, label = d.get("kind"), str(d.get("label", "")).strip()[:80]
    if kind not in ct.KINDS or not label:
        return jsonify(error="kind must be one of %s and label is required" % ", ".join(ct.KINDS)), 400
    tok = ct.new_token()
    tid = db.x("INSERT INTO canary_tokens(token,kind,label,created_by,created_ts) VALUES(?,?,?,?,?)", (tok, kind, label, actor(), now()))
    db.audit(f"token:{tid}", "created", f"{kind}: {label}", actor())
    return jsonify(id=tid, token=tok, kind=kind), 201

@bp.delete("/api/tokens/<int:tid>")
@require("admin")
def token_delete(tid):
    db.x("DELETE FROM canary_tokens WHERE id=?", (tid,))
    db.audit(f"token:{tid}", "deleted", "", actor())
    return jsonify(ok=True)

@bp.get("/api/tokens/<int:tid>/download")
@require("admin")
def token_download(tid):
    rows = db.q("SELECT * FROM canary_tokens WHERE id=?", (tid,))
    if not rows:
        return jsonify(error="not found"), 404
    t, base = rows[0], current_app.config["PUBLIC_BASE_URL"]
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", t["label"])[:40]
    if t["kind"] == "docx":
        return Response(ct.build_docx(ct.url_for(base, t["token"], ".gif"), t["label"]), mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        headers={"Content-Disposition": f'attachment; filename="{safe}.docx"'})
    if t["kind"] == "pdf":
        return Response(ct.build_pdf(ct.url_for(base, t["token"]), t["label"]), mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{safe}.pdf"'})
    return Response(ct.api_key(t["token"]) if t["kind"] == "apikey" else ct.url_for(base, t["token"]), mimetype="text/plain")

@bp.get("/c/<path:token>")
def beacon(token):
    """Public callback. Same response for every outcome so it can't be used to enumerate tokens."""
    token = token.removesuffix(".gif")[:40]
    ip = client_ip()
    row = db.q("SELECT kind,label FROM canary_tokens WHERE token=?", (token,))
    if row and hits("beacon:" + ip, 60) < 30:
        record("beacon:" + ip)
        process({"event_type": "canary_access", "source": ip, "asset": f"Canary {row[0]['kind']}: {row[0]['label']}"[:80],
                 "canary_id": token, "details": {"user_agent": request.headers.get("User-Agent", ""), "referer": request.headers.get("Referer", ""),
                                                  "token_kind": row[0]["kind"], "origin": "outside-the-network beacon"}})
    return Response(ct.GIF, mimetype="image/gif", headers={"Cache-Control": "no-store"})

# ---- identity deception ----
@bp.get("/api/honeyusers")
@require("analyst")
def honey_list():
    return jsonify(db.q("SELECT * FROM honey_users ORDER BY id DESC"))

@bp.post("/api/honeyusers")
@require("admin")
def honey_add():
    d = request.get_json(silent=True) or {}
    u = str(d.get("username", "")).strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{3,40}", u):
        return jsonify(error="username: 3-40 chars of a-z 0-9 . _ -"), 400
    db.x("INSERT OR IGNORE INTO honey_users(username,note,created_ts) VALUES(?,?,?)", (u, str(d.get("note", ""))[:120], now()))
    db.audit("honeyuser", "added", u, actor())
    return jsonify(ok=True), 201

@bp.delete("/api/honeyusers/<int:hid>")
@require("admin")
def honey_del(hid):
    db.x("DELETE FROM honey_users WHERE id=?", (hid,))
    db.audit("honeyuser", "removed", str(hid), actor())
    return jsonify(ok=True)

@bp.post("/api/ingest/ad")
def ingest_ad():
    """Forward Windows/AD security events here (via SIEM or a collector). Event IDs: 4625 failed logon,
    4624 logon, 4768/4769 Kerberos TGT/service ticket, 4776 NTLM validation."""
    if not _ingest_ok():
        return jsonify(error="unauthorized"), 401
    d = request.get_json(silent=True) or {}
    user = re.split(r"[\\@]", str(d.get("target_user", "")).strip().lower())
    user = (user[1] if "\\" in str(d.get("target_user", "")) else user[0])
    if not db.q("SELECT 1 FROM honey_users WHERE username=?", (user,)):
        return "", 204
    ev = process({"event_type": "honeyuser_auth", "source": str(d.get("source_ip", "unknown")), "asset": "Active Directory honey account",
                  "details": {"event_id": d.get("event_id", ""), "target_user": user, "host": d.get("host", "")}})
    return jsonify(ev), 201

# ---- lifecycle ----
@bp.get("/api/decoys")
@require("analyst")
def decoys():
    return jsonify(db.q("SELECT * FROM decoys ORDER BY id DESC LIMIT 20"))

@bp.post("/api/decoys/rebuild")
@require("admin")
def rebuild():
    try:
        did = lifecycle.burn_and_rebuild(current_app.config, "manual rebuild", actor())
    except RuntimeError as e:
        return jsonify(error=str(e)), 502
    return jsonify(id=did, backend=current_app.config["LIFECYCLE_BACKEND"]), 201

@bp.get("/api/integrations")
@require("analyst")
def integ():
    return jsonify(integrations.status(current_app.config))

# ---- Slack interactive buttons ----
@bp.post("/integrations/slack/actions")
def slack_actions():
    cfg = current_app.config
    if not integrations.verify_slack(request.headers, request.get_data(), cfg["SLACK_SIGNING_SECRET"]):
        return "", 401
    p = json.loads(request.form.get("payload", "{}"))
    user = p.get("user", {}).get("id", "")
    reply = lambda t: jsonify({"response_type": "ephemeral", "text": t})
    if user not in [u.strip() for u in cfg["SLACK_ALLOWED_USERS"].split(",") if u.strip()]:
        db.audit("slack", "denied", user)
        return reply("You are not authorised to act on DECOY-X alerts.")
    try:
        v = json.loads(p["actions"][0]["value"])
        who = f"slack:{user}"
        if v["a"] in ("approve_block", "reject"):
            st = response.review(int(v["rid"]), "approve" if v["a"] == "approve_block" else "reject", who)
            if st == "approved":
                lifecycle.on_block_approved(cfg, int(v["rid"]), who)
            return reply(f"Recommendation {v['rid']} {st}. No firewall was changed; apply the rule yourself.")
        if v["a"] == "isolate":
            lifecycle.burn_and_rebuild(cfg, "requested from Slack", who)
            return reply("Decoy burned and rebuilt.")
    except (LookupError, ValueError, KeyError, RuntimeError) as e:
        return reply(f"Could not do that: {e}")
    return reply("Unknown action.")

# ---- adaptive deception ----
@bp.post("/api/adaptive")
def adaptive_api():
    if not _ingest_ok():
        return jsonify(error="unauthorized"), 401
    d = request.get_json(silent=True) or {}
    out = adaptive.generate(current_app.config, str(d.get("command", "")), d.get("profile") or {})
    return jsonify(output=out)

# ---- user management ----
@bp.get("/api/users")
@require("admin")
def users():
    return jsonify(db.q("SELECT id,username,role,created_ts FROM users ORDER BY id"))

@bp.post("/api/users")
@require("admin")
def user_add():
    d = request.get_json(silent=True) or {}
    try:
        auth.create_user(str(d.get("username", "")), str(d.get("password", "")), d.get("role", "analyst"))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except Exception:
        return jsonify(error="username already exists"), 409
    db.audit("user", "created", f"{d.get('username')} as {d.get('role')}", actor())
    return jsonify(ok=True), 201
