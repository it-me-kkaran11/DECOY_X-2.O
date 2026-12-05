"""RBAC. analyst = read-only. admin = deploy traps, tokens, honey users, rebuilds, firewall review."""
import secrets
from functools import wraps
from flask import Blueprint, jsonify, redirect, request, session
from werkzeug.security import generate_password_hash, check_password_hash
from . import db
from .util import now, client_ip, hits, record

bp = Blueprint("auth", __name__)
RANK = {"analyst": 1, "admin": 2}
_DUMMY = generate_password_hash("not-a-real-password")

def create_user(username, password, role):
    if role not in RANK:
        raise ValueError("role must be analyst or admin")
    if not (3 <= len(username) <= 64) or len(password) < 8:
        raise ValueError("username 3-64 chars, password at least 8 chars")
    db.x("INSERT INTO users(username,pw_hash,role,created_ts) VALUES(?,?,?,?)",
         (username, generate_password_hash(password), role, now()))

def bootstrap_admin(cfg):
    if db.q("SELECT 1 FROM users LIMIT 1"):
        return
    pw = cfg.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    create_user("admin", pw, "admin")
    if not cfg.get("ADMIN_PASSWORD"):
        print(f"[DECOY-X] First run. Admin login: admin / {pw}  (set ADMIN_PASSWORD to choose your own)")

def actor():
    return session.get("user", "system")

def require(role="analyst", page=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            have = RANK.get(session.get("role"), 0)
            if not have:
                return redirect("/login") if page else (jsonify(error="login required"), 401)
            if have < RANK[role]:
                return jsonify(error=f"forbidden: requires {role}"), 403
            if request.method not in ("GET", "HEAD") and request.headers.get("X-Requested-With") != "decoyx":
                return jsonify(error="missing CSRF header"), 403
            return f(*a, **k)
        return wrapper
    return deco

@bp.post("/api/login")
def login():
    if request.headers.get("X-Requested-With") != "decoyx":
        return jsonify(error="missing CSRF header"), 403
    ip = client_ip()
    if hits("login:" + ip, 300) >= 5:
        return jsonify(error="too many failed attempts, try again in a few minutes"), 429
    d = request.get_json(silent=True) or {}
    rows = db.q("SELECT * FROM users WHERE username=?", (str(d.get("username", ""))[:64],))
    ok = check_password_hash(rows[0]["pw_hash"] if rows else _DUMMY, str(d.get("password", ""))[:256]) and rows
    if not ok:
        record("login:" + ip)
        db.audit("auth", "login_failed", f"from {ip}")
        return jsonify(error="invalid username or password"), 401
    session.clear()
    session["user"], session["role"] = rows[0]["username"], rows[0]["role"]
    db.audit("auth", "login", f"from {ip}", rows[0]["username"])
    return jsonify(user=rows[0]["username"], role=rows[0]["role"])

@bp.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)

@bp.get("/api/me")
@require("analyst")
def me():
    return jsonify(user=session["user"], role=session["role"])
