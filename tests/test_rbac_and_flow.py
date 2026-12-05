import json
from conftest import H

BODY = {"event_type": "canary_access", "source": "203.0.113.9", "details": {"file": "a"}}

def test_anonymous_blocked(app):
    c = app.test_client()
    assert c.get("/api/events").status_code == 401
    assert c.get("/", follow_redirects=False).status_code == 302
    assert c.post("/api/login", json={"username": "admin", "password": "x"}).status_code == 403  # no CSRF header

def test_login_lockout(app):
    c = app.test_client()
    for _ in range(5): assert c.post("/api/login", json={"username": "admin", "password": "bad"}, headers=H).status_code == 401
    assert c.post("/api/login", json={"username": "admin", "password": "adminpass1"}, headers=H).status_code == 429

def test_analyst_read_only(analyst):
    assert analyst.get("/api/events").status_code == 200
    assert analyst.post("/api/tokens", json={"kind": "web", "label": "x"}, headers=H).status_code == 403
    assert analyst.post("/api/decoys/rebuild", headers=H).status_code == 403
    assert analyst.post("/api/recommendations/1/review", json={"decision": "approve"}, headers=H).status_code == 403
    assert analyst.get("/api/users").status_code == 403

def test_admin_needs_csrf_header(admin):
    assert admin.post("/api/tokens", json={"kind": "web", "label": "x"}).status_code == 403

def test_ingest_review_and_audit(app, admin):
    c = app.test_client()
    assert c.post("/api/ingest", json=BODY).status_code == 401
    assert c.post("/api/ingest", json=BODY, headers={"X-Ingest-Key": "k"}).status_code == 201
    rec = admin.get("/api/recommendations").get_json()[0]
    assert rec["status"] == "pending" and "203.0.113.9" in rec["ufw"]
    assert admin.post(f"/api/recommendations/{rec['id']}/review", json={"decision": "approve"}, headers=H).get_json()["status"] == "approved"
    assert admin.post(f"/api/recommendations/{rec['id']}/review", json={"decision": "approve"}, headers=H).status_code == 404
    assert any(d["status"] == "active" for d in admin.get("/api/decoys").get_json())  # approval triggered burn & rebuild (noop)
    ev = admin.get("/api/events").get_json()[0]
    detail = admin.get(f"/api/events/{ev['id']}").get_json()
    assert "profile" in detail and detail["history"]

def test_honey_user_and_ad_ingest(app, admin):
    assert admin.post("/api/honeyusers", json={"username": "Svc-Admin"}, headers=H).status_code == 201
    c = app.test_client(); k = {"X-Ingest-Key": "k"}
    r = c.post("/api/ingest", json={"event_type": "login_attempt", "source": "203.0.113.4", "details": {"username": "SVC-ADMIN"}}, headers=k).get_json()
    assert r["event_type"] == "honeyuser_auth" and r["severity"] == "Critical"
    assert c.post("/api/ingest/ad", json={"event_id": 4625, "target_user": "CORP\\svc-admin", "source_ip": "10.0.0.9"}, headers=k).status_code == 201
    assert c.post("/api/ingest/ad", json={"event_id": 4625, "target_user": "CORP\\bob", "source_ip": "10.0.0.9"}, headers=k).status_code == 204

def test_canary_tokens_end_to_end(app, admin):
    for kind in ("web", "apikey", "docx", "pdf"):
        assert admin.post("/api/tokens", json={"kind": kind, "label": f"Test {kind}"}, headers=H).status_code == 201
    toks = {t["kind"]: t for t in admin.get("/api/tokens").get_json()}
    pub = app.test_client()
    r = pub.get(f"/c/{toks['web']['token']}.gif", headers={"User-Agent": "TestUA/1.0"}, environ_base={"REMOTE_ADDR": "198.51.100.77"})
    assert r.mimetype == "image/gif"
    assert pub.get("/c/nonexistent").mimetype == "image/gif"  # same answer, no token enumeration
    ev = admin.get("/api/events").get_json()
    assert len(ev) == 1 and ev[0]["source"] == "198.51.100.77" and ev[0]["details"]["user_agent"] == "TestUA/1.0"
    # fake API key used against the decoy
    c = app.test_client()
    out = c.post("/api/ingest", json={"event_type": "page_probe", "source": "203.0.113.8", "details": {"api_key": "dxk_live_" + toks["apikey"]["token"]}}, headers={"X-Ingest-Key": "k"}).get_json()
    assert out["event_type"] == "canary_access" and toks["apikey"]["token"] not in json.dumps(out["details"])
    docx = admin.get(f"/api/tokens/{toks['docx']['id']}/download"); pdf = admin.get(f"/api/tokens/{toks['pdf']['id']}/download")
    import zipfile, io
    z = zipfile.ZipFile(io.BytesIO(docx.data)); assert toks["docx"]["token"] in z.read("word/_rels/document.xml.rels").decode()
    import xml.dom.minidom; [xml.dom.minidom.parseString(z.read(n)) for n in z.namelist()]
    assert pdf.data.startswith(b"%PDF") and toks["pdf"]["token"].encode() in pdf.data and b"startxref" in pdf.data

def test_simulate_scenarios_validate(admin):
    assert admin.post("/api/simulate", json={"scenario": "nope"}, headers=H).status_code == 400
