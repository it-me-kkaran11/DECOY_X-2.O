"""OSINT enrichment. Only PUBLIC IPs are ever sent to third parties (private/reserved ranges are skipped)."""
import ipaddress, json, threading, urllib.request
from datetime import datetime, timezone, timedelta
from . import db, socketio
from .util import now

# Clearly labelled sample data so the demo dashboard shows enrichment without API keys.
DEMO = {
    "203.0.113.77": {"country": "NL", "isp": "Sample Hosting B.V.", "asn": "AS64500", "abuse_score": 92,
                     "vt_malicious": 14, "ports": [22, 80, 3389], "demo": True},
    "198.51.100.23": {"country": "RO", "isp": "Sample Telecom SRL", "asn": "AS64501", "abuse_score": 35,
                      "vt_malicious": 2, "ports": [443], "demo": True},
}

def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False

def cached(ip, max_age_h=24):
    if ip in DEMO:
        return {"ip": ip, **DEMO[ip]}
    rows = db.q("SELECT data, fetched_ts FROM intel WHERE ip=?", (ip,))
    if not rows:
        return None
    if datetime.fromisoformat(rows[0]["fetched_ts"]) < datetime.now(timezone.utc) - timedelta(hours=max_age_h):
        return None
    return json.loads(rows[0]["data"])

def http_get(url, headers, timeout=5):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
        return json.loads(r.read(200_000))

def parse_abuseipdb(j):
    d = j.get("data", {})
    return {"abuse_score": d.get("abuseConfidenceScore"), "country": d.get("countryCode"),
            "isp": d.get("isp"), "usage": d.get("usageType")}

def parse_virustotal(j):
    a = j.get("data", {}).get("attributes", {})
    return {"asn": f"AS{a['asn']}" if a.get("asn") else None, "org": a.get("as_owner"), "country": a.get("country"),
            "vt_malicious": a.get("last_analysis_stats", {}).get("malicious"), "vt_reputation": a.get("reputation")}

def parse_shodan(j):
    return {"org": j.get("org"), "isp": j.get("isp"), "asn": j.get("asn"),
            "country": j.get("country_name"), "ports": (j.get("ports") or [])[:20]}

def enrich(ip, cfg, get=http_get):
    if ip in DEMO or not is_public(ip):
        return None
    sources = [("AbuseIPDB", cfg.get("ABUSEIPDB_KEY"), f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                lambda k: {"Key": k, "Accept": "application/json"}, parse_abuseipdb),
               ("VirusTotal", cfg.get("VT_KEY"), f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                lambda k: {"x-apikey": k}, parse_virustotal),
               ("Shodan", cfg.get("SHODAN_KEY"), f"https://api.shodan.io/shodan/host/{ip}?key={cfg.get('SHODAN_KEY')}",
                lambda k: {}, parse_shodan)]
    data = {"ip": ip, "sources": []}
    for name, key, url, hdr, parse in sources:
        if not key:
            continue
        try:
            data.update({k: v for k, v in parse(get(url, hdr(key))).items() if v is not None})
            data["sources"].append(name)
        except Exception:
            data.setdefault("errors", []).append(name)
    if data["sources"]:
        db.x("INSERT OR REPLACE INTO intel(ip,data,fetched_ts) VALUES(?,?,?)", (ip, json.dumps(data), now()))
    return data

def enrich_async(app, ip):
    cfg = app.config
    if not (cfg.get("ABUSEIPDB_KEY") or cfg.get("VT_KEY") or cfg.get("SHODAN_KEY")) or not is_public(ip):
        return
    def run():
        with app.app_context():
            if enrich(ip, cfg):
                socketio.emit("intel", {"ip": ip})
    threading.Thread(target=run, daemon=True).start()
