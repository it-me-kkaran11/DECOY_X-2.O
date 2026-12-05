"""SIEM (CEF over syslog, signed JSON webhook) and ChatOps (Slack buttons, Teams cards)."""
import hashlib, hmac, json, socket, threading, time, urllib.request
from datetime import datetime, timezone

SEV_CEF = {"Low": 3, "Medium": 5, "High": 8, "Critical": 10}
SEV_SYSLOG = {"Low": 6, "Medium": 5, "High": 4, "Critical": 2}

def _h(v):  # CEF header escaping
    return str(v).replace("\\", "\\\\").replace("|", "\\|")

def _e(v):  # CEF extension escaping
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")

def cef(ev):
    ext = (f"src={_e(ev['source'])} cs1Label=asset cs1={_e(ev['asset'])} cs2Label=riskScore cs2={ev['score']} "
           f"cs3Label=canaryId cs3={_e(ev.get('canary_id') or '')} rt={_e(ev['ts'])} msg={_e(ev['reason'][:400])} "
           f"cs4Label=details cs4={_e(json.dumps(ev['details'])[:500])}")
    return f"CEF:0|DECOY-X|Deception Platform|2.0|{_h(ev['event_type'])}|{_h(ev['event_type'].replace('_', ' '))}|{SEV_CEF[ev['severity']]}|{ext}"

def syslog_line(ev, host="decoyx"):
    pri = 20 * 8 + SEV_SYSLOG[ev["severity"]]  # facility local4
    return f"<{pri}>1 {datetime.now(timezone.utc).isoformat(timespec='seconds')} {host} decoyx - - - {cef(ev)}"

def _post(url, body, headers=None):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", **(headers or {})})
    urllib.request.urlopen(req, timeout=4).read()

def _mrkdwn(s, n=200):  # attacker-controlled text must not inject Slack markup/mentions
    return str(s)[:n].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def slack_payload(ev, rid, base_url):
    btns = []
    if rid:
        btns += [{"type": "button", "text": {"type": "plain_text", "text": "Approve block rule"}, "style": "danger",
                  "action_id": "approve_block", "value": json.dumps({"a": "approve_block", "rid": rid})},
                 {"type": "button", "text": {"type": "plain_text", "text": "Reject"},
                  "action_id": "reject", "value": json.dumps({"a": "reject", "rid": rid})}]
    btns += [{"type": "button", "text": {"type": "plain_text", "text": "Burn and rebuild decoy"},
              "action_id": "isolate", "value": json.dumps({"a": "isolate"})},
             {"type": "button", "text": {"type": "plain_text", "text": "Open dashboard"}, "url": base_url, "action_id": "open"}]
    return {"text": f"{ev['severity']} deception alert from {_mrkdwn(ev['source'])}", "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": f"{ev['severity']} alert: {ev['event_type'].replace('_', ' ')}"}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*Source*\n`{_mrkdwn(ev['source'])}`"}, {"type": "mrkdwn", "text": f"*Risk score*\n{ev['score']}/100"},
            {"type": "mrkdwn", "text": f"*Asset*\n{_mrkdwn(ev['asset'])}"}, {"type": "mrkdwn", "text": f"*Canary*\n`{_mrkdwn(ev.get('canary_id') or 'none')}`"}]},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Why:* {_mrkdwn(ev['reason'], 400)}"}},
        {"type": "actions", "elements": btns}]}

def teams_payload(ev, base_url):
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "weight": "Bolder", "size": "Medium", "text": f"{ev['severity']} alert: {ev['event_type'].replace('_', ' ')}"},
                 {"type": "FactSet", "facts": [{"title": "Source", "value": str(ev["source"])[:64]}, {"title": "Asset", "value": str(ev["asset"])[:80]},
                                               {"title": "Risk score", "value": f"{ev['score']}/100"}]},
                 {"type": "TextBlock", "wrap": True, "text": ev["reason"][:400]}],
        "actions": [{"type": "Action.OpenUrl", "title": "Review in DECOY-X", "url": base_url}]}}]}

def verify_slack(headers, body, secret, now=None):
    if not secret:
        return False
    ts = headers.get("X-Slack-Request-Timestamp", "")
    try:
        if abs((now or time.time()) - int(ts)) > 300:
            return False
    except ValueError:
        return False
    mac = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, headers.get("X-Slack-Signature", ""))

def status(cfg):
    return {"syslog_cef": bool(cfg.get("SYSLOG_HOST")), "json_webhook": bool(cfg.get("WEBHOOK_URL")),
            "slack": bool(cfg.get("SLACK_WEBHOOK_URL")), "slack_buttons": bool(cfg.get("SLACK_SIGNING_SECRET") and cfg.get("SLACK_ALLOWED_USERS")),
            "teams": bool(cfg.get("TEAMS_WEBHOOK_URL")), "abuseipdb": bool(cfg.get("ABUSEIPDB_KEY")),
            "virustotal": bool(cfg.get("VT_KEY")), "shodan": bool(cfg.get("SHODAN_KEY")),
            "adaptive_ai": bool(cfg.get("ANTHROPIC_API_KEY")), "lifecycle_backend": cfg.get("LIFECYCLE_BACKEND")}

def dispatch(app, ev, rid=None, senders=None):
    """Fire-and-forget. A dead SIEM or Slack must never slow or break event capture."""
    cfg = app.config
    jobs = []
    if cfg.get("SYSLOG_HOST"):
        def syslog():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.sendto(syslog_line(ev).encode()[:1400], (cfg["SYSLOG_HOST"], cfg["SYSLOG_PORT"]))
            finally:
                s.close()
        jobs.append(syslog)
    if cfg.get("WEBHOOK_URL"):
        def webhook():
            body = json.dumps({"source": "decoyx", "event": ev}).encode()
            sig = hmac.new(cfg.get("WEBHOOK_SECRET", "").encode(), body, hashlib.sha256).hexdigest()
            urllib.request.urlopen(urllib.request.Request(cfg["WEBHOOK_URL"], body, {"Content-Type": "application/json", "X-DecoyX-Signature": sig}), timeout=4).read()
        jobs.append(webhook)
    if ev["score"] >= cfg.get("ALERT_MIN_SCORE", 65):
        if cfg.get("SLACK_WEBHOOK_URL"):
            jobs.append(lambda: _post(cfg["SLACK_WEBHOOK_URL"], slack_payload(ev, rid, cfg["PUBLIC_BASE_URL"])))
        if cfg.get("TEAMS_WEBHOOK_URL"):
            jobs.append(lambda: _post(cfg["TEAMS_WEBHOOK_URL"], teams_payload(ev, cfg["PUBLIC_BASE_URL"])))
    for j in jobs:
        def run(j=j):
            try:
                j()
            except Exception:
                pass
        if senders == "sync":      # used by tests
            run()
        else:
            threading.Thread(target=run, daemon=True).start()
