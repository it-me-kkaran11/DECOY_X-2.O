import os
from pathlib import Path
E = os.environ.get

class Config:
    DB_PATH = E("DB_PATH", str(Path(__file__).resolve().parent.parent / "data" / "decoyx.db"))
    INGEST_KEY = E("INGEST_KEY", "dev-ingest-key")
    SECRET_KEY = E("SECRET_KEY", "dev-only-secret")
    ADMIN_PASSWORD = E("ADMIN_PASSWORD")
    PUBLIC_BASE_URL = E("PUBLIC_BASE_URL", "http://127.0.0.1:5000")
    TRUST_PROXY = E("TRUST_PROXY") == "1"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = E("SESSION_COOKIE_SECURE", "0") == "1"  # set 1 once the console is behind HTTPS
    REPEAT_WINDOW_MIN = 10
    RECOMMEND_THRESHOLD = 65
    ALERT_MIN_SCORE = 65
    # SIEM / ChatOps
    SYSLOG_HOST = E("SYSLOG_HOST"); SYSLOG_PORT = int(E("SYSLOG_PORT", "514"))
    WEBHOOK_URL = E("WEBHOOK_URL"); WEBHOOK_SECRET = E("WEBHOOK_SECRET", "")
    SLACK_WEBHOOK_URL = E("SLACK_WEBHOOK_URL"); SLACK_SIGNING_SECRET = E("SLACK_SIGNING_SECRET", "")
    SLACK_ALLOWED_USERS = E("SLACK_ALLOWED_USERS", "")
    TEAMS_WEBHOOK_URL = E("TEAMS_WEBHOOK_URL")
    # Threat intel
    ABUSEIPDB_KEY = E("ABUSEIPDB_KEY"); VT_KEY = E("VT_KEY"); SHODAN_KEY = E("SHODAN_KEY")
    # Adaptive deception (LLM runs here in the monitor, never inside the decoy)
    ANTHROPIC_API_KEY = E("ANTHROPIC_API_KEY"); ADAPTIVE_MODEL = E("ADAPTIVE_MODEL", "claude-haiku-5-5")
    # Burn & rebuild
    LIFECYCLE_BACKEND = E("LIFECYCLE_BACKEND", "noop")  # noop | docker
    DECOY_NAME = E("DECOY_NAME", "decoyx-decoy"); DECOY_IMAGE = E("DECOY_IMAGE", "decoyx-decoy")
    DECOY_NETWORKS = E("DECOY_NETWORKS", "decoyx_exposed,decoyx_deception_net")
    DECOY_ENV_FILE = E("DECOY_ENV_FILE", ".env"); DECOY_PUBLISH = E("DECOY_PUBLISH", "8080:8080")
    DECOY_IP_POOL = E("DECOY_IP_POOL", "")
    IDLE_BURN_MIN = int(E("IDLE_BURN_MIN", "15"))
    AUTO_BURN_ON_APPROVE = E("AUTO_BURN_ON_APPROVE", "1") == "1"
