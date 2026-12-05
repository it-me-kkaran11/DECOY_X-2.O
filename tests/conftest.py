import sys, pathlib, pytest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "decoys"))
from app import create_app, auth

H = {"X-Requested-With": "decoyx"}

@pytest.fixture
def app(tmp_path):
    from app import util, adaptive
    util._hits.clear(); adaptive._cache.clear()
    a = create_app({"DB_PATH": str(tmp_path / "t.db"), "INGEST_KEY": "k", "ADMIN_PASSWORD": "adminpass1", "TESTING": True,
                    "PUBLIC_BASE_URL": "https://decoy.example.test", "SLACK_SIGNING_SECRET": "sss", "SLACK_ALLOWED_USERS": "U1"})
    auth.create_user("ana", "analystpw1", "analyst")
    return a

def _login(app, u, p):
    c = app.test_client()
    assert c.post("/api/login", json={"username": u, "password": p}, headers=H).status_code == 200
    return c

@pytest.fixture
def admin(app): return _login(app, "admin", "adminpass1")
@pytest.fixture
def analyst(app): return _login(app, "ana", "analystpw1")
