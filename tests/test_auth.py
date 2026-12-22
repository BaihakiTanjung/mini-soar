import pytest, base64
from fastapi.testclient import TestClient
import app.main as m

CREDS = base64.b64encode(b"admin:s3cret").decode()

@pytest.fixture
def guarded(monkeypatch):
    monkeypatch.setattr(m, "AUTH_PASS", "s3cret")
    monkeypatch.setattr(m, "AUTH_USER", "admin")
    return TestClient(m.app)

def test_healthz_open(guarded):
    assert guarded.get("/healthz").status_code == 200

def test_no_auth_401(guarded):
    r = guarded.get("/cases")
    assert r.status_code == 401 and "Basic" in r.headers["www-authenticate"]

def test_wrong_pass_401(guarded):
    bad = base64.b64encode(b"admin:nope").decode()
    assert guarded.get("/cases", headers={"Authorization": f"Basic {bad}"}).status_code == 401

def test_correct_pass_200(guarded):
    assert guarded.get("/cases", headers={"Authorization": f"Basic {CREDS}"}).status_code == 200

def test_auth_off_by_default():
    # empty password must not lock anything out (local dev / TestClient)
    assert TestClient(m.app).get("/cases").status_code == 200
