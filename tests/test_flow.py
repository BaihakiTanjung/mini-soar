import os

# Blank the third-party keys BEFORE importing the app: the playbook's enrich
# step would otherwise call VirusTotal/AbuseIPDB with whatever is in .env and
# make this test slow, flaky and network-dependent.
os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["ABUSEIPDB_API_KEY"] = ""
os.environ["SLACK_WEBHOOK_URL"] = ""
os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_alert_ingestion():
    r = client.post("/alert", json={
        "source": "test", "severity": "high",
        "type": "suspicious_login",
        "src_ip": "1.2.3.4", "user": "alice"
    })
    assert r.status_code == 200
    assert "case_id" in r.json()


def test_full_flow_approval_gate():
    """No keys -> enrich says not malicious -> playbook takes the false branch
    and closes, so no approval is created. That is the whole point of the gate:
    a benign alert must not ask a human for permission."""
    r = client.post("/alert", json={
        "source": "test", "severity": "critical",
        "type": "suspicious_login",
        "src_ip": "203.0.113.9", "user": "bob"
    })
    case_id = r.json()["case_id"]
    assert r.json()["status"] == "closed"
    c = client.get("/cases/%s" % case_id).json()
    assert c["actions_taken"][0]["action"] == "enrich_ip"
    assert c["actions_taken"][-1]["action"] == "close_case"
    assert client.get("/approvals").json() == []


def test_no_match_playbook_leaves_case_new():
    r = client.post("/alert", json={
        "source": "test", "severity": "low",
        "type": "port_scan", "src_ip": "192.0.2.1"
    })
    assert r.json()["status"] == "new"


def test_unknown_case_404():
    assert client.get("/cases/nope").status_code == 404
