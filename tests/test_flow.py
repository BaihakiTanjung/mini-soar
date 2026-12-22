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


def test_eval_condition_payloads_inert(tmp_path):
    """Alert-controlled data must never reach eval as source. Both payloads
    from the critical review (t_dfc6e7e6) must be inert, and no marker file
    may be created."""
    from app.playbook_engine import eval_condition

    marker = "/tmp/pwned_eval"
    assert not os.path.exists(marker)

    # branch bypass attempt
    assert eval_condition('{{user}} == "bob"', {"user": '1==1 or "z"'}) is False
    # RCE attempt
    rce = f'__import__("os").system("touch {marker}")'
    assert eval_condition("{{user}} == 'bob'", {"user": rce}) is False
    assert not os.path.exists(marker)

    # legitimate comparison still works, incl. the shipped-document shape
    assert eval_condition("{{x}} == True", {"x": True}) is True
    assert eval_condition("{{x}} != True", {"x": False}) is True

