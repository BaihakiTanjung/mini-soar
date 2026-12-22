"""Atomicity: decide() must not commit before acting; a failed action must stop the playbook."""
import os

os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["ABUSEIPDB_API_KEY"] = ""
os.environ["SLACK_WEBHOOK_URL"] = ""
os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

from fastapi.testclient import TestClient

import app.main as main
from app.actions.registry import ACTIONS

client = TestClient(main.app)


async def _malicious(ip: str, **_):
    return {"malicious": True, "vt_score": 99, "abuse_score": 99, "details": {}}


async def _boom(**_):
    raise RuntimeError("firewall down")


def _park_case(monkeypatch, ip, user):
    """Drive the real playbook to the approval gate with a malicious enrich."""
    monkeypatch.setitem(ACTIONS, "enrich_ip", _malicious)
    j = client.post("/alert", json={
        "source": "test", "severity": "critical", "type": "suspicious_login",
        "src_ip": ip, "user": user,
    }).json()
    assert j["status"] == "awaiting_approval", j
    return j["case_id"], client.get("/approvals").json()[0]


def test_decide_action_error_is_recorded_and_case_failed(monkeypatch):
    case_id, ap = _park_case(monkeypatch, "203.0.113.44", "frank")
    monkeypatch.setitem(ACTIONS, "disable_user", _boom)

    r = client.post(f"/approvals/{ap['id']}/decide", json={"approve": True})
    assert r.status_code == 200, r.text  # 200 + failed case: operator sees the failure

    c = client.get(f"/cases/{case_id}").json()
    assert c["status"] == "failed", c
    last = c["actions_taken"][-1]
    assert last["action"] == "disable_user" and last["approved"] is True
    assert last["result"] == {"error": "firewall down"}, last
    # approval is decided, not left pending -> no unusable half-state
    assert client.get("/approvals").json() == []
    # decided approvals cannot be replayed
    assert client.post(f"/approvals/{ap['id']}/decide", json={"approve": True}).status_code == 400


def test_playbook_stops_after_failed_step(monkeypatch):
    """block_ip raises -> close_case must NOT run and the case must not close."""
    monkeypatch.setitem(ACTIONS, "enrich_ip", _malicious)
    monkeypatch.setitem(ACTIONS, "block_ip", _boom)
    j = client.post("/alert", json={
        "source": "test", "severity": "critical", "type": "suspicious_login",
        "src_ip": "203.0.113.45", "user": "gina",
    }).json()
    assert j["status"] == "failed", j
    acts = [a["action"] for a in client.get(f"/cases/{j['case_id']}").json()["actions_taken"]]
    assert acts == ["enrich_ip", "block_ip"], acts
