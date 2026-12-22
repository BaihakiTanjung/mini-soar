import os

os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["ABUSEIPDB_API_KEY"] = ""
os.environ["SLACK_WEBHOOK_URL"] = ""
os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session as _S  # noqa: F401

import app.main as main
from app.actions import enrich
from app.actions.registry import ACTIONS

client = TestClient(main.app)


async def _malicious(ip: str, **_):
    return {"malicious": True, "vt_score": 99, "abuse_score": 99, "details": {}}


def _patch_enrich(monkeypatch):
    # same dict object imported by playbook_engine and main
    monkeypatch.setitem(ACTIONS, "enrich_ip", _malicious)


def test_approve_resumes_rest_of_playbook(monkeypatch):
    """Real playbook: after approve, the post-gate step runs and the case closes."""
    _patch_enrich(monkeypatch)
    r = client.post("/alert", json={
        "source": "test", "severity": "critical", "type": "suspicious_login",
        "src_ip": "198.51.100.7", "user": "carol",
    })
    j = r.json()
    assert j["status"] == "awaiting_approval", j
    case_id = j["case_id"]

    pend = client.get("/approvals").json()
    assert len(pend) == 1 and pend[0]["action"] == "disable_user"

    r = client.post(f"/approvals/{pend[0]['id']}/decide", json={"approve": True})
    assert r.status_code == 200

    c = client.get(f"/cases/{case_id}").json()
    acts = [a["action"] for a in c["actions_taken"]]
    # resume must run the post-gate close step; the false-positive close_fp
    # branch must NOT run (it belongs to the on_false path).
    assert acts == ["enrich_ip", "block_ip", "disable_user", "close_case"], acts
    assert c["actions_taken"][-1]["params"]["reason"] == "Malicious IP blocked, user disabled"
    assert c["status"] == "closed"
    assert client.get("/approvals").json() == []


def test_reject_closes_without_resume(monkeypatch):
    _patch_enrich(monkeypatch)
    j = client.post("/alert", json={
        "source": "test", "severity": "critical", "type": "suspicious_login",
        "src_ip": "198.51.100.8", "user": "dave",
    }).json()
    pend = client.get("/approvals").json()
    client.post(f"/approvals/{pend[0]['id']}/decide", json={"approve": False})
    c = client.get(f"/cases/{j['case_id']}").json()
    assert [a["action"] for a in c["actions_taken"]] == ["enrich_ip", "block_ip", "disable_user"]
    assert c["status"] == "closed"


def test_second_gate_parks_again(monkeypatch):
    """A second require_approval later in the chain must park again, not run."""
    _patch_enrich(monkeypatch)
    pb = {
        "name": "double_gate", "trigger": {"type": "double_gate"},
        "steps": [
            {"id": "e", "action": "enrich_ip", "params": {"ip": "{{src_ip}}"}},
            {"id": "g1", "action": "disable_user", "params": {"user": "{{user}}"},
             "require_approval": True},
            {"id": "g2", "action": "block_ip", "params": {"ip": "{{src_ip}}"},
             "require_approval": True},
            {"id": "n", "action": "notify_slack", "params": {"message": "done"}},
        ],
    }
    main.PLAYBOOKS.append(pb)
    try:
        j = client.post("/alert", json={
            "source": "test", "severity": "high", "type": "double_gate",
            "src_ip": "198.51.100.9", "user": "erin",
        }).json()
        assert j["status"] == "awaiting_approval"
        case_id = j["case_id"]
        first = client.get("/approvals").json()[0]
        client.post(f"/approvals/{first['id']}/decide", json={"approve": True})

        c = client.get(f"/cases/{case_id}").json()
        assert c["status"] == "awaiting_approval", c
        assert [a["action"] for a in c["actions_taken"]] == ["enrich_ip", "disable_user"]

        second = client.get("/approvals").json()
        assert len(second) == 1 and second[0]["action"] == "block_ip"
        client.post(f"/approvals/{second[0]['id']}/decide", json={"approve": True})
        c = client.get(f"/cases/{case_id}").json()
        assert [a["action"] for a in c["actions_taken"]] == [
            "enrich_ip", "disable_user", "block_ip", "notify_slack"]
        assert c["status"] == "closed"
    finally:
        main.PLAYBOOKS.remove(pb)
