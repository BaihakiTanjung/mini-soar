"""End-to-end smoke against the public deploy: alert -> enrich -> approve -> closed.

Real API shape: POST /alert -> {case_id,status}; GET /approvals -> [Approval];
POST /approvals/{id}/decide {"approve":bool}; case reason lives in
actions_taken[].params.reason of the close_case step.
"""
import sys, json, base64, urllib.request, urllib.error
sys.path.insert(0, "/workspace/rag-kb")
import k

BASE = "https://soar.baihakialbiruni.dev"
st, d = k.req("GET", "/apis/apps/v1/namespaces/hermes/deployments/soar")
env = {e["name"]: e.get("value") for e in d["spec"]["template"]["spec"]["containers"][0]["env"]}
AUTH = ""
if env.get("SOAR_AUTH_PASSWORD"):
    AUTH = base64.b64encode(f"{env['SOAR_AUTH_USER']}:{env['SOAR_AUTH_PASSWORD']}".encode()).decode()


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if AUTH:
        req.add_header("Authorization", "Basic " + AUTH)
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "curl/8.5.0")  # CF 1010 blocks python-urllib UA
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]


def case_summary(c):
    reason = next((a["params"].get("reason") for a in c.get("actions_taken") or []
                   if a.get("action") == "close_case"), None)
    actions = [a.get("action") for a in c.get("actions_taken") or []]
    return {"status": c.get("status"), "reason": reason, "actions": actions,
            "enrichment": c.get("enrichment")}


print("healthz", call("GET", "/healthz"))
st, resp = call("POST", "/alert", {"source": "smoke", "severity": "high",
                                   "type": "suspicious_login",
                                   "src_ip": "185.220.101.1", "user": "alice"})
print("alert", st, resp)
cid = resp.get("case_id") if isinstance(resp, dict) else None
if not cid:
    sys.exit(1)

st, c = call("GET", f"/cases/{cid}")
print("case-after-alert", st, json.dumps(case_summary(c)))

st, aps = call("GET", "/approvals")
print("approvals", st, [{"id": a["id"], "case_id": a["case_id"], "action": a["action"]} for a in aps]
      if st == 200 else aps)
mine = [a for a in aps if a["case_id"] == cid] if st == 200 else []
for a in mine:
    st, dec = call("POST", f"/approvals/{a['id']}/decide", {"approve": True})
    print("decide", a["id"], st, dec)
    print("replay", call("POST", f"/approvals/{a['id']}/decide", {"approve": True}))

st, c2 = call("GET", f"/cases/{cid}")
print("case-final", st, json.dumps(case_summary(c2)))
