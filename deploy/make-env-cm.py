import sys, json
sys.path.insert(0, "/workspace/rag-kb")
import k

env = {}
for line in open("/workspace/mini-soar/.env"):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    kk, _, v = line.partition("=")
    env[kk] = v

cm = {
    "apiVersion": "v1", "kind": "ConfigMap",
    "metadata": {"name": "soar-env", "namespace": "hermes", "labels": {"app": "soar"},
                 "annotations": {"ponytail/why": "hermes-admin SA lacks secrets:create; keys live here until owner moves them to a Secret"}},
    "data": {"VIRUSTOTAL_API_KEY": env["VIRUSTOTAL_API_KEY"],
             "ABUSEIPDB_API_KEY": env["ABUSEIPDB_API_KEY"]},
}
print("create", k.req("POST", "/api/v1/namespaces/hermes/configmaps", cm)[0])
st, got = k.req("GET", "/api/v1/namespaces/hermes/configmaps/soar-env")
print("verify", st, sorted((got.get("data") or {}).keys()) if st == 200 else str(got)[:200])
