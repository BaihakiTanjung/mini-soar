import json, sys, base64, os, secrets as pysecrets
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
# pin the SHA so a redeploy necessarily pulls a different tarball (the .ref marker
# compares against this exact string). Bump it after every push.
APP_REF = sys.argv[1] if len(sys.argv) > 1 else "70854741cdb7"

env = {}
for line in open("/workspace/mini-soar/.env"):
    line = line.strip()
    if not line or line.startswith("#"): continue
    key, _, val = line.partition("=")
    env[key] = val

# auth password: reuse a stable one so re-deploy does not lock the owner out
PW_FILE = "/workspace/mini-soar/deploy/.soar_password"
if os.path.exists(PW_FILE):
    SOAR_PW = open(PW_FILE).read().strip()
else:
    SOAR_PW = pysecrets.token_urlsafe(18)
    with open(PW_FILE, "w") as fh:
        fh.write(SOAR_PW)
    os.chmod(PW_FILE, 0o600)

boot = open("/workspace/mini-soar/deploy/boot.sh").read()

cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "soar-boot", "namespace": NS},
      "data": {"boot.sh": boot}}
print("cm", k.req("PATCH", f"/api/v1/namespaces/{NS}/configmaps/soar-boot", cm,
                  ct="application/merge-patch+json")[0])

# Credentials live in Secret `soar-credentials` (deploy/secret.py). Guarded GET:
# fall back to plaintext env only if the Secret is absent, so a fresh cluster
# still deploys without a hard dependency on the secret generator.
SECRET = "soar-credentials"
SECRET_KEYS = ["SOAR_AUTH_USER", "SOAR_AUTH_PASSWORD", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY"]
has_secret = k.req("GET", f"/api/v1/namespaces/{NS}/secrets/{SECRET}")[0] == 200
print("secret", SECRET, "found" if has_secret else "MISSING -> plaintext fallback")

def cred(name):
    if has_secret:
        return {"name": name, "valueFrom": {"secretKeyRef": {"name": SECRET, "key": name}}}
    if name == "SOAR_AUTH_PASSWORD":
        return {"name": name, "value": SOAR_PW}
    if name == "SOAR_AUTH_USER":
        return {"name": name, "value": env.get("SOAR_AUTH_USER") or "admin"}
    return {"name": name, "value": env.get(name, "")}

dep = {
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "soar", "namespace": NS, "labels": {"app": "soar"}},
  "spec": {"replicas": 1, "strategy": {"type": "Recreate"},
    "selector": {"matchLabels": {"app": "soar"}},
    "template": {"metadata": {"labels": {"app": "soar"},
                              "annotations": {"rollout": "secretref-" + APP_REF}},
      "spec": {
        "containers": [{
          "name": "api", "image": "python:3.11-slim",
          "command": ["sh", "/boot/boot.sh"],
          "env": [
            {"name": "DATABASE_URL", "value": "sqlite:////data/soar.db"},
            {"name": "PLAYBOOK_DIR", "value": "./playbooks"},
            *[cred(n) for n in SECRET_KEYS],
            {"name": "TARBALL_URL", "value": f"https://github.com/BaihakiTanjung/mini-soar/archive/{APP_REF}.tar.gz"},
            {"name": "APP_REF", "value": APP_REF},
          ],
          "ports": [{"name": "http", "containerPort": 8000}],
          "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8000}, "initialDelaySeconds": 10, "periodSeconds": 10, "failureThreshold": 30},
          "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "boot", "mountPath": "/boot"}],
          "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
        }],
        "volumes": [
          {"name": "data", "persistentVolumeClaim": {"claimName": "soar-data"}},
          {"name": "boot", "configMap": {"name": "soar-boot", "defaultMode": 493}},
        ],
      }}}}

code, body = k.req("PATCH", f"/apis/apps/v1/namespaces/{NS}/deployments/soar", dep,
                   ct="application/merge-patch+json")
print("deployment", code, "" if code < 300 else str(body)[:300])
