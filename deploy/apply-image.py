"""Pin the real image (built by kaniko) on hermes/soar, keeping existing auth env.

boot.sh approach superseded: pip into the PVC + tar-rename breaks on redeploy
(/data/app.old non-empty) and puts deps outside the image.
"""
import sys, json
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
DIGEST = sys.argv[1]

st, d = k.req("GET", f"/apis/apps/v1/namespaces/{NS}/deployments/soar")
cur = d["spec"]["template"]["spec"]["containers"][0]
keep = {e["name"]: e["value"] for e in cur.get("env", []) if "value" in e}

container = {
    "name": "api",
    "image": f"ghcr.io/baihakitanjung/mini-soar@{DIGEST}",
    "imagePullPolicy": "IfNotPresent",
    "ports": [{"name": "http", "containerPort": 8000}],
    "env": [
        {"name": "DATABASE_URL", "value": "sqlite:////data/soar.db"},
        {"name": "PLAYBOOK_DIR", "value": "./playbooks"},
        {"name": "SOAR_AUTH_USER", "value": keep.get("SOAR_AUTH_USER", "admin")},
        {"name": "SOAR_AUTH_PASSWORD", "value": keep.get("SOAR_AUTH_PASSWORD", "")},
    ],
    "envFrom": [{"configMapRef": {"name": "soar-env", "optional": True}}],
    "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8000},
                       "initialDelaySeconds": 5, "periodSeconds": 10, "failureThreshold": 12},
    "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8000},
                      "initialDelaySeconds": 20, "periodSeconds": 20, "failureThreshold": 3},
    "volumeMounts": [{"name": "data", "mountPath": "/data"}],
    "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
}

patch = {"spec": {"strategy": {"type": "Recreate"},
                  "template": {"spec": {
                      "imagePullSecrets": [{"name": "ghcr-secret"}],
                      "containers": [container],
                      "volumes": [{"name": "data",
                                   "persistentVolumeClaim": {"claimName": "soar-data"}}]}}}}

st, r = k.req("PATCH", f"/apis/apps/v1/namespaces/{NS}/deployments/soar", patch,
              ct="application/merge-patch+json")
print("patch", st, (r.get("metadata") or {}).get("generation") if isinstance(r, dict) else r)
