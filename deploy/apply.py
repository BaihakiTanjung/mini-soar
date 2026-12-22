import json, sys, base64, os
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
def b64(s): return base64.b64encode(s.encode()).decode()

boot = open("/workspace/mini-soar/deploy/boot.sh").read()

env = {}
for line in open("/workspace/mini-soar/.env"):
    line = line.strip()
    if not line or line.startswith("#"): continue
    key, _, val = line.partition("=")
    env[key] = val

# --- secret (API keys only; DB path is plain env, not a secret) ---
sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "soar-env", "namespace": NS},
       "type": "Opaque",
       "data": {kk: b64(env[kk]) for kk in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY") if env.get(kk)}}
print("secret", k.req("POST", f"/api/v1/namespaces/{NS}/secrets", sec)[0])

# --- configmap with boot.sh ---
cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "soar-boot", "namespace": NS},
      "data": {"boot.sh": boot}}
print("cm", k.req("POST", f"/api/v1/namespaces/{NS}/configmaps", cm)[0])

# --- pvc ---
pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
       "metadata": {"name": "soar-data", "namespace": NS},
       "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "local-path",
                "resources": {"requests": {"storage": "1Gi"}}}}
print("pvc", k.req("POST", f"/api/v1/namespaces/{NS}/persistentvolumeclaims", pvc)[0])

# --- deployment ---
dep = {
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "soar", "namespace": NS, "labels": {"app": "soar"}},
  "spec": {"replicas": 1, "strategy": {"type": "Recreate"},
    "selector": {"matchLabels": {"app": "soar"}},
    "template": {"metadata": {"labels": {"app": "soar"}},
      "spec": {
        "containers": [{
          "name": "api", "image": "python:3.11-slim",
          "command": ["sh", "/boot/boot.sh"],
          "env": [
            {"name": "DATABASE_URL", "value": "sqlite:////data/soar.db"},
            {"name": "PLAYBOOK_DIR", "value": "./playbooks"},
            {"name": "VIRUSTOTAL_API_KEY", "valueFrom": {"secretKeyRef": {"name": "soar-env", "key": "VIRUSTOTAL_API_KEY"}}},
            {"name": "ABUSEIPDB_API_KEY", "valueFrom": {"secretKeyRef": {"name": "soar-env", "key": "ABUSEIPDB_API_KEY"}}},
            {"name": "TARBALL_URL", "value": "https://github.com/BaihakiTanjung/mini-soar/archive/refs/heads/master.tar.gz"},
          ],
          "ports": [{"name": "http", "containerPort": 8000}],
          "readinessProbe": {"httpGet": {"path": "/cases", "port": 8000}, "initialDelaySeconds": 15, "periodSeconds": 10, "failureThreshold": 30},
          "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "boot", "mountPath": "/boot"}],
          "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
        }],
        "volumes": [
          {"name": "data", "persistentVolumeClaim": {"claimName": "soar-data"}},
          {"name": "boot", "configMap": {"name": "soar-boot", "defaultMode": 493}},
        ],
      }}}}
print("deployment", k.req("POST", f"/apis/apps/v1/namespaces/{NS}/deployments", dep)[0])

# --- service ---
svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "soar", "namespace": NS},
       "spec": {"type": "ClusterIP", "selector": {"app": "soar"},
                "ports": [{"name": "http", "port": 80, "targetPort": 8000}]}}
print("service", k.req("POST", f"/api/v1/namespaces/{NS}/services", svc)[0])

# --- ingress ---
ing = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
  "metadata": {"name": "soar-ingress", "namespace": NS,
    "annotations": {"cert-manager.io/cluster-issuer": "letsencrypt-prod"}},
  "spec": {
    "tls": [{"hosts": ["soar.baihakialbiruni.dev"], "secretName": "wildcard-baihakialbiruni-tls"}],
    "rules": [{"host": "soar.baihakialbiruni.dev",
      "http": {"paths": [{"path": "/", "pathType": "Prefix",
        "backend": {"service": {"name": "soar", "port": {"number": 80}}}}]}}]}}
print("ingress", k.req("POST", f"/apis/networking.k8s.io/v1/namespaces/{NS}/ingresses", ing)[0])
