"""Deploy mini-soar to ns hermes: PVC, Deployment (pinned image digest), Service, Ingress.

Usage: python3 deploy/apply.py <image-digest>
  docker/unshare are blocked in this pod, so images are built by a kaniko pod
  (see deploy/build.py) and pinned here by digest for reproducible rollouts.

Credentials: hermes-admin SA has no secrets:create, so the API keys live in
ConfigMap soar-env (owner-approved plaintext pod-spec risk) and are injected via
envFrom. Move them to a Secret the moment RBAC allows.
"""
import sys, os
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
DIGEST = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("IMAGE_DIGEST", "")
if not DIGEST.startswith("sha256:"):
    sys.exit("usage: apply.py sha256:<digest>  (build with deploy/build.sh)")
IMAGE = f"ghcr.io/baihakitanjung/mini-soar@{DIGEST}"

# API keys + auth: read .env once. Merge-patch only (a full PUT would wipe the CM data map).
env = {}
for line in open("/workspace/mini-soar/.env"):
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        kk, _, v = line.partition("=")
        env[kk] = v

# Auth is OPT-IN: owner accepted an open demo API for this card, so an empty
# SOAR_AUTH_PASSWORD disables the Basic middleware. Set it in .env before ever
# exposing this outside the demo. (Real SSO belongs in an ingress forwardAuth.)
SOAR_PW = env.get("SOAR_AUTH_PASSWORD", "")

pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
       "metadata": {"name": "soar-data", "namespace": NS},
       "spec": {"accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}}}}
if k.req("GET", f"/api/v1/namespaces/{NS}/persistentvolumeclaims/soar-data")[0] == 404:
    print("pvc", k.req("POST", f"/api/v1/namespaces/{NS}/persistentvolumeclaims", pvc)[0])
else:
    print("pvc exists")

cm = {"apiVersion": "v1", "kind": "ConfigMap",
      "metadata": {"name": "soar-env", "namespace": NS, "labels": {"app": "soar"}},
      "data": {kk: env[kk] for kk in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY") if kk in env}}
print("env-cm", k.req("PATCH", f"/api/v1/namespaces/{NS}/configmaps/soar-env", cm,
                      ct="application/merge-patch+json")[0])

dep = {
    "apiVersion": "apps/v1", "kind": "Deployment",
    "metadata": {"name": "soar", "namespace": NS, "labels": {"app": "soar"}},
    "spec": {"replicas": 1, "strategy": {"type": "Recreate"},
             "selector": {"matchLabels": {"app": "soar"}},
             "template": {"metadata": {"labels": {"app": "soar"}},
                          "spec": {
                              "imagePullSecrets": [{"name": "ghcr-secret"}],
                              "containers": [{
                                  "name": "api", "image": IMAGE,
                                  "imagePullPolicy": "IfNotPresent",
                                  "env": [
                                      {"name": "DATABASE_URL", "value": "sqlite:////data/soar.db"},
                                      {"name": "PLAYBOOK_DIR", "value": "./playbooks"},
                                      {"name": "SOAR_AUTH_USER", "value": "admin"},
                                      {"name": "SOAR_AUTH_PASSWORD", "value": SOAR_PW},
                                  ],
                                  "envFrom": [{"configMapRef": {"name": "soar-env", "optional": True}}],
                                  "ports": [{"name": "http", "containerPort": 8000}],
                                  "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8000},
                                                     "initialDelaySeconds": 5, "periodSeconds": 10,
                                                     "failureThreshold": 12},
                                  "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8000},
                                                    "initialDelaySeconds": 20, "periodSeconds": 20,
                                                    "failureThreshold": 3},
                                  "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                                  "resources": {"requests": {"cpu": "50m", "memory": "128Mi"},
                                                "limits": {"memory": "512Mi"}},
                              }],
                              "volumes": [{"name": "data",
                                           "persistentVolumeClaim": {"claimName": "soar-data"}}],
                          }}}}
print("deployment", k.req("PATCH", f"/apis/apps/v1/namespaces/{NS}/deployments/soar", dep,
                          ct="application/merge-patch+json")[0])

svc = {"apiVersion": "v1", "kind": "Service",
       "metadata": {"name": "soar", "namespace": NS, "labels": {"app": "soar"}},
       "spec": {"selector": {"app": "soar"},
                "ports": [{"name": "http", "port": 80, "targetPort": 8000}]}}
print("service", k.req("PATCH", f"/api/v1/namespaces/{NS}/services/soar", svc,
                       ct="application/merge-patch+json")[0])

ing = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
       "metadata": {"name": "soar-ingress", "namespace": NS,
                    "annotations": {"cert-manager.io/cluster-issuer": "letsencrypt-prod"}},
       "spec": {"tls": [{"hosts": ["soar.baihakialbiruni.dev"],
                         "secretName": "wildcard-baihakialbiruni-tls"}],
                "rules": [{"host": "soar.baihakialbiruni.dev",
                           "http": {"paths": [{"path": "/", "pathType": "Prefix",
                                               "backend": {"service": {"name": "soar",
                                                                       "port": {"number": 80}}}}]}}]}}
print("ingress", k.req("PATCH", f"/apis/networking.k8s.io/v1/namespaces/{NS}/ingresses/soar-ingress",
                       ing, ct="application/merge-patch+json")[0])

# ns default-deny-ingress drops traffic from Traefik; open the app port explicitly
np = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
      "metadata": {"name": "allow-traefik-to-soar", "namespace": NS},
      "spec": {"podSelector": {"matchLabels": {"app": "soar"}},
               "policyTypes": ["Ingress"],
               "ingress": [{"from": [{"podSelector": {"matchLabels": {
                   "app.kubernetes.io/name": "traefik"}},
                   "namespaceSelector": {"matchLabels": {
                       "kubernetes.io/metadata.name": "kube-system"}}}],
                            "ports": [{"protocol": "TCP", "port": 8000}]}]}}
print("netpol", k.req("PATCH", f"/apis/networking.k8s.io/v1/namespaces/{NS}/networkpolicies/allow-traefik-to-soar",
                      np, ct="application/merge-patch+json")[0])

print()
print("image:", IMAGE)
print("auth:", "BASIC (SOAR_AUTH_USER/SOAR_AUTH_PASSWORD)" if SOAR_PW else "open (no SOAR_AUTH_PASSWORD)")
print("verify: curl -sI https://soar.baihakialbiruni.dev/healthz")
print("smoke:  python3 deploy/smoke-public.py")
