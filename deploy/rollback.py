#!/usr/bin/env python3
"""Roll back to the Python pod (the deployment that the Go port replaced).

`kubectl rollout undo` is not enough here: the Go rollout also rewrote the
`soar-boot` ConfigMap's boot.sh, so undoing only the Deployment would restore the
Python container with a boot.sh that expects /data/bin/soar. This restores both.

Also usable as a general "previous python deploy" recipe:

    kubectl -n hermes rollout undo deployment/soar
    # then restore the CM boot.sh if the Go build.sh replaced it

Rollback leaves /data/soar.db, /data/app and /data/bin untouched — the Python
boot.sh refetches when /data/app/.ref no longer matches its APP_REF.
"""
import os, sys
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
HERE = os.path.dirname(os.path.abspath(__file__))
REF = sys.argv[1] if len(sys.argv) > 1 else "e7368d70d8d8"  # last Python ref

# The Python runtime image + boot.sh; the init container and the Go image are
# dropped by patching them to null (merge-patch removes list entries only by
# index, so replace the whole template instead of patching the list).
boot = open(os.path.join(HERE, "boot-python.sh")).read()
cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "soar-boot", "namespace": NS},
      "data": {"boot.sh": boot, "build.sh": None}}
print("cm", k.req("PATCH", f"/api/v1/namespaces/{NS}/configmaps/soar-boot", cm,
                  ct="application/merge-patch+json")[0])
live = k.req("GET", f"/api/v1/namespaces/{NS}/configmaps/soar-boot")[1]["data"]
if live.get("boot.sh") != boot:
    sys.exit(f"cm soar-boot boot.sh: live {len(live.get('boot.sh') or '')} bytes != repo {len(boot)} bytes")

SECRET_KEYS = ["SOAR_AUTH_USER", "SOAR_AUTH_PASSWORD", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY"]
cred = lambda n: {"name": n, "valueFrom": {"secretKeyRef": {"name": "soar-credentials", "key": n}}}

dep = {
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "soar", "namespace": NS, "labels": {"app": "soar"}},
  "spec": {"replicas": 1, "strategy": {"type": "Recreate"},
    "selector": {"matchLabels": {"app": "soar"}},
    "template": {"metadata": {"labels": {"app": "soar"},
                              "annotations": {"rollout": "python-" + REF}},
      "spec": {
        "initContainers": None,
        "containers": [{
          "name": "api", "image": "python:3.11-slim",
          "command": ["sh", "/boot/boot.sh"],
          "env": [
            {"name": "DATABASE_URL", "value": "sqlite:////data/soar.db"},
            {"name": "PLAYBOOK_DIR", "value": "./playbooks"},
            *[cred(n) for n in SECRET_KEYS],
            {"name": "TARBALL_URL", "value": f"https://github.com/BaihakiTanjung/mini-soar/archive/{REF}.tar.gz"},
            {"name": "APP_REF", "value": REF},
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
