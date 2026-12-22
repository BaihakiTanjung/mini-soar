import json, sys, base64, os, secrets as pysecrets
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
HERE = os.path.dirname(os.path.abspath(__file__))
# repo root: in a worktree .env still lives in the primary tree, so resolve it
# via the gitdir rather than assuming $PWD is the checkout root.
ROOT = os.path.dirname(HERE)
# pin the SHA so a redeploy necessarily pulls a different tarball (the .ref marker
# compares against this exact string). Bump it after every push.
# No default on purpose: the old default (70854741cdb7) is a Python tree with no
# go.mod, and deploying it under the Go manifest fails the init container.
ARGS = [a for a in sys.argv[1:] if not a.startswith("-")]
if not ARGS:
    sys.exit("usage: apply.py [--dry-run] <git-sha>   (an explicit Go ref is required)")
APP_REF = ARGS[0]
# --dry-run: server-side validate only (?dryRun=All). Exists so a verification
# harness never has to hand-roll a payload — a hand-rolled one is how a
# placeholder body once reached the live CM. Safe by construction.
DRY = "--dry-run" in sys.argv
Q = "?dryRun=All" if DRY else ""

env = {}
ENV_FILE = os.path.join(ROOT, ".env") if os.path.exists(os.path.join(ROOT, ".env")) else "/workspace/mini-soar/.env"
for line in open(ENV_FILE):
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

boot = open(os.path.join(HERE, "boot.sh")).read()
build = open(os.path.join(HERE, "build.sh")).read()
# guard: a truncated/placeholder body must never reach the cluster. A 1-byte
# `"x"` data map once landed here and left the deployment un-restartable
# (init exit 127); size is the cheap proxy for "this is a real script".
for _n, _v in (("boot.sh", boot), ("build.sh", build)):
    if len(_v) < 200 or "\n" not in _v:
        sys.exit(f"apply: refusing to push {_n}: {len(_v)} bytes looks like a stub")

cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "soar-boot", "namespace": NS},
      "data": {"boot.sh": boot, "build.sh": build}}
code, body = k.req("PATCH", f"/api/v1/namespaces/{NS}/configmaps/soar-boot{Q}", cm,
                   ct="application/merge-patch+json")
print("cm", code, {"boot.sh": len(boot), "build.sh": len(build)})
# Read back: the live object is what the pod actually mounts, and a stale or
# placeholder body there takes the service down on the next restart (it did once).
live = k.req("GET", f"/api/v1/namespaces/{NS}/configmaps/soar-boot")[1]["data"]
for f, want in (("boot.sh", boot), ("build.sh", build)):
    if live.get(f) != want:
        sys.exit(f"cm soar-boot {f}: live {len(live.get(f) or '')} bytes != repo {len(want)} bytes")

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
                              "annotations": {"rollout": "go-" + APP_REF}},
      "spec": {
        # golang init container compiles /data/bin/soar; the main container is
        # alpine + that static binary. Both mount the same PVC, so the binary and
        # the GOCACHE survive a restart.
        "initContainers": [{
          "name": "build", "image": "golang:1.24-alpine",
          "command": ["sh", "/boot/build.sh"],
          "env": [
            {"name": "APP_REF", "value": APP_REF},
            {"name": "TARBALL_URL", "value": f"https://github.com/BaihakiTanjung/mini-soar/archive/{APP_REF}.tar.gz"},
          ],
          "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "boot", "mountPath": "/boot"}],
          # compile needs real CPU+RSS (modernc sqlite is a large pure-Go build);
          # 1Gi keeps the cold cache build off the node's memory pressure path.
          "resources": {"requests": {"cpu": "100m", "memory": "256Mi"},
                        "limits": {"cpu": "2", "memory": "1Gi"}},
        }],
        "containers": [{
          "name": "api", "image": "alpine:3.20",
          "command": ["sh", "/boot/boot.sh"],
          "env": [
            {"name": "DATABASE_URL", "value": "sqlite:////data/soar.db"},
            {"name": "PLAYBOOK_DIR", "value": "./playbooks"},
            *[cred(n) for n in SECRET_KEYS],
            {"name": "APP_REF", "value": APP_REF},
          ],
          "ports": [{"name": "http", "containerPort": 8000}],
          "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8000}, "initialDelaySeconds": 10, "periodSeconds": 10, "failureThreshold": 30},
          "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "boot", "mountPath": "/boot"}],
          "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"memory": "256Mi"}},
        }],
        "volumes": [
          {"name": "data", "persistentVolumeClaim": {"claimName": "soar-data"}},
          {"name": "boot", "configMap": {"name": "soar-boot", "defaultMode": 493}},
        ],
      }}}}

code, body = k.req("PATCH", f"/apis/apps/v1/namespaces/{NS}/deployments/soar{Q}", dep,
                   ct="application/merge-patch+json")
print("deployment", code, {"dry_run": DRY} if DRY else "", "" if code < 300 else str(body)[:300])
