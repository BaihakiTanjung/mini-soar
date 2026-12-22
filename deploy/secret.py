"""Generate deploy/soar-secret.yaml from /workspace/mini-soar/.env.

Never commit the output (gitignored). Apply with:
    python3 deploy/secret.py && kubectl apply -f deploy/soar-secret.yaml

ponytail: plain YAML on disk, no sealed-secrets/ESO. Add SOPS when the repo
needs to be cloneable by another operator.
"""
import base64, os, sys

ENV = "/workspace/mini-soar/.env"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "soar-secret.yaml")
KEYS = ("SOAR_AUTH_USER", "SOAR_AUTH_PASSWORD", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY")

env = {}
for line in open(ENV):
    line = line.strip()
    if line and not line.startswith("#"):
        key, _, val = line.partition("=")
        env[key] = val

missing = [k for k in KEYS if not env.get(k)]
if missing:
    sys.exit("missing in %s: %s" % (ENV, ", ".join(missing)))

lines = ["apiVersion: v1", "kind: Secret", "metadata:",
         "  name: soar-credentials", "  namespace: hermes",
         "type: Opaque", "data:"]
for k in KEYS:
    lines.append("  %s: %s" % (k, base64.b64encode(env[k].encode()).decode()))
open(OUT, "w").write("\n".join(lines) + "\n")
os.chmod(OUT, 0o600)
print("wrote", OUT, "keys:", ", ".join(KEYS))
