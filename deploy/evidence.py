"""Print the deploy/tls evidence block for the kanban card."""
import sys, json, base64, ssl, socket, subprocess, urllib.request
sys.path.insert(0, "/workspace/rag-kb")
import k

NS = "hermes"
st, d = k.req("GET", f"/apis/apps/v1/namespaces/{NS}/deployments/soar")
c = d["spec"]["template"]["spec"]["containers"][0]
print("deployment soar: ready %s/%s  strategy=%s  image=%s" % (
    d["status"].get("readyReplicas", 0), d["spec"]["replicas"],
    d["spec"]["strategy"]["type"], c["image"]))
print("  env:", ", ".join(e["name"] for e in c["env"]),
      "| envFrom:", [e["configMapRef"]["name"] for e in c.get("envFrom", [])])
print("  probes:", sorted(c["readinessProbe"]["httpGet"].keys()))
st, pvc = k.req("GET", f"/api/v1/namespaces/{NS}/persistentvolumeclaims/soar-data")
print("pvc soar-data: %s %s" % (pvc["status"]["phase"], pvc["spec"]["resources"]["requests"]))
st, svc = k.req("GET", f"/api/v1/namespaces/{NS}/services/soar")
print("service soar: %s %s" % (svc["spec"]["type"], svc["spec"]["ports"]))
st, ing = k.req("GET", f"/apis/networking.k8s.io/v1/namespaces/{NS}/ingresses/soar-ingress")
print("ingress soar-ingress: host=%s tls=%s" % (
    ing["spec"]["rules"][0]["host"], ing["spec"]["tls"][0]["secretName"]))
print("  class-issuer annotation:", ing["metadata"]["annotations"].get("cert-manager.io/cluster-issuer"))
st, np = k.req("GET", f"/apis/networking.k8s.io/v1/namespaces/{NS}/networkpolicies/allow-traefik-to-soar")
print("netpol allow-traefik-to-soar: port %s from traefik/kube-system" %
      np["spec"]["ingress"][0]["ports"][0]["port"])
st, cm = k.req("GET", f"/api/v1/namespaces/{NS}/configmaps/soar-env")
print("configmap soar-env keys:", sorted(cm["data"]))

# served TLS chain
ctx = ssl.create_default_context()
with socket.create_connection(("soar.baihakialbiruni.dev", 443), 30) as s:
    with ctx.wrap_socket(s, server_hostname="soar.baihakialbiruni.dev") as ss:
        cert = ss.getpeercert()
print("tls issuer:", dict(x[0] for x in cert["issuer"]))
print("tls subject:", dict(x[0] for x in cert["subject"]))
print("tls expires:", cert["notAfter"])

# api
AUTH = ""
for e in c["env"]:
    if e["name"] == "SOAR_AUTH_PASSWORD" and e.get("value"):
        AUTH = base64.b64encode(
            f"{c['env'][2]['value']}:{e['value']}".encode()).decode()
for path in ("/healthz", "/cases"):
    req = urllib.request.Request("https://soar.baihakialbiruni.dev" + path)
    req.add_header("User-Agent", "curl/8.5.0")
    if AUTH:
        req.add_header("Authorization", "Basic " + AUTH)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()[:120]
            print(f"GET {path} -> {r.status} {r.headers.get('content-type')} {body!r}")
    except Exception as e:
        print(f"GET {path} -> error {e}")
req = urllib.request.Request("https://soar.baihakialbiruni.dev/cases")
req.add_header("User-Agent", "curl/8.5.0")
try:
    urllib.request.urlopen(req, timeout=30)
    print("GET /cases (no creds) -> 200")
except Exception as e:
    print("GET /cases (no creds) ->", getattr(e, "code", e))
