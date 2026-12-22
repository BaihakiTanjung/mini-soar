"""Build+push the image with a kaniko pod (docker/unshare are blocked in this pod).

Prints the pushed digest on success. Then: python3 deploy/apply.py sha256:<digest>
Usage: python3 deploy/build.py [git-ref]   (default: master)
"""
import sys, time
sys.path.insert(0, "/workspace/rag-kb")
import k

NS, NAME = "hermes", "soar-kaniko"
REF = sys.argv[1] if len(sys.argv) > 1 else "master"

k.req("DELETE", f"/api/v1/namespaces/{NS}/pods/{NAME}")
pod = {
    "apiVersion": "v1", "kind": "Pod",
    "metadata": {"name": NAME, "namespace": NS, "labels": {"app": "soar-kaniko"}},
    "spec": {"restartPolicy": "Never", "containers": [{
        "name": "kaniko",
        "image": "gcr.io/kaniko-project/executor:v1.23.2",
        "args": [
            f"--context=git://github.com/BaihakiTanjung/mini-soar.git#refs/heads/{REF}",
            "--dockerfile=Dockerfile",
            "--destination=ghcr.io/baihakitanjung/mini-soar:latest",
            "--digest-file=/dev/termination-log",
            "--cache=false", "--verbosity=info",
        ],
        "resources": {"requests": {"cpu": "200m", "memory": "256Mi"},
                      "limits": {"memory": "2Gi"}},
        "volumeMounts": [{"name": "docker-config", "mountPath": "/kaniko/.docker", "readOnly": True}],
    }],
        "volumes": [{"name": "docker-config", "secret": {
            "secretName": "ghcr-secret",
            "items": [{"key": ".dockerconfigjson", "path": "config.json"}]}}]}}
print("pod", k.req("POST", f"/api/v1/namespaces/{NS}/pods", pod)[0])

for _ in range(60):
    time.sleep(10)
    st, p = k.req("GET", f"/api/v1/namespaces/{NS}/pods/{NAME}")
    if p["status"].get("phase") in ("Succeeded", "Failed"):
        cs = (p["status"].get("containerStatuses") or [{}])[0]
        term = cs.get("state", {}).get("terminated", {})
        print("phase", p["status"]["phase"], "digest", term.get("message", "").strip())
        if p["status"]["phase"] != "Succeeded":
            print(k.pod_logs(NS, NAME, tail=30)[-1500:])
        sys.exit(0 if p["status"]["phase"] == "Succeeded" else 1)
print("timeout waiting for kaniko")
sys.exit(1)
