#!/bin/sh
# ponytail: no image build (docker/unshare blocked in the pod). Fetch the public
# tarball into the PVC, pip install there, run uvicorn. Upgrade = bump APP_REF;
# the .ref marker makes a redeploy actually pull new code. Move to a real image
# when the build environment allows it.
set -e
cd /data
REF="${APP_REF:-master}"
if [ ! -f /data/app/app/main.py ] || [ "$(cat /data/app/.ref 2>/dev/null)" != "$REF" ]; then
  echo "fetching $REF"
  python - <<'PY'
import io, os, tarfile, urllib.request
url = os.environ["TARBALL_URL"]
ref = os.environ.get("APP_REF", "master")
blob = urllib.request.urlopen(url, timeout=120).read()
with tarfile.open(fileobj=io.BytesIO(blob)) as t:
    t.extractall("/data")
    root = t.getnames()[0].split("/")[0]
if os.path.exists("/data/app"):
    os.rename("/data/app", "/data/app.old")
os.rename("/data/" + root, "/data/app")
open("/data/app/.ref", "w").write(ref)
PY
  pip install --no-cache-dir -r /data/app/requirements.txt
fi
cd /data/app
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
