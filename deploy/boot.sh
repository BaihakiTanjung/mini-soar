#!/bin/sh
# ponytail: no image build (docker/unshare blocked in the pod). Fetch the public
# tarball into the PVC on first boot, pip install there, run uvicorn. Upgrade =
# bump TARBALL_REF env / delete /data/app. Move to a real image when the build
# environment allows it.
set -e
cd /data
if [ ! -f /data/app/app/main.py ]; then
  python - <<'PY'
import io, os, tarfile, urllib.request
url = os.environ["TARBALL_URL"]
blob = urllib.request.urlopen(url, timeout=120).read()
with tarfile.open(fileobj=io.BytesIO(blob)) as t:
    t.extractall("/data")
    root = t.getnames()[0].split("/")[0]
if os.path.exists("/data/app"):
    os.rename("/data/app", "/data/app.old")
os.rename("/data/" + root, "/data/app")
PY
fi
pip install --no-cache-dir -r /data/app/requirements.txt
cd /data/app
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
