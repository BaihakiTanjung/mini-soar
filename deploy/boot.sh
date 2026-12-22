#!/bin/sh
# ponytail: no image build (docker/unshare blocked in the pod). Fetch the public
# tarball into the PVC, pip install into the PVC too, run uvicorn. Both the code
# and the deps must live on /data — a fresh container starts with an empty
# site-packages, so anything installed outside the PVC is lost on restart.
# Upgrade = bump APP_REF. Move to a real image when the build env allows it.
set -e
cd /data
REF="${APP_REF:-master}"
PYLIBS=/data/pylibs
export PYTHONPATH="$PYLIBS:$PYTHONPATH"

if [ ! -f /data/app/app/main.py ] || [ "$(cat /data/app/.ref 2>/dev/null)" != "$REF" ]; then
  echo "fetching $REF"
  python - <<'PY'
import io, os, shutil, tarfile, urllib.request
url = os.environ["TARBALL_URL"]
ref = os.environ.get("APP_REF", "master")
blob = urllib.request.urlopen(url, timeout=120).read()
with tarfile.open(fileobj=io.BytesIO(blob)) as t:
    t.extractall("/data")
    root = t.getnames()[0].split("/")[0]
if os.path.exists("/data/app"):
    shutil.rmtree("/data/app.old", ignore_errors=True)
    os.rename("/data/app", "/data/app.old")
os.rename("/data/" + root, "/data/app")
open("/data/app/.ref", "w").write(ref)
PY
fi

if [ ! -f "$PYLIBS/.deps-$REF" ]; then
  echo "installing deps for $REF"
  pip install --no-cache-dir --target "$PYLIBS" -r /data/app/requirements.txt
  touch "$PYLIBS/.deps-$REF"
fi

cd /data/app
exec python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
