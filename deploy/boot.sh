#!/bin/sh
# Main container (alpine, no Go toolchain): the golang init container has
# already fetched the source and compiled /data/bin/soar. Nothing to install —
# alpine justifies itself over distroless because the readiness story and the
# ops story both need a shell (this script, and `kubectl exec -- sh` when the
# pod misbehaves); the binary is static, so the image adds no runtime deps.
set -e
REF="${APP_REF:-master}"
if [ ! -x /data/bin/soar ]; then
  echo "boot: /data/bin/soar missing — init container did not build (ref $REF)" >&2
  exit 1
fi
if [ "$(cat /data/.ref 2>/dev/null)" != "$REF" ]; then
  echo "boot: binary ref $(cat /data/.ref 2>/dev/null) != $REF — stale, refusing" >&2
  exit 1
fi
echo "boot: starting soar $REF"
cd /data/app # PLAYBOOK_DIR=./playbooks is relative to the source tree
exec /data/bin/soar
