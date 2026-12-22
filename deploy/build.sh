#!/bin/sh
# Runs in the golang init container. Fetches the pinned source tarball onto the
# PVC and compiles the static binary to /data/bin/soar. This is the only place a
# binary can come from: no image build (docker/unshare are blocked in the pod)
# and the runtime image has no Go toolchain.
#
# GOCACHE/GOMODCACHE live on /data so a ref bump only recompiles what changed.
set -e
REF="${APP_REF:?APP_REF required}"
APP=/data/app

if [ -x /data/bin/soar ] && [ "$(cat /data/.ref 2>/dev/null)" = "$REF" ]; then
  echo "build: soar $REF already built, skipping"
  exit 0
fi

# wget the tarball instead of git clone: the golang:alpine image has no git, and
# the tarball URL pins the same commit the marker compares against.
echo "build: fetching $REF"
# retry: egress from the pod is flaky (observed wget exit 1 within ~1s right
# after a fresh push, then success). No --retry-on-http-error: a 404 should fail
# immediately, that is a bad ref not a bad network.
for i in 1 2 3 4 5; do
  wget -q -O /tmp/src.tgz "$TARBALL_URL" && break
  echo "build: wget failed (attempt $i), retrying" >&2
  sleep 5
  [ "$i" = 5 ] && { echo "build: cannot fetch $TARBALL_URL" >&2; exit 1; }
done
rm -rf "$APP" && mkdir -p "$APP"
tar -xzf /tmp/src.tgz -C "$APP" --strip-components=1
echo "$REF" > "$APP/.ref"

export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
export GOCACHE=/data/gocache GOMODCACHE=/data/gomodcache
cd "$APP"
# build to .new then rename: a failed or interrupted build never leaves a
# truncated binary that the next boot would happily exec.
go build -trimpath -buildvcs=false -o /data/bin/soar.new ./cmd/soar
mv /data/bin/soar.new /data/bin/soar
echo "$REF" > /data/.ref
echo "build: done $REF"
