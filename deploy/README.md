# deploy/

No image build anywhere: the cluster pod cannot run docker/unshare, and the
runtime image has no toolchain. The source is fetched as a pinned GitHub tarball
onto the PVC and compiled there once.

| file | runs where | what it does |
|---|---|---|
| `build.sh` | init container `golang:1.24-alpine` | wget tarball (5 retries, declined 404), extract to `/data/app`, `go build` to `/data/bin/soar.new`, rename, write `/data/.ref` |
| `boot.sh` | main container `alpine:3.20` | refuse to start unless `/data/bin/soar` exists and `/data/.ref == APP_REF`; then `exec` it |
| `apply.py` | operator | renders the CM + Deployment, patches them, **reads the CM back** and exits nonzero if live bytes != repo bytes |
| `boot-python.sh` | main container, rollback only | the pre-cutover Python boot (pip into `/data/pylibs`, uvicorn) |
| `rollback.py` | operator | restores Python boot.sh in the CM **and** the Python Deployment (rev 19 shape) |
| `secret.py` | operator | renders `soar-secret.yaml` from `/workspace/mini-soar/.env` (gitignored) |

Usage:

    python3 deploy/apply.py <git-sha>          # deploy that ref (must be a Go ref)
    python3 deploy/apply.py --dry-run <sha>    # server-side validate only
    python3 deploy/rollback.py [python-ref]    # default e7368d70d8d8

The SHA is required: the pre-cutover default was a Python tree, and pinning the Go
manifest to it fails the init container at fetch/build time.

`kubectl rollout undo` alone is not enough for a rollback: the Go rollout also
rewrote `soar-boot`'s `boot.sh`, so the undone Python container would exec a wait
loop for `/data/bin/soar`. `rollback.py` fixes both halves.

PVC layout (`soar-data`, shared with the old Python pod, never wiped):

    /data/soar.db      case history — untouched by every step of the port
    /data/app          source tree for the current ref (PLAYBOOK_DIR=./playbooks)
    /data/bin/soar     static binary, CGO_ENABLED=0
    /data/gocache      GOCACHE      (cold build ~7m, warm ref bump ~13s)
    /data/gomodcache   GOMODCACHE
    /data/pylibs       pip --target from the Python era; kept for rollback only
