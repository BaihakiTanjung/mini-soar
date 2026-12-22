# Mini-SOAR

Minimal Security Orchestration, Automation & Response platform. One Go service, one SQLite file, YAML playbooks — no queue, no agent framework.

## What it actually does

```
alert ──▶ normalize ──▶ match trigger ──▶ run playbook steps
                                              ├── enrich_ip   (VirusTotal + AbuseIPDB)
                                              ├── condition   (branch on malicious)
                                              ├── block_ip    (auto)
                                              ├── disable_user (needs human approval)
                                              └── notify_slack
```

Every executed step and its result is appended to `case.actions_taken`, so a case is its own audit log. Steps flagged `require_approval: true` stop the playbook, park the case at `awaiting_approval`, and resume only when someone decides.

## Quick start

```bash
export DATABASE_URL=sqlite:///./soar.db   # .env.example is the template; nothing reads it
go run ./cmd/soar                         # or: go build -o soar ./cmd/soar && ./soar
```

The binary reads the **process environment only** — there is no dotenv loader, so
a `.env` file is inert config you keep on disk. Export it (`set -a; . ./.env; set +a`)
or pass the vars inline. `DATABASE_URL` must point at a sqlite file you own; the
value the cluster uses (`sqlite:////data/soar.db`) is the PVC path.

API on `http://localhost:8000`. No docs route — the surface is the five endpoints
below (byte-for-byte the FastAPI responses; `internal/httpapi/testdata/parity.json`
holds the captured bodies).

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/alert` | Ingest an alert, create a case, run the matching playbook |
| GET | `/cases` | List cases, newest first |
| GET | `/cases/{id}` | One case with its full action trail |
| GET | `/approvals` | Pending approvals |
| POST | `/approvals/{id}/decide` | `{"approve": true\|false}` — executes or records the refusal |

## Try it

```bash
curl -X POST http://localhost:8000/alert -H "Content-Type: application/json" \
  -d '{"source":"wazuh","severity":"high","type":"suspicious_login",
       "src_ip":"185.220.101.1","user":"alice"}'
```

With valid enrichment keys that IP comes back malicious (VT 14 / AbuseIPDB 100), so the playbook blocks the IP and parks `disable_user` for approval:

```
{"case_id":"…","status":"awaiting_approval"}
```

Then `POST /approvals/1/decide {"approve":true}` closes the case.

Without keys, `enrich_ip` returns `{"malicious": false}` and the playbook takes the false branch straight to `close_case` — no approval is raised for a benign alert.

## Playbooks

`playbooks/*.yaml`. A trigger matches on `type` plus optional `severity` (string or list). Steps support:

- `action` + `params` — params are `{{ }}` templated against the alert context and prior step results (`{{enrich_ip.malicious}}`)
- `condition` + `on_true` / `on_false` — jump to a step id
- `parallel` — a list of sub-steps, run in order
- `require_approval: true` — park the case

Values are rendered from the step context only; `eval_condition` runs with `__builtins__` emptied. That is not a sandbox — playbooks are trusted config, so keep them that way.

## Tests

```bash
go test ./...
```

Table-driven, no network, no PVC. `internal/httpapi/testdata/parity.json` holds
bodies captured from the live FastAPI service; the handler tests assert byte
equality against them, so "the Go port matches Python" is a test, not a claim.
Blank `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` to force the false branch.

## Layout

```
cmd/soar/            main: config, store, engine, HTTP server
internal/config/     env parsing (same vars as the old pydantic Settings)
internal/store/      sqlite (modernc, pure Go, CGO off) — case + approval rows
internal/playbook/   YAML parse, condition eval, step runner
internal/actions/    enrich_ip / block_ip / disable_user / notify_slack
internal/httpapi/    router, basic auth, error bodies, parity fixtures
playbooks/           YAML playbooks (trusted config)
deploy/              apply.py, build.sh, boot.sh, rollback.py
legacy/python/       the FastAPI implementation, kept for rollback
```

## Rollback

`legacy/python/` is the Python tree, moved there intact at cutover and kept for
one week. See `## Deploy` for the exact restore command and why a bare
`kubectl rollout undo` is not enough.

## Notes

- The store opens the sqlite file and creates the schema at boot; there is no
  migration tool. Swap in a migration when the schema starts changing.
- Concrete actions (`block_ip`, `disable_user`) are **simulated**; they return a
  result and record it. Wire them to your firewall / IdP before you trust them.
- `.env` is gitignored and **not read by the binary** — export the vars, or use
  `set -a; . ./.env; set +a`. `.env.example` is the template. Never commit real keys.

## Auth

HTTP Basic on every path except `/healthz`. Set `SOAR_AUTH_USER` / `SOAR_AUTH_PASSWORD`;
empty password disables auth (local dev + tests).

## Deploy

No image build needed. `python3 deploy/apply.py <git-sha>` renders the ConfigMap
(`boot.sh` + `build.sh`), Deployment and updates the existing PVC/Service/Ingress.
`apply.py` reads the ConfigMap back after patching and exits nonzero if the live
bytes differ from the repo files — the pod mounts the live object, so a stale or
placeholder body there is a restart-time outage even when the manifest is right.

How the binary gets there: the Deployment's **init container** (`golang:1.24-alpine`,
`sh /boot/build.sh`) fetches the pinned tarball into `/data/app` and compiles
`/data/bin/soar` with `CGO_ENABLED=0`. The main container is `alpine:3.20` and just
`exec /data/bin/soar` — the runtime image is only there for `sh` (the boot script and
`kubectl exec` debugging); the binary is static, so distroless would add nothing but
would remove the shell operators actually use. There is no Go toolchain on the nodes
and no image build anywhere (docker/unshare are blocked in the pod).

Caches: `GOCACHE=/data/gocache`, `GOMODCACHE=/data/gomodcache`, both on the PVC.

Measured on the live cluster (vps-38, `golang:1.24-alpine`, 2 CPU / 1Gi limit):

| case | wall time |
|---|---|
| cold PVC, cold cache (tarball + all modules + full build) | 7m03s (18:44:42 → 18:51:45) |
| warm cache, warm-pass 2 same ref (marker short-circuit) | 3s (19:00:13 → 19:00:16), binary not rebuilt |
| warm cache, new ref (03f8c64 → d30699b, one-line shell change) | 13s (19:10:58 → 19:11:11) |

The cold 7m is almost all module download (`modernc.org/sqlite` +
`modernc.org/libc` are large pure-Go packages); the warm ref bump only recompiles
changed packages against the cached GOCACHE/GOMODCACHE.

Rollback to the Python pod:

    python3 deploy/rollback.py [python-ref]   # default e7368d70d8d8

`kubectl rollout undo` alone is NOT enough: the Go rollout also rewrote the
`soar-boot` ConfigMap's `boot.sh` (the Python one is kept here as
`deploy/boot-python.sh`), so undoing only the Deployment leaves the Python
container running a shell script that waits for `/data/bin/soar`. `rollback.py`
restores both (removes the init container, sets `python:3.11-slim`, restores the
Python boot.sh). `/data/soar.db` is untouched throughout, so case history survives
in either direction.
