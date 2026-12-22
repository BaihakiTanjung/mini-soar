# Mini-SOAR

Minimal Security Orchestration, Automation & Response platform. One FastAPI service, one Postgres, YAML playbooks — no queue, no agent framework.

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
cp .env.example .env        # add VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY
docker-compose up --build
```

API on `http://localhost:8000`, docs on `/docs`.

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
python -m pytest tests/ -q
```

Four tests, no network, no Postgres. They blank the API keys before importing the app, so the false branch is exercised deterministically.

## Notes

- `Base.metadata.create_all()` runs at import rather than in a FastAPI startup hook — a startup hook does not fire for `TestClient(app)` unless you use it as a context manager. Swap in Alembic when the schema starts changing.
- Concrete actions (`block_ip`, `disable_user`) are **simulated**; they return a result and record it. Wire them to your firewall / IdP before you trust them.
- `.env` is gitignored. `.env.example` is the template. Never commit real keys.

## Auth

HTTP Basic on every path except `/healthz`. Set `SOAR_AUTH_USER` / `SOAR_AUTH_PASSWORD`;
empty password disables auth (local dev + tests).

## Deploy

No image build needed. `python3 deploy/apply.py <git-sha>` renders the ConfigMap
(boot script), PVC, Deployment (python:3.11-slim pulls the public tarball at the
pinned sha into the PVC), Service and Ingress for `soar.baihakialbiruni.dev`.
