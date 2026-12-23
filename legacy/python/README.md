# legacy/python — the FastAPI implementation, retired at the Go cutover

Moved here verbatim when the Go service took over (see the root README `## Deploy`
and `## Rollback`). Kept for one week as the rollback artifact; delete only on the
owner's word.

Run it locally from this directory:

    pip install -r requirements.txt
    DATABASE_URL=sqlite:///./local.db PLAYBOOK_DIR=../../playbooks \
      python -m uvicorn app.main:app --port 8000

`DATABASE_URL` is required: `app/config.py` has no sqlite default (it defaults to the
old postgres DSN), and `app/main.py` creates tables at import. The root `.env`
template happens to work here **only** because its `DATABASE_URL` is already a
relative sqlite path — but its `PLAYBOOK_DIR=./playbooks` resolves to nothing from
this directory, so pass `PLAYBOOK_DIR` inline (or export it) or you run with zero
playbooks. Keys: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` (empty ⇒ enrich benign).

Tests: `python -m pytest tests/ -q`

In the cluster use `python3 deploy/rollback.py <python-ref>` from the repo root —
it restores both the Deployment and the `soar-boot` ConfigMap, which the Go
rollout rewrote.
