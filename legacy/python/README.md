# legacy/python — the FastAPI implementation, retired at the Go cutover

Moved here verbatim when the Go service took over (see the root README `## Deploy`
and `## Rollback`). Kept for one week as the rollback artifact; delete only on the
owner's word.

Run it locally from this directory:

    pip install -r requirements.txt
    DATABASE_URL=sqlite:///./local.db PLAYBOOK_DIR=../../playbooks \
      python -m uvicorn app.main:app --port 8000

`DATABASE_URL` is required: `app/config.py` has no sqlite default (it defaults to the
old postgres DSN), and `app/main.py` creates tables at import. This is also why the
root `.env` template is not usable here — export the vars, or pass them inline.
Keys: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` (empty ⇒ enrich returns benign).

Tests: `python -m pytest tests/ -q`

In the cluster use `python3 deploy/rollback.py <python-ref>` from the repo root —
it restores both the Deployment and the `soar-boot` ConfigMap, which the Go
rollout rewrote.
