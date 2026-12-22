# legacy/python — the FastAPI implementation, retired at the Go cutover

Moved here verbatim when the Go service took over (see the root README `## Deploy`
and `## Rollback`). Kept for one week as the rollback artifact; delete only on the
owner's word.

Run it locally from this directory:

    cp ../../.env.example .env      # edit keys
    pip install -r requirements.txt
    PLAYBOOK_DIR=../../playbooks python -m uvicorn app.main:app --port 8000

Tests: `python -m pytest tests/ -q`

In the cluster use `python3 deploy/rollback.py <python-ref>` from the repo root —
it restores both the Deployment and the `soar-boot` ConfigMap, which the Go
rollout rewrote.
