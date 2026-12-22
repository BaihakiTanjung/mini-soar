import uuid, secrets, os
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from app.database import engine, Base, get_db
from app.models import Case, Approval
from app.schemas import AlertIn, CaseOut, ApprovalDecision
from app.normalizer import normalize
from app.config import settings
from app.playbook_engine import load_playbooks, match_trigger, execute_playbook
from app.actions.registry import ACTIONS

app = FastAPI(title="Mini SOAR")

# ponytail: HTTP Basic on everything except /healthz. Empty SOAR_AUTH_PASSWORD
# disables auth (local tests + TestClient). Real SSO belongs in an ingress
# forwardAuth, not here.
AUTH_USER = os.environ.get("SOAR_AUTH_USER", "admin")
AUTH_PASS = os.environ.get("SOAR_AUTH_PASSWORD", "")

@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if AUTH_PASS and request.url.path != "/healthz":
        hdr = request.headers.get("authorization", "")
        ok = False
        if hdr.startswith("Basic "):
            try:
                import base64
                user, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
                ok = (secrets.compare_digest(user, AUTH_USER)
                      and secrets.compare_digest(pw, AUTH_PASS))
            except Exception:
                ok = False
        if not ok:
            return JSONResponse({"detail": "unauthorized"}, 401,
                                headers={"WWW-Authenticate": 'Basic realm="soar"'})
    return await call_next(request)

@app.get("/healthz")
def healthz():
    return {"ok": True}

# ponytail: create_all at import, not in a startup hook. Idempotent, and it works
# for TestClient without `with TestClient(app)`. Swap for Alembic when the schema starts migrating.
Base.metadata.create_all(bind=engine)

PLAYBOOKS = load_playbooks(settings.PLAYBOOK_DIR)

@app.post("/alert")
async def receive_alert(alert: AlertIn, db: Session = Depends(get_db)):
    norm = normalize(alert)
    case = Case(id=str(uuid.uuid4()), source=norm["source"],
                severity=norm["severity"], type=norm["type"],
                src_ip=norm["src_ip"], user=norm["user"],
                alert_json=norm, status="new")
    db.add(case); db.commit(); db.refresh(case)
    for pb in PLAYBOOKS:
        if match_trigger(norm, pb.get("trigger", {})):
            case.status = "running"; db.commit()
            await execute_playbook(pb, norm, case, db)
            break
    return {"case_id": case.id, "status": case.status}

@app.get("/cases", response_model=list[CaseOut])
def list_cases(db: Session = Depends(get_db)):
    return db.query(Case).order_by(Case.created_at.desc()).all()

@app.get("/cases/{case_id}", response_model=CaseOut)
def get_case(case_id: str, db: Session = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c: raise HTTPException(404, "not found")
    return c

@app.get("/approvals")
def list_approvals(db: Session = Depends(get_db)):
    return db.query(Approval).filter(Approval.status == "pending").all()

async def resume_playbook(case: Case, db: Session, start_after: str):
    """Continue the matching playbook after the approved step. Resume inside the
    FULL step list (not a slice) so condition labels still resolve correctly."""
    for pb in PLAYBOOKS:
        if not match_trigger(case.alert_json, pb.get("trigger", {})):
            continue
        steps = pb["steps"]
        ids = [s.get("id") for s in steps]
        i = ids.index(start_after) + 1 if start_after in ids else len(steps)
        await execute_playbook(pb, case.alert_json, case, db, start=i)
        return True
    return False


@app.post("/approvals/{approval_id}/decide")
async def decide(approval_id: int, decision: ApprovalDecision,
                 db: Session = Depends(get_db)):
    ap = db.query(Approval).filter(Approval.id == approval_id).first()
    if not ap: raise HTTPException(404, "approval not found")
    if ap.status != "pending": raise HTTPException(400, "already decided")
    case = db.query(Case).filter(Case.id == ap.case_id).first()
    if decision.approve:
        fn = ACTIONS.get(ap.action)
        try:
            result = await fn(**ap.params) if fn else {"error": "no action"}
        except Exception as e:
            result = {"error": str(e)}
        entry = {"action": ap.action, "params": ap.params,
                 "result": result, "approved": True}
    else:
        entry = {"action": ap.action, "params": ap.params, "approved": False}
    ap.status = "approved" if decision.approve else "rejected"
    case.actions_taken = (case.actions_taken or []) + [entry]
    # failed action -> case "failed"; never silently "closed". On success the
    # resume path owns the final status (execute_playbook closes it).
    failed = "error" in entry.get("result", {})
    case.status = "failed" if failed else ("running" if decision.approve else "closed")
    db.commit()
    if decision.approve and not failed:
        if not await resume_playbook(case, db, ap.resume_at):
            case.status = "closed"; db.commit()   # no playbook to resume: don't strand the case
    return {"status": ap.status}
