import re, ast, yaml
from pathlib import Path
from typing import Any
from sqlalchemy.orm import Session
from app.actions.registry import ACTIONS
from app.models import Case, Approval

def load_playbooks(playbook_dir: str) -> list:
    playbooks = []
    for f in Path(playbook_dir).glob("*.yaml"):
        with open(f) as fh:
            p = yaml.safe_load(fh)
            p["_file"] = str(f)
            playbooks.append(p)
    return playbooks

def match_trigger(alert: dict, trigger: dict) -> bool:
    if alert.get("type") != trigger.get("type"):
        return False
    sev = trigger.get("severity")
    if sev and alert.get("severity") not in (sev if isinstance(sev, list) else [sev]):
        return False
    return True

def render(value: Any, ctx: dict) -> Any:
    if isinstance(value, str):
        def repl(m):
            key = m.group(1).strip()
            cur = ctx
            for part in key.split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
                if cur is None: break
            return str(cur) if cur is not None else ""
        return re.sub(r"\{\{\s*([^}]+)\s*\}\}", repl, value)
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    return value

def eval_condition(cond: str, ctx: dict) -> bool:
    # ponytail: only `<expr> ==|!= <python-literal>` is supported. Alert data is
    # compared as a Python literal, never eval'd as source. Need richer
    # conditions -> separate whitelisted-AST card.
    rendered = render(cond, ctx).strip()
    m = re.fullmatch(r"(.+?)\s*(==|!=)\s*(.+)", rendered)
    if not m:
        return False
    left, op, right = (g.strip() for g in m.groups())
    try:
        left = ctx[left] if left in ctx else ast.literal_eval(left)
        right = ast.literal_eval(right)
    except Exception:
        return False
    return (left == right) if op == "==" else (left != right)

async def run_step(step: dict, ctx: dict, db: Session, case: Case):
    if "parallel" in step:
        for sub in step["parallel"]:
            await run_step(sub, ctx, db, case)
        return
    if "condition" in step:
        truthy = eval_condition(step["condition"], ctx)
        ctx["_next_label"] = step.get("on_true") if truthy else step.get("on_false")
        return
    action_name = step.get("action")
    if not action_name: return
    params = render(step.get("params", {}), ctx)
    if step.get("require_approval"):
        db.add(Approval(case_id=case.id, action=action_name,
                        params=params, status="pending",
                        resume_at=step.get("id")))
        case.status = "awaiting_approval"
        db.commit()
        return
    fn = ACTIONS.get(action_name)
    result = {"error": f"unknown action {action_name}"} if not fn else None
    if fn:
        try:
            result = await fn(**params)
        except Exception as e:
            result = {"error": str(e)}
    ctx[step.get("id", action_name)] = result
    case.actions_taken = (case.actions_taken or []) + [
        {"action": action_name, "params": params, "result": result}]
    if "error" in result:
        case.status = "failed"
        db.commit()
        return
    db.commit()

async def execute_playbook(playbook: dict, alert: dict, case: Case, db: Session,
                           start: int = 0):
    ctx = {**alert, "case_id": case.id}
    steps = playbook["steps"]
    labels = {s.get("id"): i for i, s in enumerate(steps)}
    # ponytail: the engine is linear; a jump lands on its target and then keeps
    # walking forward — so a branch label would run even when it wasn't chosen.
    # Track jump targets and skip them unless we jumped there. Need real
    # exclusive branches (nested if/else) -> rewrite the engine, not this map.
    targets = {s.get(k) for s in steps for k in ("on_true", "on_false")} - {None}
    allowed = start
    i = start
    while i < len(steps):
        jumped = False
        if steps[i].get("id") in targets and i != allowed:
            i += 1
            continue
        await run_step(steps[i], ctx, db, case)
        # a failed step stops the playbook: later containment steps must not run
        if case.status in ("awaiting_approval", "failed"): return
        if "_next_label" in ctx:
            label = ctx.pop("_next_label")
            if label in labels:
                i = labels[label]; allowed = i; jumped = True
        if not jumped:
            i += 1
    case.status = "closed"
    db.commit()
