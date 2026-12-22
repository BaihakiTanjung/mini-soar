from pydantic import BaseModel
from typing import Optional

class AlertIn(BaseModel):
    source: str
    severity: str
    type: str
    src_ip: Optional[str] = None
    user: Optional[str] = None
    raw: Optional[dict] = None

class CaseOut(BaseModel):
    id: str
    source: str
    severity: str
    type: str
    src_ip: Optional[str]
    user: Optional[str]
    status: str
    enrichment: dict
    actions_taken: list
    class Config:
        from_attributes = True

class ApprovalDecision(BaseModel):
    approve: bool
