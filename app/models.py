from sqlalchemy import Column, String, Integer, DateTime, JSON, ForeignKey
from sqlalchemy.sql import func
from app.database import Base

class Case(Base):
    __tablename__ = "cases"
    id = Column(String, primary_key=True)
    source = Column(String, index=True)
    severity = Column(String)
    type = Column(String, index=True)
    src_ip = Column(String, nullable=True)
    user = Column(String, nullable=True)
    status = Column(String, default="new")
    alert_json = Column(JSON)
    enrichment = Column(JSON, default=dict)
    actions_taken = Column(JSON, default=list)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

class Approval(Base):
    __tablename__ = "approvals"
    id = Column(Integer, primary_key=True, autoincrement=True)
    case_id = Column(String, ForeignKey("cases.id"), index=True)
    action = Column(String)
    params = Column(JSON)
    status = Column(String, default="pending")
    # id of the step that parked here; resume continues after it
    resume_at = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
