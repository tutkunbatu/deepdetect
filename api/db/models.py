"""
deepdetect - Database Models
SQLAlchemy ORM models — extended with Alert, User, AuditLog.
"""

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey,
    Integer, String, Text, func,
)
from api.db.base import Base


class Event(Base):
    """A classified network flow."""
    __tablename__ = "events"

    id            = Column(String,  primary_key=True)
    flow_id       = Column(String,  nullable=True,  index=True)
    src_ip        = Column(String,  nullable=False,  index=True)
    dst_ip        = Column(String,  nullable=False,  index=True)
    src_port      = Column(Integer)
    dst_port      = Column(Integer)
    proto         = Column(String)
    duration      = Column(Float)
    pkt_fwd       = Column(Integer)
    pkt_bwd       = Column(Integer)
    bytes_fwd     = Column(Integer)
    bytes_bwd     = Column(Integer)
    label         = Column(String,  nullable=False, index=True)
    confidence    = Column(Float,   nullable=False)
    model_version = Column(String)
    created_at    = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    def __repr__(self):
        return f"<Event {self.id}: {self.src_ip}->{self.dst_ip} [{self.label}]>"


class Alert(Base):
    """High-confidence attack events surfaced for analyst attention."""
    __tablename__ = "alerts"

    id            = Column(String,  primary_key=True)
    event_id      = Column(String,  ForeignKey("events.id"), nullable=True)
    src_ip        = Column(String,  nullable=False, index=True)
    dst_ip        = Column(String,  nullable=False)
    dst_port      = Column(Integer)
    label         = Column(String,  nullable=False, index=True)
    confidence    = Column(Float,   nullable=False)
    severity      = Column(String,  nullable=False, default="HIGH")  # LOW / MEDIUM / HIGH
    dismissed     = Column(Boolean, default=False, index=True)
    dismissed_by  = Column(String,  nullable=True)
    dismissed_at  = Column(DateTime(timezone=True), nullable=True)
    created_at    = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    def __repr__(self):
        return f"<Alert {self.id}: {self.label} conf={self.confidence}>"


class User(Base):
    """System user with role-based access."""
    __tablename__ = "users"

    id              = Column(String,  primary_key=True)
    username        = Column(String,  unique=True, nullable=False, index=True)
    email           = Column(String,  unique=True, nullable=True)
    hashed_password = Column(String,  nullable=False)
    role            = Column(String,  nullable=False, default="analyst")  # analyst | admin
    is_active       = Column(Boolean, default=True)
    created_at      = Column(DateTime(timezone=True), server_default=func.now())

    def __repr__(self):
        return f"<User {self.username} [{self.role}]>"


class AuditLog(Base):
    """Immutable audit trail for security-sensitive actions."""
    __tablename__ = "audit_logs"

    id         = Column(Integer,  primary_key=True, autoincrement=True)
    user_id    = Column(String,   ForeignKey("users.id"), nullable=True)
    username   = Column(String,   nullable=True)
    action     = Column(String,   nullable=False)      # e.g. "analyze", "upload_pcap"
    endpoint   = Column(String,   nullable=True)
    detail     = Column(Text,     nullable=True)       # JSON string with extra context
    ip_address = Column(String,   nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
