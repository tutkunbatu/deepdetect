"""
deepdetect - CRUD Operations
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from api.db.base import Base, SessionLocal, engine
from api.db.models import Alert, AuditLog, Event, User
from model.feature_config import ALERT_THRESHOLD

# Create all tables
Base.metadata.create_all(bind=engine)

def _severity(confidence: float) -> str:
    if confidence >= 0.95: return "HIGH"
    if confidence >= 0.85: return "MEDIUM"
    return "LOW"


# ─────────────────────────────── Events ──────────────────────────────────────

def is_alert(prediction: dict) -> bool:
    return prediction["label"] != "Normal" and prediction["confidence"] >= ALERT_THRESHOLD


def save_events(results: list[tuple[dict, dict]]) -> list[Event]:
    """Store (flow, prediction) pairs, plus alerts, in one transaction."""
    # Callers read the events after the session closes.
    db: Session = SessionLocal(expire_on_commit=False)
    try:
        events = []
        for flow, prediction in results:
            event = Event(
                id=str(uuid.uuid4()),
                src_ip=flow["src_ip"],
                dst_ip=flow["dst_ip"],
                src_port=flow["src_port"],
                dst_port=flow["dst_port"],
                proto=flow["proto"],
                duration=flow["flow_duration"],
                pkt_fwd=flow["pkt_fwd"],
                pkt_bwd=flow["pkt_bwd"],
                bytes_fwd=flow["bytes_fwd"],
                bytes_bwd=flow["bytes_bwd"],
                label=prediction["label"],
                confidence=prediction["confidence"],
                model_version=prediction["model_version"],
                created_at=datetime.now(timezone.utc),
            )
            events.append(event)
            if is_alert(prediction):
                db.add(Alert(
                    id=str(uuid.uuid4()),
                    event_id=event.id,
                    src_ip=event.src_ip,
                    dst_ip=event.dst_ip,
                    dst_port=event.dst_port,
                    label=event.label,
                    confidence=event.confidence,
                    severity=_severity(event.confidence),
                ))
        db.add_all(events)
        db.commit()
        return events
    finally:
        db.close()


def get_event_stats() -> dict:
    db: Session = SessionLocal()
    try:
        from sqlalchemy import func
        rows = db.query(Event.label, func.count(Event.id)).group_by(Event.label).all()
        by_label = {label: count for label, count in rows}
        total   = sum(by_label.values())
        normal  = by_label.get("Normal", 0)
        attacks = total - normal
        return {"total": total, "attacks": attacks, "normal": normal, "by_label": by_label}
    finally:
        db.close()


def list_events(limit: int = 50):
    db: Session = SessionLocal()
    try:
        return db.query(Event).order_by(Event.created_at.desc()).limit(limit).all()
    finally:
        db.close()


def get_event(event_id: str):
    db: Session = SessionLocal()
    try:
        return db.query(Event).filter(Event.id == event_id).first()
    finally:
        db.close()


# ─────────────────────────────── Alerts ──────────────────────────────────────

def list_alerts(include_dismissed: bool = False, limit: int = 100):
    db: Session = SessionLocal()
    try:
        q = db.query(Alert)
        if not include_dismissed:
            q = q.filter(Alert.dismissed == False)
        return q.order_by(Alert.created_at.desc()).limit(limit).all()
    finally:
        db.close()


def dismiss_alert(alert_id: str, username: str) -> bool:
    db: Session = SessionLocal()
    try:
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if not alert:
            return False
        alert.dismissed    = True
        alert.dismissed_by = username
        alert.dismissed_at = datetime.now(timezone.utc)
        db.commit()
        return True
    finally:
        db.close()


def get_alert_count() -> dict:
    db: Session = SessionLocal()
    try:
        total     = db.query(Alert).filter(Alert.dismissed == False).count()
        high      = db.query(Alert).filter(Alert.dismissed == False, Alert.severity == "HIGH").count()
        medium    = db.query(Alert).filter(Alert.dismissed == False, Alert.severity == "MEDIUM").count()
        return {"total": total, "high": high, "medium": medium}
    finally:
        db.close()


# ─────────────────────────────── Users ───────────────────────────────────────

def get_user_by_username(username: str) -> Optional[User]:
    db: Session = SessionLocal()
    try:
        return db.query(User).filter(User.username == username).first()
    finally:
        db.close()


def user_exists(username: str, email: Optional[str]) -> bool:
    db: Session = SessionLocal()
    try:
        match = User.username == username
        if email:
            match = match | (User.email == email)
        return db.query(User).filter(match).first() is not None
    finally:
        db.close()


def create_user(username: str, hashed_password: str, role: str = "analyst",
                email: Optional[str] = None) -> User:
    db: Session = SessionLocal()
    try:
        user = User(
            id=str(uuid.uuid4()),
            username=username,
            email=email,
            hashed_password=hashed_password,
            role=role,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user
    finally:
        db.close()


def list_users():
    db: Session = SessionLocal()
    try:
        return db.query(User).order_by(User.created_at).all()
    finally:
        db.close()


# ─────────────────────────── Audit log ───────────────────────────────────────

def log_action(action: str, username: Optional[str] = None, user_id: Optional[str] = None,
               endpoint: Optional[str] = None, detail: Optional[dict] = None,
               ip_address: Optional[str] = None):
    db: Session = SessionLocal()
    try:
        entry = AuditLog(
            user_id=user_id,
            username=username,
            action=action,
            endpoint=endpoint,
            detail=json.dumps(detail) if detail else None,
            ip_address=ip_address,
        )
        db.add(entry)
        db.commit()
    finally:
        db.close()


def list_audit_logs(limit: int = 200):
    db: Session = SessionLocal()
    try:
        return db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    finally:
        db.close()
