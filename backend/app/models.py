from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    Boolean,
    DateTime,
    ForeignKey,
    JSON,
    Text
)
from sqlalchemy.orm import relationship
from datetime import datetime

from .database import Base


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    api_key = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    events = relationship("SecurityEvent", back_populates="organization")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False)

    timestamp = Column(DateTime, default=datetime.utcnow)
    source_ip = Column(String)
    dest_ip = Column(String)
    event_type = Column(String)
    username = Column(String)
    success = Column(Boolean)
    features = Column(JSON)
    request_path = Column(String, nullable=True)
    organization = relationship("Organization", back_populates="events")
    detections = relationship("DetectionResult", back_populates="event")


class DetectionResult(Base):
    __tablename__ = "detection_results"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), nullable=False)

    model_name = Column(String)
    predicted_label = Column(String)
    confidence = Column(Float)
    severity = Column(String)
    explanation = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)

    event = relationship("SecurityEvent", back_populates="detections")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="admin")
    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )
    created_at = Column(DateTime, default=datetime.utcnow)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )
    name = Column(String(100), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String, unique=True, nullable=False, index=True)
    type = Column(String, default="ip")
    data = Column(JSON)
    fetched_at = Column(DateTime, default=datetime.utcnow)


class Analysis(Base):
    __tablename__ = "analyses"

    id = Column(Integer, primary_key=True, index=True)

    detection_id = Column(
        Integer,
        ForeignKey("detection_results.id"),
        nullable=False
    )

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    model = Column(String)
    result = Column(JSON)
    sources = Column(JSON)
    grounded = Column(Boolean, default=False)

    created_at = Column(DateTime, default=datetime.utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    title = Column(String(200), nullable=False)
    status = Column(String(20), default="open", index=True)
    severity = Column(String(20), nullable=False)
    category = Column(String(50), nullable=False)
    source_ip = Column(String(64), index=True, nullable=False)

    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)

    detection_count = Column(Integer, default=0)
    risk_score = Column(Float, nullable=True)
    resolution_note = Column(Text, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )


class IncidentDetection(Base):
    __tablename__ = "incident_detections"

    incident_id = Column(
        Integer,
        ForeignKey("incidents.id"),
        primary_key=True
    )

    detection_id = Column(
        Integer,
        ForeignKey("detection_results.id"),
        primary_key=True
    )


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)

    incident_id = Column(
        Integer,
        ForeignKey("incidents.id"),
        nullable=False,
        index=True
    )

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    status = Column(String(20), default="running")
    review_status = Column(String(20), default="not_required")

    model = Column(String(100), nullable=False)

    risk = Column(JSON, nullable=True)
    report = Column(JSON, nullable=True)
    error = Column(Text, nullable=True)

    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)

    reviewed_by = Column(Integer, nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    review_note = Column(Text, nullable=True)


class AgentActivity(Base):
    __tablename__ = "agent_activity"

    id = Column(Integer, primary_key=True, index=True)

    investigation_id = Column(
        Integer,
        ForeignKey("investigations.id"),
        nullable=False,
        index=True
    )

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    agent = Column(String(50), nullable=False)
    status = Column(String(20), nullable=False)

    output = Column(JSON, nullable=False)
    duration_ms = Column(Integer, default=0)

    created_at = Column(DateTime, default=datetime.utcnow)


class AutomationKey(Base):
    __tablename__ = "automation_keys"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )
    name = Column(String(100), nullable=False)
    key_hash = Column(
        String(64),
        unique=True,
        nullable=False,
        index=True
    )
    active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )
    kind = Column(String(50), nullable=False)
    severity = Column(String(20), nullable=False)
    title = Column(String(200), nullable=False)
    incident_id = Column(Integer, nullable=True)
    delivered = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    user_id = Column(Integer, nullable=True)

    action = Column(String(100), nullable=False)
    resource = Column(String(100), nullable=False)

    detail = Column(JSON, nullable=True)
    ip_address = Column(String(64), nullable=True)

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        index=True
    )