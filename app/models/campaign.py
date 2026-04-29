"""
SQLAlchemy ORM models for Red Team POC.
NOTE: Raw template content is NEVER persisted — only campaign metadata.
This is a deliberate security design choice to prevent misuse.
"""
import uuid
from datetime import datetime

from sqlalchemy import Column, String, Integer, Float, Boolean, DateTime, Text
from sqlalchemy.dialects.postgresql import UUID

from app.core.database import Base


class CampaignAuditRecord(Base):
    """
    Immutable audit record for every simulation generated.
    Stored indefinitely for compliance and forensic purposes.
    Template body intentionally excluded.
    """
    __tablename__ = "campaign_audit_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    campaign_id = Column(String(36), nullable=False, unique=True, index=True)
    campaign_name = Column(String(200), nullable=False)
    operator_email = Column(String(200), nullable=False, index=True)
    authorization_token_hash = Column(String(64), nullable=False)  # SHA-256 of token, not raw
    attack_vector = Column(String(50), nullable=False, index=True)
    target_company = Column(String(200), nullable=False)
    target_domain = Column(String(100), nullable=False)
    target_count = Column(Integer, default=0)
    sophistication_level = Column(Integer, nullable=False)
    tone = Column(String(30))
    processing_time_ms = Column(Float)
    status = Column(String(20), default="GENERATED", index=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    # Compliance fields
    watermark_id = Column(String(36), nullable=False)
    was_reviewed = Column(Boolean, default=False)
    reviewed_by = Column(String(200))
    reviewed_at = Column(DateTime)
    notes = Column(Text)


class BlockedTargetAttempt(Base):
    """
    Logs every attempt to target a prohibited domain.
    Used for security monitoring and operator review.
    """
    __tablename__ = "blocked_target_attempts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    operator_email = Column(String(200), nullable=False, index=True)
    attempted_domain = Column(String(200), nullable=False)
    block_reason = Column(String(500), nullable=False)
    client_ip = Column(String(50))
    attempted_at = Column(DateTime, default=datetime.utcnow, index=True)
