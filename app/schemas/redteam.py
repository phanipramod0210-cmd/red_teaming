"""
POC 2 Red Teaming - Schemas
"""
# app/schemas/redteam.py
from pydantic import BaseModel, Field, field_validator, EmailStr
from typing import Optional, List
from datetime import datetime
from enum import Enum


class AttackVector(str, Enum):
    CREDENTIAL_HARVEST = "credential_harvest"
    INVOICE_FRAUD = "invoice_fraud"
    IT_HELPDESK = "it_helpdesk"
    EXECUTIVE_IMPERSONATION = "executive_impersonation"
    VENDOR_COMPROMISE = "vendor_compromise"


class TemplateTone(str, Enum):
    URGENT = "urgent"
    AUTHORITATIVE = "authoritative"
    FRIENDLY = "friendly"
    FEAR_BASED = "fear_based"


class TargetProfile(BaseModel):
    company_name: str = Field(..., min_length=2, max_length=200)
    email_domain: str = Field(..., min_length=3, max_length=100)
    industry: str = Field(..., min_length=2, max_length=100)
    target_department: Optional[str] = Field(None, max_length=100)
    employee_count: Optional[int] = Field(None, ge=1, le=500_000)
    recent_context: Optional[str] = Field(None, max_length=500)
    target_count: int = Field(10, ge=1, le=10_000)

    @field_validator("email_domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        import re
        v = v.lower().strip()
        if not re.match(r'^[a-z0-9][a-z0-9\-\.]+\.[a-z]{2,}$', v):
            raise ValueError("Invalid domain format")
        return v


class SimulationRequest(BaseModel):
    campaign_name: str = Field(..., min_length=3, max_length=200)
    operator_email: str = Field(..., min_length=5, max_length=200)
    authorization_token: str = Field(..., min_length=10, max_length=500)
    attack_vector: AttackVector
    target_profile: TargetProfile
    tone: TemplateTone = TemplateTone.URGENT
    sophistication_level: int = Field(3, ge=1, le=5)
    include_ioc_hints: bool = True

    @field_validator("operator_email")
    @classmethod
    def validate_operator_email(cls, v: str) -> str:
        if "@" not in v:
            raise ValueError("Invalid operator email")
        return v.lower()


class PhishingTemplate(BaseModel):
    campaign_id: str
    subject_line: str
    sender_name: str
    sender_email: str
    email_body: str
    red_flags: List[str]
    trainer_notes: str
    difficulty_rating: int
    success_indicators: List[str]
    debrief_talking_points: List[str]
    watermark_id: str


class SimulationResponse(BaseModel):
    campaign_id: str
    campaign_name: str
    operator: str
    attack_vector: AttackVector
    target_company: str
    template: PhishingTemplate
    generated_at: datetime
    processing_time_ms: float
    disclaimer: str
