"""
Campaign Repository — persists campaign metadata only.
Raw template content is NEVER stored to prevent misuse.
"""
from datetime import datetime
from sqlalchemy import Column, String, Float, Integer, DateTime, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from loguru import logger
import uuid

from app.core.database import Base
from app.core.exceptions import CampaignRepositoryException


class CampaignRecord(Base):
    __tablename__ = "campaign_records"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    campaign_name = Column(String(200), nullable=False)
    operator_email = Column(String(200), nullable=False, index=True)
    attack_vector = Column(String(50), nullable=False)
    target_company = Column(String(200), nullable=False)
    sophistication_level = Column(Integer)
    processing_time_ms = Column(Float)
    status = Column(String(20), default="GENERATED")
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    # NOTE: template content deliberately not stored


class CampaignRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def save_campaign(self, response) -> str:
        try:
            record = CampaignRecord(
                id=uuid.UUID(response.campaign_id),
                campaign_name=response.campaign_name,
                operator_email=response.operator,
                attack_vector=response.attack_vector.value,
                target_company=response.target_company,
                processing_time_ms=response.processing_time_ms,
            )
            self.session.add(record)
            await self.session.commit()
            logger.info(f"Campaign metadata saved | id={response.campaign_id}")
            return response.campaign_id
        except Exception as e:
            await self.session.rollback()
            raise CampaignRepositoryException(str(e), "save_campaign")

    async def get_campaigns_by_operator(self, operator: str, limit: int = 20):
        try:
            result = await self.session.execute(
                select(CampaignRecord)
                .where(CampaignRecord.operator_email == operator)
                .order_by(desc(CampaignRecord.created_at))
                .limit(min(limit, 100))
            )
            return result.scalars().all()
        except Exception as e:
            raise CampaignRepositoryException(str(e), "get_campaigns_by_operator")
