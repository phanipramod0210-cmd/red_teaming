"""
Red Team API Routes.
Rate limited to 5/minute — every generation is expensive and auditable.
"""
from fastapi import APIRouter, Depends, Query
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.schemas.redteam import SimulationRequest, SimulationResponse
from app.services.redteam_service import RedTeamService
from app.repositories.campaign_repository import CampaignRepository

limiter = Limiter(key_func=get_remote_address)
redteam_router = APIRouter()


def get_service(db: AsyncSession = Depends(get_db)) -> RedTeamService:
    repo = CampaignRepository(db)
    return RedTeamService(repo)


@redteam_router.post(
    "/simulate",
    response_model=SimulationResponse,
    summary="Generate Phishing Simulation Template",
)
@limiter.limit("5/minute")
async def generate_simulation(
    request: SimulationRequest,
    service: RedTeamService = Depends(get_service),
):
    """
    Generate a context-aware phishing simulation template.

    **Authorization required**: Pass a valid `authorization_token` prefixed with `REDTEAM_AUTHORIZED_`.

    **Prohibited targets**: Government (.gov, .mil), healthcare domains.

    **Watermarking**: All templates include [SECURITY SIMULATION] in subject and HTML watermark.

    **Rate limit**: 5 requests/minute per IP.
    """
    return await service.generate_simulation(request)


@redteam_router.get("/campaigns", summary="List Campaigns by Operator")
@limiter.limit("20/minute")
async def list_campaigns(
    operator_email: str = Query(..., min_length=5),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    """List campaign metadata for an operator. Template content is never returned."""
    repo = CampaignRepository(db)
    campaigns = await repo.get_campaigns_by_operator(operator_email, limit)
    return {
        "operator": operator_email,
        "campaigns": [
            {
                "campaign_id": str(c.id),
                "campaign_name": c.campaign_name,
                "attack_vector": c.attack_vector,
                "target_company": c.target_company,
                "created_at": c.created_at.isoformat(),
            }
            for c in campaigns
        ],
    }


__all__ = ["redteam_router"]
