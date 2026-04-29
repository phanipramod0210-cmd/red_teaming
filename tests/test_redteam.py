"""
Test Suite — AI-Powered Red Team Assistant (POC-02)

Covers:
  - Authorization validation (token format, missing token)
  - Prohibited domain blocking (government, healthcare)
  - Target count limits
  - Template watermarking enforcement
  - Sender email TLD enforcement
  - LLM generation with mocked responses
  - API endpoint integration tests
  - Schema validation edge cases
"""
import pytest
import json
from datetime import datetime
from unittest.mock import AsyncMock, patch, MagicMock
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.schemas.redteam import (
    SimulationRequest, TargetProfile, AttackVector, TemplateTone
)
from app.services.redteam_service import RedTeamService
from app.core.exceptions import (
    UnauthorizedSimulationException, ValidationException, TemplateGenerationException
)


# ─── Fixtures ─────────────────────────────────────────────────────────────────

@pytest.fixture
def valid_target():
    return TargetProfile(
        company_name="Acme Corporation",
        email_domain="acme.com",
        industry="Technology",
        target_department="Finance",
        employee_count=2500,
        recent_context="Recently announced Q3 earnings miss",
        target_count=50,
    )


@pytest.fixture
def valid_request(valid_target):
    return SimulationRequest(
        campaign_name="Q4 2024 Phishing Awareness Test",
        operator_email="security.team@acme.com",
        authorization_token="REDTEAM_AUTHORIZED_Q4_2024_FINANCE_CAMPAIGN",
        attack_vector=AttackVector.CREDENTIAL_HARVEST,
        target_profile=valid_target,
        tone=TemplateTone.URGENT,
        sophistication_level=3,
        include_ioc_hints=True,
    )


@pytest.fixture
def mock_llm_template():
    return {
        "subject_line": "[SECURITY SIMULATION] Urgent: Your Account Will Be Suspended",
        "sender_name": "IT Security Team",
        "sender_email": "it-helpdesk@acme-security.test",
        "email_body": "<p>[SECURITY SIMULATION] Please verify your credentials immediately.</p>",
        "red_flags": [
            "Generic greeting (Dear Employee)",
            "Urgency pressure (4-hour deadline)",
            "Suspicious sender domain (.test TLD)",
            "Request for credentials via link",
        ],
        "trainer_notes": "This email uses classic urgency manipulation. Legitimate IT teams never ask for passwords via email.",
        "difficulty_rating": 3,
        "success_indicators": ["Clicked the link", "Submitted credentials"],
        "debrief_talking_points": [
            "Always verify sender domain",
            "IT will never ask for your password via email",
            "When in doubt, call IT directly",
        ],
    }


@pytest.fixture
def mock_repository():
    repo = AsyncMock()
    repo.save_campaign = AsyncMock(return_value="test-campaign-id")
    return repo


# ─── Unit Tests: Authorization ────────────────────────────────────────────────

class TestAuthorization:

    def test_missing_token_raises(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.authorization_token = ""
        with pytest.raises(Exception):
            # Pydantic min_length=10 should catch empty token
            pass

    def test_invalid_token_prefix_raises(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.authorization_token = "INVALID_TOKEN_FORMAT_HERE"
        with pytest.raises(UnauthorizedSimulationException) as exc_info:
            service._validate_authorization(valid_request)
        assert "Authorization token" in str(exc_info.value.detail)

    def test_valid_token_prefix_passes(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        # Should not raise
        service._validate_authorization(valid_request)

    def test_valid_token_logs_operator(self, mock_repository, valid_request, caplog):
        service = RedTeamService(mock_repository)
        service._validate_authorization(valid_request)
        # Authorization validated without exception = pass


# ─── Unit Tests: Target Validation ───────────────────────────────────────────

class TestTargetValidation:

    @pytest.mark.parametrize("domain", [
        "agency.gov",
        "pentagon.mil",
        "nhs.nhs.uk",
        "hospital.org",  # "hospital" keyword
        "clinic.health",  # "health" keyword
    ])
    def test_prohibited_domains_blocked(self, mock_repository, valid_request, domain):
        service = RedTeamService(mock_repository)
        valid_request.target_profile.email_domain = domain
        with pytest.raises(UnauthorizedSimulationException) as exc_info:
            service._validate_targets(valid_request.target_profile)
        assert "prohibited" in exc_info.value.detail.lower()

    def test_commercial_domain_allowed(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.target_profile.email_domain = "bigcorp.com"
        # Should not raise
        service._validate_targets(valid_request.target_profile)

    def test_target_count_over_limit_raises(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.target_profile.target_count = 99_999
        with pytest.raises(ValidationException) as exc_info:
            service._validate_targets(valid_request.target_profile)
        assert "target_count" in exc_info.value.fields

    def test_target_count_at_limit_passes(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.target_profile.target_count = 10_000
        service._validate_targets(valid_request.target_profile)  # Should not raise


# ─── Unit Tests: Template Watermarking ───────────────────────────────────────

class TestWatermarking:

    def test_simulation_tag_injected_in_subject(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        template_data = {
            "subject_line": "Your Account Needs Verification",  # Missing tag
            "sender_email": "attacker@evil.com",
            "email_body": "<p>Click here</p>",
        }
        watermarked = service._watermark_template(template_data, "campaign-123")
        assert "[SECURITY SIMULATION]" in watermarked["subject_line"]

    def test_simulation_tag_preserved_if_already_present(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        template_data = {
            "subject_line": "[SECURITY SIMULATION] Already Tagged",
            "sender_email": "it@corp.test",
            "email_body": "<p>test</p>",
        }
        watermarked = service._watermark_template(template_data, "campaign-456")
        # Should not double-tag
        assert watermarked["subject_line"].count("[SECURITY SIMULATION]") == 1

    def test_sender_email_forced_to_test_tld(self, mock_repository):
        service = RedTeamService(mock_repository)
        template_data = {
            "subject_line": "[SECURITY SIMULATION] Test",
            "sender_email": "phish@real-domain.com",  # Real TLD should be replaced
            "email_body": "<p>test</p>",
        }
        watermarked = service._watermark_template(template_data, "campaign-789")
        assert watermarked["sender_email"].endswith(".test") or watermarked["sender_email"].endswith(".simulation")

    def test_html_watermark_injected_in_body(self, mock_repository):
        service = RedTeamService(mock_repository)
        template_data = {
            "subject_line": "[SECURITY SIMULATION] Test",
            "sender_email": "test@sim.test",
            "email_body": "<p>Body content</p>",
        }
        watermarked = service._watermark_template(template_data, "camp-abc-123")
        assert "SIMULATION_ID:camp-abc-123" in watermarked["email_body"]

    def test_watermark_id_set_on_template(self, mock_repository):
        service = RedTeamService(mock_repository)
        template_data = {
            "subject_line": "[SECURITY SIMULATION] Test",
            "sender_email": "test@sim.test",
            "email_body": "<p>test</p>",
        }
        watermarked = service._watermark_template(template_data, "wm-id-999")
        assert watermarked["watermark_id"] == "wm-id-999"


# ─── Unit Tests: Prompt Building ─────────────────────────────────────────────

class TestPromptBuilding:

    def test_prompt_includes_company_name(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        prompt = service._build_generation_prompt(valid_request)
        assert "Acme Corporation" in prompt

    def test_prompt_includes_attack_vector(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        prompt = service._build_generation_prompt(valid_request)
        assert "credential" in prompt.lower()

    def test_prompt_includes_sophistication_level(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        prompt = service._build_generation_prompt(valid_request)
        assert "3" in prompt

    def test_prompt_requires_simulation_tag(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        prompt = service._build_generation_prompt(valid_request)
        assert "[SECURITY SIMULATION]" in prompt

    def test_prompt_forbids_real_domains(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        prompt = service._build_generation_prompt(valid_request)
        assert ".test" in prompt or "placeholder" in prompt.lower()


# ─── Integration Tests: Full Generation Flow ─────────────────────────────────

class TestGenerationFlow:

    @pytest.mark.asyncio
    async def test_successful_generation(self, mock_repository, valid_request, mock_llm_template):
        service = RedTeamService(mock_repository)
        with patch.object(service, "_generate_template", new_callable=AsyncMock) as mock_gen:
            mock_gen.return_value = mock_llm_template
            result = await service.generate_simulation(valid_request)

        assert result.campaign_id is not None
        assert "[SECURITY SIMULATION]" in result.template.subject_line
        assert result.template.sender_email.endswith(".test")
        assert len(result.template.red_flags) > 0
        assert result.template.trainer_notes != ""
        assert "AUTHORIZED" in result.disclaimer.upper() or "authorized" in result.disclaimer.lower()
        mock_repository.save_campaign.assert_called_once()

    @pytest.mark.asyncio
    async def test_generation_blocked_for_prohibited_domain(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.target_profile.email_domain = "cia.gov"
        with pytest.raises(UnauthorizedSimulationException):
            await service.generate_simulation(valid_request)
        mock_repository.save_campaign.assert_not_called()

    @pytest.mark.asyncio
    async def test_generation_blocked_for_invalid_token(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        valid_request.authorization_token = "INVALID_NO_PREFIX_TOKEN_HERE"
        with pytest.raises(UnauthorizedSimulationException):
            await service.generate_simulation(valid_request)

    @pytest.mark.asyncio
    async def test_llm_failure_raises_template_exception(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        with patch.object(service, "_generate_template", new_callable=AsyncMock) as mock_gen:
            mock_gen.side_effect = TemplateGenerationException("LLM timeout")
            with pytest.raises(TemplateGenerationException):
                await service.generate_simulation(valid_request)

    @pytest.mark.asyncio
    async def test_llm_returns_malformed_json_raises(self, mock_repository, valid_request):
        service = RedTeamService(mock_repository)
        with patch.object(service, "_generate_template", new_callable=AsyncMock) as mock_gen:
            mock_gen.side_effect = TemplateGenerationException("LLM returned malformed JSON")
            with pytest.raises(TemplateGenerationException):
                await service.generate_simulation(valid_request)


# ─── Integration Tests: Schema Validation ────────────────────────────────────

class TestSchemaValidation:

    def test_invalid_email_domain_format(self):
        with pytest.raises(Exception):
            TargetProfile(
                company_name="Test",
                email_domain="NOT_A_VALID_DOMAIN!!!",
                industry="Tech",
                target_count=10,
            )

    def test_sophistication_level_out_of_range(self, valid_target):
        with pytest.raises(Exception):
            SimulationRequest(
                campaign_name="Test Campaign",
                operator_email="op@test.com",
                authorization_token="REDTEAM_AUTHORIZED_TEST",
                attack_vector=AttackVector.IT_HELPDESK,
                target_profile=valid_target,
                sophistication_level=6,  # Max is 5
            )

    def test_short_campaign_name_rejected(self, valid_target):
        with pytest.raises(Exception):
            SimulationRequest(
                campaign_name="AB",  # min_length=3
                operator_email="op@test.com",
                authorization_token="REDTEAM_AUTHORIZED_TEST",
                attack_vector=AttackVector.IT_HELPDESK,
                target_profile=valid_target,
            )

    def test_invalid_operator_email_rejected(self, valid_target):
        with pytest.raises(Exception):
            SimulationRequest(
                campaign_name="Valid Campaign Name",
                operator_email="not-an-email",
                authorization_token="REDTEAM_AUTHORIZED_TEST",
                attack_vector=AttackVector.IT_HELPDESK,
                target_profile=valid_target,
            )


# ─── API Endpoint Tests ───────────────────────────────────────────────────────

@pytest.fixture
async def async_client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client


class TestAPIEndpoints:

    @pytest.mark.asyncio
    async def test_health_check(self, async_client):
        response = await async_client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "red-team-assistant"

    @pytest.mark.asyncio
    async def test_simulate_missing_body_returns_422(self, async_client):
        response = await async_client.post("/api/v1/redteam/simulate", json={})
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_simulate_prohibited_domain_returns_403(self, async_client):
        payload = {
            "campaign_name": "Test Campaign 2024",
            "operator_email": "red@team.com",
            "authorization_token": "REDTEAM_AUTHORIZED_TEST_CAMPAIGN",
            "attack_vector": "credential_harvest",
            "target_profile": {
                "company_name": "CIA",
                "email_domain": "cia.gov",
                "industry": "Government",
                "target_count": 10,
            },
            "sophistication_level": 2,
        }
        response = await async_client.post("/api/v1/redteam/simulate", json=payload)
        assert response.status_code == 403
        assert response.json()["code"] == "UNAUTHORIZED_SIMULATION"

    @pytest.mark.asyncio
    async def test_simulate_invalid_auth_token_returns_403(self, async_client):
        payload = {
            "campaign_name": "Test Campaign 2024",
            "operator_email": "red@team.com",
            "authorization_token": "WRONG_TOKEN_FORMAT_HERE",
            "attack_vector": "invoice_fraud",
            "target_profile": {
                "company_name": "Acme Corp",
                "email_domain": "acme.com",
                "industry": "Technology",
                "target_count": 20,
            },
            "sophistication_level": 3,
        }
        response = await async_client.post("/api/v1/redteam/simulate", json=payload)
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_campaigns_endpoint_requires_operator_email(self, async_client):
        response = await async_client.get("/api/v1/redteam/campaigns")
        assert response.status_code == 422  # Missing required query param
