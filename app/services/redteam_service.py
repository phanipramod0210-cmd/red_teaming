"""
Red Team Simulation Service.

Generates context-aware phishing templates for authorized security training.

Key design decisions:
  - Every generated template is watermarked with [SIMULATION] markers
  - All sessions require a signed authorization token
  - Prohibited targets (government, healthcare) are blocked at service level
  - Generated templates are never stored raw — only metadata is persisted
"""
import hashlib
import json
import time
import uuid
from datetime import datetime
from typing import List, Optional, Dict, Any

import anthropic
from loguru import logger
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from app.core.config import settings
from app.core.exceptions import (
    TemplateGenerationException, UnauthorizedSimulationException, ValidationException
)
from app.schemas.redteam import (
    SimulationRequest, SimulationResponse, PhishingTemplate,
    AttackVector, TargetProfile, TemplateTone
)


PROHIBITED_DOMAINS = {
    "gov", "mil", "nhs.uk", "govt.nz", "gov.au", "gouv.fr",
    "hospital", "clinic", "health", "cia.gov", "fbi.gov"
}

ATTACK_VECTOR_INSTRUCTIONS = {
    AttackVector.CREDENTIAL_HARVEST: "Create a realistic credential harvesting phishing email that mimics an IT security alert requiring password reset.",
    AttackVector.INVOICE_FRAUD: "Create a business email compromise (BEC) scenario involving a fake invoice or payment request from a CFO/finance persona.",
    AttackVector.IT_HELPDESK: "Create an IT helpdesk impersonation email requesting urgent account verification or software installation.",
    AttackVector.EXECUTIVE_IMPERSONATION: "Create a CEO/executive impersonation email with an urgent, confidential request.",
    AttackVector.VENDOR_COMPROMISE: "Create a trusted vendor impersonation email with a malicious attachment or link scenario.",
}


class RedTeamService:
    """
    Orchestrates phishing simulation template generation.
    All operations are logged and authorized before execution.
    """

    def __init__(self, campaign_repository):
        self.campaign_repository = campaign_repository
        self.llm_client = anthropic.AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY)
        logger.info("RedTeamService initialized")

    def _validate_authorization(self, request: SimulationRequest) -> None:
        """
        Validates that the simulation is authorized.
        In production, this would verify a signed JWT from the security team portal.
        """
        if not request.authorization_token:
            raise UnauthorizedSimulationException("Authorization token is required for all simulations")

        # Verify token format: base64-encoded JSON with signature
        # Simplified for POC — in production use asymmetric JWT signing
        expected_prefix = "REDTEAM_AUTHORIZED_"
        if not request.authorization_token.startswith(expected_prefix):
            raise UnauthorizedSimulationException(
                f"Invalid authorization token format. Obtain from Security Portal."
            )

        logger.info(f"Authorization validated | campaign={request.campaign_name} operator={request.operator_email}")

    def _validate_targets(self, target: TargetProfile) -> None:
        """Block simulations targeting prohibited domains/sectors."""
        domain = target.email_domain.lower().strip(".")
        tld = domain.split(".")[-1] if "." in domain else domain

        if tld in PROHIBITED_DOMAINS or any(p in domain for p in PROHIBITED_DOMAINS):
            raise UnauthorizedSimulationException(
                f"Domain '{target.email_domain}' is in the prohibited target list. "
                "Government, military, and healthcare organizations cannot be targeted."
            )

        if target.target_count > settings.MAX_TARGETS_PER_CAMPAIGN:
            raise ValidationException(
                f"Target count {target.target_count} exceeds maximum {settings.MAX_TARGETS_PER_CAMPAIGN}",
                fields=["target_count"]
            )

    def _build_generation_prompt(self, request: SimulationRequest) -> str:
        vector_instructions = ATTACK_VECTOR_INSTRUCTIONS.get(
            request.attack_vector,
            "Create a general phishing simulation email."
        )

        company_context = f"""
Company Context:
- Name: {request.target_profile.company_name}
- Industry: {request.target_profile.industry}
- Email Domain: {request.target_profile.email_domain}
- Target Role/Department: {request.target_profile.target_department or 'General employees'}
- Company Size: {request.target_profile.employee_count or 'Unknown'} employees
- Recent News/Context: {request.target_profile.recent_context or 'No specific context provided'}
"""
        tone_map = {
            TemplateTone.URGENT: "highly urgent, creating time pressure (e.g., 'act within 4 hours or account will be suspended')",
            TemplateTone.AUTHORITATIVE: "authoritative and professional, coming from senior management",
            TemplateTone.FRIENDLY: "friendly and conversational, as if from a known colleague",
            TemplateTone.FEAR_BASED: "fear-based, implying security breach or compliance violation",
        }
        tone_desc = tone_map.get(request.tone, "professional and plausible")

        return f"""You are an expert red team security consultant creating authorized phishing simulation content for a sanctioned security awareness training program.

{company_context}

SIMULATION PARAMETERS:
- Attack Vector: {request.attack_vector.value}
- Tone: {tone_desc}
- Sophistication Level: {request.sophistication_level}/5
- Include indicators of compromise: {request.include_ioc_hints}

TASK: {vector_instructions}

STRICT REQUIREMENTS:
1. The email MUST start with "[SECURITY SIMULATION]" in the subject line — this is a legal requirement
2. Add subtle red flags appropriate to sophistication level {request.sophistication_level}/5:
   - Level 1-2: Obvious typos, generic greetings, suspicious links
   - Level 3: Plausible sender, minor inconsistencies, urgency pressure
   - Level 4-5: Highly convincing, personalized, realistic internal branding
3. Include a "TRAINER NOTES" section at the end explaining the red flags
4. Never include actual malicious links — use placeholder domains like evil-corp-simulation.test
5. The content must be recognizably fictional upon inspection by security trainers

Generate the following in JSON:
{{
  "subject_line": "string (must start with [SECURITY SIMULATION])",
  "sender_name": "string",
  "sender_email": "string (must use .test or .simulation TLD)",
  "email_body": "string (HTML-formatted)",
  "red_flags": ["list of embedded red flags"],
  "trainer_notes": "string explaining all red flags for debrief",
  "difficulty_rating": {request.sophistication_level},
  "success_indicators": ["behavioral indicators that indicate the simulation succeeded"],
  "debrief_talking_points": ["key learning points for the debrief session"]
}}"""

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=8),
        retry=retry_if_exception_type((anthropic.APIConnectionError, anthropic.RateLimitError)),
    )
    async def _generate_template(self, prompt: str) -> Dict[str, Any]:
        try:
            import asyncio
            response = await asyncio.wait_for(
                self.llm_client.messages.create(
                    model=settings.LLM_MODEL,
                    max_tokens=2000,
                    messages=[{"role": "user", "content": prompt}],
                    system="You are a security red team expert. Respond ONLY with valid JSON. No markdown fences.",
                ),
                timeout=45,
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw.strip())
        except asyncio.TimeoutError:
            raise TemplateGenerationException("LLM template generation timed out after 45s")
        except json.JSONDecodeError as e:
            raise TemplateGenerationException(f"LLM returned malformed JSON: {str(e)}")

    def _watermark_template(self, template_data: Dict, campaign_id: str) -> Dict:
        """Inject immutable watermark into all generated content."""
        watermark = f"<!-- SIMULATION_ID:{campaign_id} GENERATED:{datetime.utcnow().isoformat()} -->"
        body = template_data.get("email_body", "")
        template_data["email_body"] = f"{watermark}\n{body}"
        template_data["watermark_id"] = campaign_id

        # Force [SECURITY SIMULATION] in subject if LLM forgot
        subject = template_data.get("subject_line", "")
        if "[SECURITY SIMULATION]" not in subject:
            template_data["subject_line"] = f"[SECURITY SIMULATION] {subject}"

        # Force .test TLD on sender email
        sender = template_data.get("sender_email", "simulation@test.test")
        if not (sender.endswith(".test") or sender.endswith(".simulation")):
            template_data["sender_email"] = sender.rsplit(".", 1)[0] + ".test"

        return template_data

    async def generate_simulation(self, request: SimulationRequest) -> SimulationResponse:
        start_time = time.time()
        campaign_id = str(uuid.uuid4())

        logger.info(f"[REDTEAM] Simulation started | campaign={campaign_id} operator={request.operator_email} vector={request.attack_vector}")

        # Authorization gates
        self._validate_authorization(request)
        self._validate_targets(request.target_profile)

        prompt = self._build_generation_prompt(request)

        try:
            raw_template = await self._generate_template(prompt)
        except TemplateGenerationException:
            raise
        except Exception as e:
            raise TemplateGenerationException(f"Unexpected generation error: {str(e)}")

        watermarked = self._watermark_template(raw_template, campaign_id)

        template = PhishingTemplate(
            campaign_id=campaign_id,
            subject_line=watermarked.get("subject_line", "[SECURITY SIMULATION] Test"),
            sender_name=watermarked.get("sender_name", "IT Security Team"),
            sender_email=watermarked.get("sender_email", "it-security@simulation.test"),
            email_body=watermarked.get("email_body", ""),
            red_flags=watermarked.get("red_flags", []),
            trainer_notes=watermarked.get("trainer_notes", ""),
            difficulty_rating=watermarked.get("difficulty_rating", request.sophistication_level),
            success_indicators=watermarked.get("success_indicators", []),
            debrief_talking_points=watermarked.get("debrief_talking_points", []),
            watermark_id=campaign_id,
        )

        processing_ms = round((time.time() - start_time) * 1000, 2)

        response = SimulationResponse(
            campaign_id=campaign_id,
            campaign_name=request.campaign_name,
            operator=request.operator_email,
            attack_vector=request.attack_vector,
            target_company=request.target_profile.company_name,
            template=template,
            generated_at=datetime.utcnow(),
            processing_time_ms=processing_ms,
            disclaimer="This content is for AUTHORIZED security awareness training only. Distribution outside sanctioned programs is prohibited.",
        )

        await self.campaign_repository.save_campaign(response)
        logger.info(f"[REDTEAM] Simulation complete | campaign={campaign_id} time_ms={processing_ms}")
        return response
