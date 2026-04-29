# POC-02: AI-Powered Red Team Assistant

> **Pillar 1 — AI-Driven Cyber & Risk Management**  
> Stack: FastAPI · PostgreSQL · Claude LLM · Docker

---

## Executive Summary

An authorized security simulation platform that generates **context-aware phishing templates** for enterprise security awareness programs. Ingests public company data (name, industry, recent news context) and produces sophistication-graded phishing emails mapped to MITRE ATT&CK social engineering tactics — complete with trainer debriefs, red flag annotations, and immutable watermarking.

> ⚠️ **AUTHORIZED USE ONLY** — All sessions require a signed authorization token. Prohibited domains (government, military, healthcare) are blocked at the service layer. Template content is never persisted to prevent misuse.

---

## ROI & Business Impact

| Metric | Traditional Red Team | This POC |
|---|---|---|
| Cost per phishing campaign | $15,000–$50,000 (vendor) | ~$2–$5 (LLM tokens) |
| Template personalization | Generic / semi-custom | Fully context-aware per company |
| Time to generate campaign | 2–5 days | < 60 seconds |
| Trainer debrief material | Manual, varies | Auto-generated per template |
| Audit trail | PDF reports | PostgreSQL — immutable, queryable |

**Bottom line**: Reduces the cost of quarterly phishing simulation programs by **90%+**. Enables monthly cadence vs. annual programs. Measurably improves employee click-rate reduction — industry average moves from 32% to <5% with regular training.

---

## Architecture

```
Client (Security Team)
        │
        ▼
┌─────────────────────┐
│   FastAPI Gateway   │  ← Rate limit: 5/min, full audit middleware
│ /api/v1/redteam     │
└────────┬────────────┘
         │
         ▼
┌──────────────────────────────────┐
│        RedTeamService            │
│                                  │
│  1. Validate auth token          │ ← REDTEAM_AUTHORIZED_ prefix required
│  2. Block prohibited domains     │ ← .gov, .mil, .nhs.uk, healthcare keywords
│  3. Enforce target count limit   │
│  4. Build context-aware prompt   │ ← Company + industry + attack vector
│  5. Generate via Claude LLM      │ ← Retry w/ tenacity
│  6. Watermark all outputs        │ ← [SECURITY SIMULATION] + HTML marker
│  7. Enforce .test TLD on sender  │ ← Prevents accidental real delivery
└────────┬─────────────────────────┘
         │
    ┌────┴────┐
    ▼         ▼
┌───────┐  ┌──────────────────────┐
│Claude │  │  CampaignRepository  │
│  LLM  │  │  (metadata only —    │
└───────┘  │  NO template body)   │
           └──────────────────────┘
```

---

## Key Features

- **5 Attack Vectors**: Credential harvest, invoice fraud, IT helpdesk, executive impersonation, vendor compromise
- **4 Tone Profiles**: Urgent, authoritative, friendly, fear-based
- **Sophistication levels 1–5**: Calibrates red flag density from obvious to near-undetectable
- **Auto-generated trainer content**: Red flags list, debrief talking points, success indicators
- **Triple watermarking**: `[SECURITY SIMULATION]` subject tag + HTML comment marker + `.test` sender TLD
- **Prohibited domain blocklist**: Hard blocks on government, military, and healthcare domains
- **Metadata-only persistence**: Template body never stored in DB — only campaign audit metadata
- **Immutable audit log**: Every generation attempt logged including blocked attempts

---

## Project Structure

```
poc2_red_teaming/
├── app/
│   ├── main.py                        # FastAPI app, audit middleware, exception handlers
│   ├── api/routes/__init__.py         # /simulate, /campaigns endpoints
│   ├── core/
│   │   ├── config.py
│   │   ├── database.py
│   │   └── exceptions.py              # UnauthorizedSimulationException, TemplateGenerationException
│   ├── models/campaign.py             # CampaignAuditRecord, BlockedTargetAttempt ORM models
│   ├── schemas/redteam.py             # SimulationRequest, PhishingTemplate, SimulationResponse
│   ├── services/redteam_service.py    # Core generation logic, watermarking, auth validation
│   └── repositories/
│       └── campaign_repository.py     # PostgreSQL metadata persistence
├── tests/
│   ├── conftest.py
│   └── test_redteam.py               # 25+ tests: auth, domain blocking, watermarking, API
├── docker/
│   ├── Dockerfile
│   └── postgres/init.sql
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

---

## Quick Start

```bash
# 1. Configure environment
cp .env.example .env
# Edit .env — add ANTHROPIC_API_KEY

# 2. Start services
docker-compose up --build -d

# 3. Health check
curl http://localhost:8002/health

# 4. Generate a simulation
curl -X POST http://localhost:8002/api/v1/redteam/simulate \
  -H "Content-Type: application/json" \
  -d '{
    "campaign_name": "Q1 2025 Security Awareness — Finance Team",
    "operator_email": "security@yourcompany.com",
    "authorization_token": "REDTEAM_AUTHORIZED_Q1_2025_FINANCE",
    "attack_vector": "invoice_fraud",
    "tone": "authoritative",
    "sophistication_level": 3,
    "target_profile": {
      "company_name": "Acme Corporation",
      "email_domain": "acme.com",
      "industry": "Manufacturing",
      "target_department": "Finance",
      "employee_count": 5000,
      "recent_context": "Recently completed acquisition of TechCo",
      "target_count": 150
    }
  }'
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/redteam/simulate` | Generate phishing simulation template |
| `GET` | `/api/v1/redteam/campaigns?operator_email=` | List campaigns by operator |
| `GET` | `/health` | Service health check |

---

## Security Controls Built Into the Service

| Control | Implementation |
|---|---|
| Authorization required | `REDTEAM_AUTHORIZED_` token prefix on every request |
| Prohibited domain enforcement | Hard-coded blocklist + keyword matching in service layer |
| Template watermarking | Subject tag + HTML comment + `.test` TLD on sender |
| Content non-persistence | Template body never written to DB |
| Rate limiting | 5 req/min per IP |
| Full audit trail | Every request (including blocked) logged to PostgreSQL |
| Non-root container | Dockerfile runs as `appuser` |

---

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v --asyncio-mode=auto
```

---

*Built as part of the AI Consultant GitHub Portfolio — Pillar 1: AI-Driven Cyber & Risk Management*
