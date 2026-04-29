"""
POC-02: AI-Powered Red Team Assistant
Generates context-aware phishing simulation templates based on
public company data for authorized security awareness training.

DISCLAIMER: For authorized red team / security awareness programs ONLY.
All templates are watermarked and logged for audit purposes.
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from loguru import logger
import sys
import time

from app.core.config import settings
from app.core.exceptions import RedTeamException, TemplateGenerationException, UnauthorizedSimulationException
from app.api.routes import redteam_router
from app.core.database import init_db


def setup_logging():
    logger.remove()
    logger.add(sys.stdout, format="<red>{time}</red> | <level>{level}</level> | {name}:{function} - {message}", level="INFO")
    logger.add("logs/red_team_{time}.log", rotation="50 MB", retention="90 days", level="DEBUG", serialize=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    logger.warning("RED TEAM ASSISTANT STARTING — FOR AUTHORIZED USE ONLY")
    await init_db()
    logger.info("Red Team Assistant ready")
    yield
    logger.info("Red Team Assistant shutting down")


app = FastAPI(
    title="AI-Powered Red Team Assistant",
    description="Context-aware phishing simulation generator for authorized security awareness programs",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def audit_logging_middleware(request: Request, call_next):
    """Log ALL requests for security audit trail."""
    start = time.time()
    client_ip = request.client.host if request.client else "unknown"
    logger.info(f"[AUDIT] {request.method} {request.url.path} | ip={client_ip}")
    response = await call_next(request)
    logger.info(f"[AUDIT] Response {response.status_code} | duration_ms={round((time.time()-start)*1000,2)} | ip={client_ip}")
    return response


@app.exception_handler(UnauthorizedSimulationException)
async def unauthorized_handler(request: Request, exc: UnauthorizedSimulationException):
    logger.critical(f"[SECURITY] Unauthorized simulation attempt | {exc.detail} | ip={request.client.host}")
    return JSONResponse(status_code=403, content={"error": exc.detail, "code": "UNAUTHORIZED_SIMULATION"})


@app.exception_handler(TemplateGenerationException)
async def template_gen_handler(request: Request, exc: TemplateGenerationException):
    logger.error(f"Template generation failed: {exc.detail}")
    return JSONResponse(status_code=503, content={"error": exc.detail, "code": "TEMPLATE_GEN_FAILED"})


@app.exception_handler(RedTeamException)
async def redteam_handler(request: Request, exc: RedTeamException):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail, "code": exc.error_code})


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    logger.critical(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(status_code=500, content={"error": "Internal error", "code": "INTERNAL_ERROR"})


app.include_router(redteam_router, prefix="/api/v1/redteam", tags=["Red Team"])


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "red-team-assistant", "version": "1.0.0"}
