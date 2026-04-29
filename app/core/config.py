# app/core/config.py
from pydantic_settings import BaseSettings
from functools import lru_cache

class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://rt_user:rt_pass@postgres:5432/redteam_db"
    ANTHROPIC_API_KEY: str = ""
    LLM_MODEL: str = "claude-3-5-sonnet-20241022"
    MAX_TARGETS_PER_CAMPAIGN: int = 10_000
    API_RATE_LIMIT: str = "5/minute"
    ALLOWED_ORIGINS: list = ["*"]
    class Config:
        env_file = ".env"

@lru_cache()
def get_settings():
    return Settings()

settings = get_settings()
