from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from pydantic import Field, field_validator, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    @field_validator("CORS_ORIGINS", mode="after")
    @classmethod
    def reject_wildcard_in_production(cls, v: list[str], info) -> list[str]:
        env = info.data.get("ENVIRONMENT")
        if env == "production" and "*" in v:
            raise ValueError(
                "Wildcard CORS origins are not allowed in production. "
                "Specify explicit origins."
            )
        return v

    @field_validator("AI_PROVIDER", mode="after")
    @classmethod
    def reject_mock_provider_in_production(cls, v: str, info) -> str:
        env = info.data.get("ENVIRONMENT")
        if env == "production" and v in ("none", "mock"):
            raise ValueError(
                f"AI_PROVIDER='{v}' is not allowed in production. "
                f"Set AI_PROVIDER to 'openai' or 'anthropic'."
            )
        return v

    @field_validator("AI_API_KEY", mode="after")
    @classmethod
    def require_ai_api_key_for_real_providers(cls, v: Optional[SecretStr], info) -> Optional[SecretStr]:
        provider = info.data.get("AI_PROVIDER")
        if provider in ("openai", "anthropic"):
            if not v or not v.get_secret_value():
                raise ValueError(
                    f"AI_API_KEY is required when AI_PROVIDER='{provider}'"
                )
        return v

    # Application
    APP_NAME: str = "Sentinel"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    ENVIRONMENT: str = Field(default="development", pattern=r"^(development|staging|production)$")
    API_PREFIX: str = "/api/v1"

    # Security
    SECRET_KEY: SecretStr
    ENCRYPTION_KEY: SecretStr
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    JWT_ISSUER: str = "sentinel"
    JWT_AUDIENCE: str = "sentinel-api"
    BCRYPT_ROUNDS: int = 12
    SESSION_EXPIRE_HOURS: int = 24

    # CORS
    CORS_ORIGINS: List[str] = Field(default=["http://localhost:5173"])

    # Trusted Hosts (for TrustedHostMiddleware)
    TRUSTED_HOSTS: List[str] = Field(default=["localhost", "127.0.0.1"])

    # Database
    DATABASE_URL: str = Field(default="postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel")
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20
    DATABASE_POOL_TIMEOUT: int = 30
    DATABASE_POOL_RECYCLE: int = 3600
    DATABASE_ECHO: bool = False
    MAX_REQUEST_BODY_SIZE: int = 1_048_576  # 1MB

    # Redis
    REDIS_URL: Optional[str] = Field(default=None)

    # Trusted Proxies (for X-Forwarded-For)
    TRUSTED_PROXIES: List[str] = Field(default=[])

    # Rate Limiting
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_DEFAULT: str = "60/minute"
    RATE_LIMIT_AUTH: str = "10/minute"
    RATE_LIMIT_MFA: str = "5/minute"

    # MFA
    MFA_ISSUER_NAME: str = "Sentinel"
    MFA_TOKEN_VALIDITY_WINDOW: int = 1
    MFA_RECOVERY_CODES_COUNT: int = 10
    MFA_RECOVERY_CODE_BYTES: int = 16
    MFA_SESSION_TTL_MINUTES: int = 10

    # SMTP / Email
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: Optional[int] = None
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[SecretStr] = None
    SMTP_FROM: Optional[str] = None
    SMTP_FROM_NAME: Optional[str] = None
    SMTP_USE_TLS: bool = True

    # Frontend URL (for email links, CORS)
    FRONTEND_URL: str = "http://localhost:5173"

    # Payment Verification
    PAYMENT_VERIFICATION_MODE: str = Field(default="manual", pattern=r"^(manual|auto)$")

    # Deprecated Stripe config (no longer required for subscription activation)
    STRIPE_SECRET_KEY: Optional[SecretStr] = None
    STRIPE_WEBHOOK_SECRET: Optional[SecretStr] = None

    # Logging
    LOG_LEVEL: str = Field(default="INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    LOG_FORMAT: str = "json"
    SENTRY_DSN: Optional[str] = None

    # Threat analysis engine
    ANALYSIS_MAX_REDIRECTS: int = 5
    ANALYSIS_DNS_TIMEOUT: int = 5
    ANALYSIS_HTTP_TIMEOUT: int = 15
    ANALYSIS_MAX_URL_LENGTH: int = 2048
    ANALYSIS_MAX_CONCURRENCY: int = 10
    ANALYSIS_HISTORY_PAGE_SIZE: int = 20

    # Intelligence provider API keys
    VIRUSTOTAL_API_KEY: Optional[SecretStr] = None
    ABUSEIPDB_API_KEY: Optional[SecretStr] = None
    URLHAUS_API_KEY: Optional[SecretStr] = None

    # Provider timeout (seconds)
    PROVIDER_REQUEST_TIMEOUT: int = 30
    PROVIDER_COOLDOWN_SECONDS: int = 60
    PROVIDER_CACHE_TTL_DNS: int = 300
    PROVIDER_CACHE_TTL_REPUTATION: int = 900
    PROVIDER_CACHE_TTL_RDAP: int = 3600
    PROVIDER_HEALTH_SUCCESS_THRESHOLD: int = 3
    PROVIDER_HEALTH_FAILURE_THRESHOLD: int = 5

    # AI Threat Analyst
    AI_PROVIDER: str = Field(default="none", pattern=r"^(none|openai|anthropic|mock)$")
    AI_MODEL: str = "gpt-4o-mini"
    AI_API_KEY: Optional[SecretStr] = None
    AI_API_BASE_URL: Optional[str] = None
    AI_REQUEST_TIMEOUT: int = 60
    AI_MAX_TOKENS: int = 1024
    AI_MAX_RETRIES: int = 2
    AI_RATE_LIMIT_REQUESTS_PER_MINUTE: int = 10
    AI_DAILY_LIMIT_FREE: int = 0
    AI_DAILY_LIMIT_BASIC: int = 10
    AI_DAILY_LIMIT_PRO: int = 100
    AI_DAILY_LIMIT_ENTERPRISE: int = 500
    AI_PROMPT_VERSION: str = "threat-analyst-v1"
    AI_SCHEMA_VERSION: str = "1.0"

    # Database URL for non-async operations (Alembic)
    @property
    def DATABASE_URL_SYNC(self) -> str:
        url = self.DATABASE_URL
        for driver in ("+asyncpg", "+aiosqlite"):
            url = url.replace(driver, "")
        return url


settings = Settings()

BASE_DIR = Path(__file__).resolve().parent.parent.parent
