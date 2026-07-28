from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text as sa_text

from app.api.v1 import auth, mfa, payments, subscriptions, threats, ai_analysis, investigations, notifications, reports, dashboard
from app.core.config import settings
from app.core.database import engine, async_session_factory
from app.core.logging import setup_logging
from app.core.errors import AppError
from app.core.ratelimit import limiter
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from app.middleware.security import (
    RequestIDMiddleware,
    RequestLoggingMiddleware,
    SecurityEventMiddleware,
    SecurityHeadersMiddleware,
)
from app.middleware.body_size import RequestBodySizeMiddleware

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    setup_logging()
    if settings.SENTRY_DSN:
        import sentry_sdk
        sentry_sdk.init(
            dsn=settings.SENTRY_DSN,
            environment=settings.ENVIRONMENT,
            release=settings.APP_VERSION,
            traces_sample_rate=0.1,
        )
        logger.info("Sentry SDK initialized")
    logger.info(
        "Starting Sentinel API",
        extra={"version": settings.APP_VERSION, "environment": settings.ENVIRONMENT},
    )
    errors = _validate_config()
    if errors:
        for err in errors:
            logger.error(f"Configuration error: {err}")
        if settings.ENVIRONMENT == "production":
            sys.exit(1)
    yield
    await engine.dispose()
    logger.info("Sentinel API shutdown complete")


def _validate_config() -> list[str]:
    errors = []
    if not settings.SECRET_KEY.get_secret_value():
        errors.append("SECRET_KEY is not set")
    if not settings.ENCRYPTION_KEY.get_secret_value():
        errors.append("ENCRYPTION_KEY is not set")
    if settings.ENVIRONMENT == "production":
        if len(settings.SECRET_KEY.get_secret_value()) < 32:
            errors.append("SECRET_KEY must be at least 32 characters in production")
        if len(settings.ENCRYPTION_KEY.get_secret_value()) < 32:
            errors.append("ENCRYPTION_KEY must be at least 32 characters in production")
    return errors


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
    redoc_url="/redoc" if settings.ENVIRONMENT != "production" else None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Requested-With"],
    expose_headers=["X-Request-ID"],
    max_age=600,
)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.CORS_ORIGINS + settings.TRUSTED_HOSTS,
)
app.add_middleware(RequestBodySizeMiddleware)
app.add_middleware(RequestIDMiddleware)
app.add_middleware(RequestLoggingMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(SecurityEventMiddleware)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.exception_handler(AppError)
async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "detail": exc.message,
            "code": exc.code,
        },
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    logger.error(
        "Unhandled exception",
        extra={
            "request_id": request_id,
            "path": request.url.path,
            "method": request.method,
        },
        exc_info=settings.ENVIRONMENT != "production",
    )
    detail = "Internal server error"
    if settings.ENVIRONMENT == "development":
        detail = str(exc)
    return JSONResponse(
        status_code=500,
        content={"detail": detail, "request_id": request_id},
    )


@app.get("/health/live")
async def liveness():
    return {"status": "alive"}


@app.get("/health/ready")
async def readiness():
    try:
        async with async_session_factory() as session:
            await session.execute(sa_text("SELECT 1"))
        db_status = "connected"
    except Exception:
        db_status = "disconnected"

    ok = db_status == "connected"
    return JSONResponse(
        status_code=200 if ok else 503,
        content={
            "status": "ready" if ok else "not_ready",
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "database": db_status,
        },
    )


@app.get("/health")
async def health_check():
    try:
        async with async_session_factory() as session:
            await session.execute(sa_text("SELECT 1"))
        db_status = "connected"
    except Exception:
        db_status = "disconnected"

    ok = db_status == "connected"
    return JSONResponse(
        status_code=200 if ok else 503,
        content={
            "status": "healthy" if ok else "unhealthy",
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "database": db_status,
        },
    )


app.include_router(auth.router, prefix=settings.API_PREFIX)
app.include_router(mfa.router, prefix=settings.API_PREFIX)
app.include_router(subscriptions.router, prefix=settings.API_PREFIX)
app.include_router(payments.router, prefix=settings.API_PREFIX)
app.include_router(threats.router, prefix=settings.API_PREFIX)
app.include_router(ai_analysis.router, prefix=settings.API_PREFIX)
app.include_router(investigations.router, prefix=settings.API_PREFIX)
app.include_router(notifications.router, prefix=settings.API_PREFIX)
app.include_router(reports.router, prefix=settings.API_PREFIX)
app.include_router(dashboard.router, prefix=settings.API_PREFIX)


@app.get("/")
async def root():
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
    }
