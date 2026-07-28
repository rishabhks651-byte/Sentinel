from __future__ import annotations

import os
from typing import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient

# Set env vars BEFORE any app imports to ensure correct engine creation
os.environ["SECRET_KEY"] = "test-secret-key-that-is-at-least-32-chars-long-for-testing"
os.environ["ENCRYPTION_KEY"] = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./test.db"
os.environ["CORS_ORIGINS"] = '["http://testserver"]'
os.environ["TRUSTED_HOSTS"] = '["test", "localhost", "127.0.0.1"]'
os.environ["DEBUG"] = "true"
os.environ["LOG_LEVEL"] = "CRITICAL"
os.environ["RATE_LIMIT_ENABLED"] = "false"

from app.core.config import settings
from app.core.database import engine


@pytest.fixture
def anyio_backend():
    return "asyncio"
