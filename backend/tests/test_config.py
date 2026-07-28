from __future__ import annotations

import os
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from pydantic_settings import BaseSettings

from app.core.config import Settings


class TestConfigValidation:
    def test_valid_config(self):
        config = Settings(
            SECRET_KEY="a" * 64,
            ENCRYPTION_KEY="b" * 64,
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost/db",
            ENVIRONMENT="development",
        )
        assert config.APP_NAME == "Sentinel"
        assert config.SECRET_KEY.get_secret_value() == "a" * 64

    def test_invalid_environment(self):
        with pytest.raises(ValidationError):
            Settings(
                SECRET_KEY="a" * 64,
                ENCRYPTION_KEY="b" * 64,
                ENVIRONMENT="invalid",
            )

    def test_cors_origins_parsing(self):
        config = Settings(
            SECRET_KEY="a" * 64,
            ENCRYPTION_KEY="b" * 64,
            CORS_ORIGINS="http://localhost:3000,http://example.com",
        )
        assert "http://localhost:3000" in config.CORS_ORIGINS
        assert "http://example.com" in config.CORS_ORIGINS

    def test_sync_db_url_conversion(self):
        config = Settings(
            SECRET_KEY="a" * 64,
            ENCRYPTION_KEY="b" * 64,
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost/db",
        )
        assert config.DATABASE_URL_SYNC == "postgresql://user:pass@localhost/db"
