from __future__ import annotations

import re
import time
from datetime import timedelta

import pytest
from jose import jwt
from passlib.context import CryptContext

from app.core.config import settings
from app.core.security import (
    constant_time_compare,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_recovery_code,
    generate_secure_token_bytes,
    generate_secure_token_hex,
    get_token_jti,
    hash_password,
    hash_recovery_code,
    redact_sensitive,
    verify_password,
    verify_recovery_code,
)


class TestPasswordHashing:
    def test_hash_and_verify(self):
        password = "MySecureP@ss123"
        hashed = hash_password(password)
        assert hashed != password
        assert verify_password(password, hashed)

    def test_wrong_password(self):
        hashed = hash_password("CorrectP@ss1")
        assert not verify_password("WrongP@ss1", hashed)

    def test_different_hashes(self):
        password = "MySecureP@ss123"
        hash1 = hash_password(password)
        hash2 = hash_password(password)
        assert hash1 != hash2

    def test_empty_password(self):
        hashed = hash_password("aA1!test")
        assert not verify_password("", hashed)


class TestJWTTokens:
    def test_create_access_token(self):
        token = create_access_token("user-123")
        decoded = decode_token(token)
        assert decoded["sub"] == "user-123"
        assert decoded["type"] == "access"
        assert decoded["iss"] == settings.JWT_ISSUER
        assert decoded["aud"] == settings.JWT_AUDIENCE
        assert "jti" in decoded
        assert len(decoded["jti"]) > 0

    def test_create_refresh_token(self):
        token = create_refresh_token("user-123")
        decoded = decode_token(token)
        assert decoded["sub"] == "user-123"
        assert decoded["type"] == "refresh"
        assert "jti" in decoded
        assert len(decoded["jti"]) > 0

    def test_access_token_unique_jti(self):
        token1 = create_access_token("user-123")
        token2 = create_access_token("user-123")
        jti1 = decode_token(token1)["jti"]
        jti2 = decode_token(token2)["jti"]
        assert jti1 != jti2

    def test_get_token_jti(self):
        token = create_access_token("user-123")
        jti = get_token_jti(token)
        assert jti == decode_token(token)["jti"]

    def test_get_token_jti_invalid(self):
        assert get_token_jti("invalid-token") is None

    def test_token_expiration(self):
        token = create_access_token("user-123", expires_delta=timedelta(seconds=-1))
        with pytest.raises(ValueError, match="Invalid or expired token"):
            decode_token(token)

    def test_invalid_token(self):
        with pytest.raises(ValueError, match="Invalid or expired token"):
            decode_token("invalid-token-here")

    def test_tampered_token(self):
        token = create_access_token("user-123")
        parts = token.rsplit(".", 1)
        tampered = parts[0] + ".invalidsignature"
        with pytest.raises(ValueError, match="Invalid or expired token"):
            decode_token(tampered)

    def test_wrong_audience(self):
        from app.core.security import jwt as jose_jwt
        payload = {
            "sub": "user-123",
            "type": "access",
            "iss": settings.JWT_ISSUER,
            "aud": "wrong-audience",
            "iat": __import__("datetime", fromlist=["datetime"]).datetime.now(
                __import__("datetime", fromlist=["timezone"]).timezone.utc
            ),
            "exp": __import__("datetime", fromlist=["datetime"]).datetime.now(
                __import__("datetime", fromlist=["timezone"]).timezone.utc
            ) + __import__("datetime", fromlist=["timedelta"]).timedelta(minutes=10),
        }
        token = jwt.encode(payload, settings.SECRET_KEY.get_secret_value(), algorithm=settings.JWT_ALGORITHM)
        with pytest.raises(ValueError, match="Invalid or expired token"):
            decode_token(token)


class TestSecureGeneration:
    def test_token_bytes_length(self):
        result = generate_secure_token_bytes(32)
        assert len(result) == 32

    def test_token_hex_length(self):
        result = generate_secure_token_hex(16)
        assert len(result) == 32

    def test_generate_recovery_code(self):
        code = generate_recovery_code()
        assert len(code) == 32
        assert re.match(r"^[a-f0-9]+$", code)

    def test_hash_and_verify_recovery_code(self):
        code = generate_recovery_code()
        hashed = hash_recovery_code(code)
        assert hashed != code
        assert verify_recovery_code(code, hashed)
        assert not verify_recovery_code("wrong-code", hashed)


class TestConstantTimeCompare:
    def test_equal_strings(self):
        assert constant_time_compare("hello", "hello")

    def test_unequal_strings(self):
        assert not constant_time_compare("hello", "world")

    def test_different_lengths(self):
        assert not constant_time_compare("abc", "abcdef")


class TestRedactSensitive:
    def test_long_value(self):
        result = redact_sensitive("sk_live_abcdefghijklm")
        assert result.startswith("sk_l")
        assert result.endswith("****")

    def test_short_value(self):
        assert redact_sensitive("ab") == "****"

    def test_exact_length(self):
        assert redact_sensitive("abcd") == "****"
