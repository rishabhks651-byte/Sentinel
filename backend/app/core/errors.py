from __future__ import annotations

from typing import Optional


class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Optional[dict[str, list[str]]] = None,
    ):
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        super().__init__(message)


class AuthenticationError(AppError):
    def __init__(self, message: str = "Authentication failed"):
        super().__init__(401, "AUTHENTICATION_ERROR", message)


class AuthorizationError(AppError):
    def __init__(self, message: str = "Access denied"):
        super().__init__(403, "AUTHORIZATION_ERROR", message)


class NotFoundError(AppError):
    def __init__(self, resource: str = "Resource"):
        super().__init__(404, "NOT_FOUND", f"{resource} not found")


class ValidationError(AppError):
    def __init__(self, message: str = "Validation failed", details: Optional[dict[str, list[str]]] = None):
        super().__init__(400, "VALIDATION_ERROR", message, details)


class ConflictError(AppError):
    def __init__(self, message: str = "Resource already exists"):
        super().__init__(409, "CONFLICT", message)


class RateLimitError(AppError):
    def __init__(self, message: str = "Too many requests"):
        super().__init__(429, "RATE_LIMIT_ERROR", message)
