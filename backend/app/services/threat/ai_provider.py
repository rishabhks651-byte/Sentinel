from __future__ import annotations

import asyncio
import json
import random
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

import aiohttp

from app.core.config import settings


class AIErrorCategory(Enum):
    AUTHENTICATION = "authentication"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    PROVIDER_ERROR = "provider_error"
    INVALID_RESPONSE = "invalid_response"
    INVALID_REQUEST = "invalid_request"
    UNKNOWN = "unknown"


RETRYABLE_CATEGORIES = {
    AIErrorCategory.RATE_LIMITED,
    AIErrorCategory.TIMEOUT,
    AIErrorCategory.PROVIDER_ERROR,
    AIErrorCategory.UNKNOWN,
}


def classify_error(status: Optional[int], error_text: str) -> AIErrorCategory:
    if status == 401 or status == 403:
        return AIErrorCategory.AUTHENTICATION
    if status == 429:
        return AIErrorCategory.RATE_LIMITED
    if status == 400:
        return AIErrorCategory.INVALID_REQUEST
    if status is not None and 500 <= status < 600:
        return AIErrorCategory.PROVIDER_ERROR
    if status is None and "timeout" in error_text.lower():
        return AIErrorCategory.TIMEOUT
    if status is None and "rate" in error_text.lower():
        return AIErrorCategory.RATE_LIMITED
    return AIErrorCategory.UNKNOWN


@dataclass
class AIProviderResult:
    content: str
    token_usage: Optional[dict[str, Any]] = None
    model: str = ""
    error: Optional[str] = None
    error_category: Optional[str] = None


class BaseAIProvider(ABC):
    @abstractmethod
    async def _analyze_once(
        self, system_prompt: str, evidence_text: str
    ) -> AIProviderResult:
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    def model(self) -> str:
        return settings.AI_MODEL

    async def analyze(
        self, system_prompt: str, evidence_text: str
    ) -> AIProviderResult:
        max_retries = settings.AI_MAX_RETRIES
        last_result: Optional[AIProviderResult] = None

        for attempt in range(1 + max_retries):
            result = await self._analyze_once(system_prompt, evidence_text)

            if not result.error:
                return result

            category = classify_error(None, result.error)
            category_str = result.error_category or category.value
            result.error_category = category_str

            if attempt >= max_retries or category not in RETRYABLE_CATEGORIES:
                return result

            last_result = result
            delay = (2 ** attempt) + random.uniform(0, 1)
            await asyncio.sleep(delay)

        return last_result or AIProviderResult(
            content="", error="Max retries exceeded", error_category="provider_error"
        )


class OpenAIProvider(BaseAIProvider):
    @property
    def name(self) -> str:
        return "openai"

    async def _analyze_once(
        self, system_prompt: str, evidence_text: str
    ) -> AIProviderResult:
        api_key = settings.AI_API_KEY
        if not api_key or not api_key.get_secret_value():
            return AIProviderResult(content="", error="No API key configured", error_category="authentication")

        base_url = settings.AI_API_BASE_URL or "https://api.openai.com/v1"
        url = f"{base_url.rstrip('/')}/chat/completions"

        headers = {
            "Authorization": f"Bearer {api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": evidence_text},
            ],
            "max_tokens": settings.AI_MAX_TOKENS,
            "temperature": 0.3,
            "response_format": {"type": "json_object"},
        }

        timeout = aiohttp.ClientTimeout(total=settings.AI_REQUEST_TIMEOUT)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(url, headers=headers, json=payload) as resp:
                    body = await resp.json()

                    if resp.status == 401:
                        return AIProviderResult(content="", error="Invalid API key", error_category="authentication")
                    if resp.status == 429:
                        return AIProviderResult(content="", error="Rate limited", error_category="rate_limited")
                    if resp.status != 200:
                        err_msg = body.get("error", {}).get("message", f"HTTP {resp.status}")
                        cat = classify_error(resp.status, err_msg)
                        return AIProviderResult(content="", error=err_msg, error_category=cat.value)

                    choice = body.get("choices", [{}])[0]
                    content = choice.get("message", {}).get("content", "")

                    usage = body.get("usage")
                    token_usage = None
                    if usage:
                        token_usage = {
                            "prompt_tokens": usage.get("prompt_tokens"),
                            "completion_tokens": usage.get("completion_tokens"),
                            "total_tokens": usage.get("total_tokens"),
                        }

                    return AIProviderResult(
                        content=content,
                        token_usage=token_usage,
                        model=body.get("model", self.model),
                    )
        except asyncio.TimeoutError:
            return AIProviderResult(content="", error="Request timed out", error_category="timeout")
        except aiohttp.ClientError as e:
            cat = classify_error(None, str(e))
            return AIProviderResult(content="", error=f"HTTP error: {str(e)[:100]}", error_category=cat.value)
        except json.JSONDecodeError:
            return AIProviderResult(content="", error="Invalid JSON response", error_category="invalid_response")
        except Exception as e:
            return AIProviderResult(content="", error=str(e)[:200], error_category="unknown")


class AnthropicProvider(BaseAIProvider):
    @property
    def name(self) -> str:
        return "anthropic"

    async def _analyze_once(
        self, system_prompt: str, evidence_text: str
    ) -> AIProviderResult:
        api_key = settings.AI_API_KEY
        if not api_key or not api_key.get_secret_value():
            return AIProviderResult(content="", error="No API key configured", error_category="authentication")

        base_url = settings.AI_API_BASE_URL or "https://api.anthropic.com/v1"
        url = f"{base_url.rstrip('/')}/messages"

        headers = {
            "x-api-key": api_key.get_secret_value(),
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }

        payload = {
            "model": self.model,
            "system": system_prompt,
            "messages": [
                {"role": "user", "content": evidence_text},
            ],
            "max_tokens": settings.AI_MAX_TOKENS,
        }

        timeout = aiohttp.ClientTimeout(total=settings.AI_REQUEST_TIMEOUT)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(url, headers=headers, json=payload) as resp:
                    body = await resp.json()

                    if resp.status == 401:
                        return AIProviderResult(content="", error="Invalid API key", error_category="authentication")
                    if resp.status == 429:
                        return AIProviderResult(content="", error="Rate limited", error_category="rate_limited")
                    if resp.status != 200:
                        err_msg = body.get("error", {}).get("message", f"HTTP {resp.status}")
                        cat = classify_error(resp.status, err_msg)
                        return AIProviderResult(content="", error=err_msg, error_category=cat.value)

                    content_blocks = body.get("content", [])
                    content = " ".join(
                        b.get("text", "") for b in content_blocks if b.get("type") == "text"
                    )

                    usage = body.get("usage")
                    token_usage = None
                    if usage:
                        token_usage = {
                            "input_tokens": usage.get("input_tokens"),
                            "output_tokens": usage.get("output_tokens"),
                        }

                    return AIProviderResult(
                        content=content,
                        token_usage=token_usage,
                        model=body.get("model", self.model),
                    )
        except asyncio.TimeoutError:
            return AIProviderResult(content="", error="Request timed out", error_category="timeout")
        except aiohttp.ClientError as e:
            cat = classify_error(None, str(e))
            return AIProviderResult(content="", error=f"HTTP error: {str(e)[:100]}", error_category=cat.value)
        except json.JSONDecodeError:
            return AIProviderResult(content="", error="Invalid JSON response", error_category="invalid_response")
        except Exception as e:
            return AIProviderResult(content="", error=str(e)[:200], error_category="unknown")


class MockAIProvider(BaseAIProvider):
    @property
    def name(self) -> str:
        return "mock"

    async def _analyze_once(
        self, system_prompt: str, evidence_text: str
    ) -> AIProviderResult:
        content = json.dumps({
            "summary": "Mock AI analysis of the provided evidence.",
            "risk_explanation": "Based on the available evidence, the risk appears to be consistent with the deterministic assessment.",
            "key_findings": ["Evidence was analyzed by the deterministic engine", "No provider returned errors", "Analysis completed successfully"],
            "uncertainties": ["This is a mock AI analysis with no real intelligence"],
            "recommended_actions": ["Review the deterministic analysis for accurate assessment", "Configure a real AI provider for detailed analysis"],
            "confidence_explanation": "This is a mock analysis with no confidence.",
            "evidence_references": ["Evidence was provided by the Sentinel threat intelligence engine"],
        })
        return AIProviderResult(
            content=content,
            token_usage={"prompt_tokens": 0, "completion_tokens": 0},
        )


def get_ai_provider() -> BaseAIProvider:
    provider_name = settings.AI_PROVIDER
    mapping: dict[str, BaseAIProvider] = {
        "openai": OpenAIProvider(),
        "anthropic": AnthropicProvider(),
        "mock": MockAIProvider(),
        "none": MockAIProvider(),
    }
    return mapping.get(provider_name, MockAIProvider())
