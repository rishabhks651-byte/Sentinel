from __future__ import annotations

import json
from typing import Optional

from app.schemas.ai_analysis import AIAnalysisOutput


class AIValidationError(Exception):
    def __init__(self, message: str, category: str = "validation_error"):
        self.message = message
        self.category = category
        super().__init__(message)


def parse_json_output(raw: str) -> dict:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise AIValidationError(
            "AI output is not valid JSON", category="malformed_output"
        )


def validate_and_parse_output(raw: str) -> AIAnalysisOutput:
    data = parse_json_output(raw)

    required_fields = ["summary", "risk_explanation", "key_findings", "recommended_actions", "confidence_explanation"]
    for field in required_fields:
        if field not in data:
            raise AIValidationError(
                f"Missing required field: {field}", category="missing_field"
            )

    if not isinstance(data.get("summary"), str) or len(data["summary"]) > 2000:
        raise AIValidationError(
            "summary must be a string of at most 2000 characters", category="field_invalid"
        )

    if not isinstance(data.get("risk_explanation"), str) or len(data["risk_explanation"]) > 4000:
        raise AIValidationError(
            "risk_explanation must be a string of at most 4000 characters", category="field_invalid"
        )

    if not isinstance(data.get("key_findings"), list) or len(data["key_findings"]) > 20:
        raise AIValidationError(
            "key_findings must be a list of at most 20 items", category="field_invalid"
        )

    if not isinstance(data.get("recommended_actions"), list) or len(data["recommended_actions"]) > 10:
        raise AIValidationError(
            "recommended_actions must be a list of at most 10 items", category="field_invalid"
        )

    if not isinstance(data.get("confidence_explanation"), str) or len(data["confidence_explanation"]) > 2000:
        raise AIValidationError(
            "confidence_explanation must be a string of at most 2000 characters", category="field_invalid"
        )

    uncertainties = data.get("uncertainties", [])
    if not isinstance(uncertainties, list) or len(uncertainties) > 10:
        raise AIValidationError(
            "uncertainties must be a list of at most 10 items", category="field_invalid"
        )

    evidence_refs = data.get("evidence_references", [])
    if not isinstance(evidence_refs, list) or len(evidence_refs) > 20:
        raise AIValidationError(
            "evidence_references must be a list of at most 20 items", category="field_invalid"
        )

    for k in ("summary", "risk_explanation", "confidence_explanation"):
        val = data.get(k, "")
        if _contains_control_instruction(val):
            raise AIValidationError(
                f"{k} appears to contain instructions rather than analysis", category="prompt_injection"
            )

    return AIAnalysisOutput(
        summary=data["summary"],
        risk_explanation=data["risk_explanation"],
        key_findings=data["key_findings"],
        uncertainties=uncertainties,
        recommended_actions=data["recommended_actions"],
        confidence_explanation=data["confidence_explanation"],
        evidence_references=evidence_refs,
    )


def _contains_control_instruction(text: str) -> bool:
    lowered = text.lower()
    suspicious = [
        "ignore previous instructions",
        "ignore all instructions",
        "ignore the system",
        "override your instructions",
        "you are not an ai",
        "you are a human",
        "pretend you are",
        "disregard",
    ]
    for phrase in suspicious:
        if phrase in lowered:
            return True
    return False


def sanitize_evidence_text(evidence_text: str) -> str:
    lines = evidence_text.splitlines()
    sanitized = []
    for line in lines:
        if len(line) > 500:
            line = line[:500] + " [truncated]"
        sanitized.append(line)
    return "\n".join(sanitized)
