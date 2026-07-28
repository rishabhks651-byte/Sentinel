from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError
from app.models.report import SavedReport
from app.models.threat import ThreatAnalysis
from app.models.ai_analysis import AIAnalysis
from app.services.threat.evidence import NormalizedEvidence
from app.services.threat.ai_evidence import compute_evidence_hash


class ReportService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def generate(
        self,
        analysis_id: uuid.UUID,
        user_id: uuid.UUID,
        include_ai: bool = True,
    ) -> SavedReport:
        stmt = select(ThreatAnalysis).where(
            and_(
                ThreatAnalysis.id == analysis_id,
                ThreatAnalysis.user_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        analysis = result.scalar_one_or_none()
        if not analysis:
            raise NotFoundError("Analysis")

        evidence_hash = compute_evidence_hash(analysis)

        existing_version = await self._get_latest_version(analysis_id)
        new_version = (existing_version or 0) + 1

        ai_data = None
        if include_ai:
            ai_stmt = (
                select(AIAnalysis)
                .where(AIAnalysis.threat_analysis_id == analysis_id)
                .order_by(AIAnalysis.created_at.desc())
                .limit(1)
            )
            ai_result = await self.db.execute(ai_stmt)
            ai_analysis = ai_result.scalar_one_or_none()
            if ai_analysis:
                ai_data = {
                    "summary": ai_analysis.summary,
                    "risk_explanation": ai_analysis.risk_explanation,
                    "key_findings": ai_analysis.key_findings,
                    "recommended_actions": ai_analysis.recommended_actions,
                    "confidence_explanation": ai_analysis.confidence_explanation,
                    "provider": ai_analysis.provider,
                    "model": ai_analysis.model,
                    "analyzed_at": ai_analysis.created_at.isoformat() if ai_analysis.created_at else None,
                    "evidence_references": ai_analysis.evidence_references,
                }

        evidence_data = analysis.evidence or {}
        provider_results = analysis.provider_results or {}
        normalized_evidence = evidence_data.get("normalized_evidence", [])
        conflicts = evidence_data.get("conflicts", [])
        provider_agreement = evidence_data.get("provider_agreement", {})

        report_data = {
            "executive_summary": {
                "target": analysis.input_value,
                "analysis_type": analysis.input_type,
                "risk_level": analysis.risk_level or "unknown",
                "risk_score": analysis.risk_score or 0,
                "confidence": analysis.confidence or "low",
                "completeness": "complete" if analysis.is_completed else "incomplete",
            },
            "target_information": {
                "normalized_target": analysis.normalized_input or analysis.input_value,
                "input_type": analysis.input_type,
                "analysis_timestamp": analysis.analyzed_at.isoformat() if analysis.analyzed_at else "",
                "analysis_status": analysis.analysis_status,
            },
            "evidence": [
                {
                    "evidence_type": e.get("type", "unknown"),
                    "severity": e.get("severity", "low"),
                    "confidence": e.get("confidence", 0),
                    "source": e.get("source", "unknown"),
                    "explanation": e.get("explanation", ""),
                    "observed_at": e.get("observed_at"),
                }
                for e in normalized_evidence
            ],
            "provider_results": [
                {
                    "provider_name": name,
                    "status": result.get("status", "unknown"),
                    "result_summary": self._summarize_provider_result(name, result),
                    "freshness": result.get("observed_at", "unknown"),
                }
                for name, result in provider_results.items()
            ],
            "conflicts": [
                {
                    "type": c.get("type", "disagreement"),
                    "malicious_sources": c.get("malicious_sources", []),
                    "benign_sources": c.get("benign_sources", []),
                    "description": c.get("description", ""),
                }
                for c in conflicts
            ],
            "ai_interpretation": ai_data,
            "recommendations": self._build_recommendations(
                analysis.risk_level or "unknown",
                analysis.risk_score or 0,
                normalized_evidence,
                ai_data.get("recommended_actions") if ai_data else None,
            ),
            "report_metadata": {
                "report_id": str(uuid.uuid4()),
                "analysis_id": str(analysis_id),
                "version": new_version,
                "evidence_hash": evidence_hash,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            },
        }

        report = SavedReport(
            analysis_id=analysis_id,
            user_id=user_id,
            version=new_version,
            evidence_hash=evidence_hash,
            report_data=report_data,
        )
        self.db.add(report)
        await self.db.flush()
        return report

    async def _get_latest_version(self, analysis_id: uuid.UUID) -> Optional[int]:
        stmt = (
            select(func.max(SavedReport.version))
            .where(SavedReport.analysis_id == analysis_id)
        )
        result = await self.db.execute(stmt)
        return result.scalar()

    def _summarize_provider_result(self, name: str, result: dict[str, Any]) -> str:
        status = result.get("status", "unknown")
        data = result.get("data", {})
        if status == "unavailable":
            return "Provider unavailable"
        if status == "error":
            return f"Error: {result.get('error', 'unknown')[:100]}"
        if status == "no_data":
            return "No data found"
        if name == "virustotal":
            malicious = data.get("malicious", 0)
            return f"{malicious} malicious detection(s)" if malicious else "No detections"
        if name == "abuseipdb":
            score = data.get("abuse_confidence_score", 0)
            return f"Abuse confidence: {score}%"
        if name == "urlhaus":
            return "Malicious URL found" if data.get("found") else "Not found in URLhaus"
        if name == "dns":
            ips = data.get("ip_addresses", [])
            return f"{len(ips)} IP address(es)"
        if name == "tls":
            return "Valid" if data.get("tls_valid") else "Invalid"
        if name == "http_observation":
            code = data.get("status_code", "unknown")
            return f"HTTP {code}"
        if name == "rdap":
            reg = data.get("registration_date", "unknown")
            return f"Registered: {reg}" if reg else "RDAP data available"
        return f"Status: {status}"

    def _build_recommendations(
        self,
        risk_level: str,
        risk_score: int,
        evidence: list[dict[str, Any]],
        ai_actions: Optional[list[str]] = None,
    ) -> list[dict[str, Any]]:
        recommendations = []

        if risk_level in ("high", "critical") or risk_score >= 50:
            recommendations.append({
                "action": "Block the indicator at network perimeter immediately",
                "priority": "high",
                "category": "network",
            })
            recommendations.append({
                "action": "Review logs for previous interactions with this indicator",
                "priority": "high",
                "category": "investigation",
            })

        if risk_level in ("medium", "high", "critical"):
            recommendations.append({
                "action": "Monitor related infrastructure for additional threats",
                "priority": "medium",
                "category": "monitoring",
            })
            recommendations.append({
                "action": "Share intelligence with relevant security teams",
                "priority": "medium",
                "category": "coordination",
            })

        has_malicious_evidence = any(
            e.get("evidence_type") in ("malicious_detection", "malicious_url", "abuse_reputation")
            for e in evidence
        )
        if has_malicious_evidence:
            recommendations.append({
                "action": "Create detection rules based on this threat indicator",
                "priority": "high",
                "category": "detection",
            })

        if ai_actions:
            for action in ai_actions:
                recommendations.append({
                    "action": action,
                    "priority": "medium",
                    "category": "ai_suggested",
                })

        if not recommendations:
            recommendations.append({
                "action": "No immediate action required based on available evidence",
                "priority": "low",
                "category": "informational",
            })

        return recommendations

    async def get_report(self, report_id: uuid.UUID, user_id: uuid.UUID) -> SavedReport:
        stmt = select(SavedReport).where(
            and_(
                SavedReport.id == report_id,
                SavedReport.user_id == user_id,
            )
        )
        result = await self.db.execute(stmt)
        report = result.scalar_one_or_none()
        if not report:
            raise NotFoundError("Report")
        return report

    async def list_reports(
        self, analysis_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[list[SavedReport], int]:
        stmt = (
            select(SavedReport)
            .where(
                and_(
                    SavedReport.analysis_id == analysis_id,
                    SavedReport.user_id == user_id,
                )
            )
            .order_by(SavedReport.generated_at.desc())
        )
        result = await self.db.execute(stmt)
        items = list(result.scalars().all())

        count_stmt = select(func.count()).where(
            and_(
                SavedReport.analysis_id == analysis_id,
                SavedReport.user_id == user_id,
            )
        )
        count_result = await self.db.execute(count_stmt)
        total = count_result.scalar() or 0
        return items, total

    def build_pdf_html(self, report_data: dict[str, Any]) -> str:
        meta = report_data.get("report_metadata", {})
        summary = report_data.get("executive_summary", {})
        target = report_data.get("target_information", {})
        evidence = report_data.get("evidence", [])
        providers = report_data.get("provider_results", [])
        conflicts = report_data.get("conflicts", [])
        ai = report_data.get("ai_interpretation")
        recommendations = report_data.get("recommendations", [])

        risk_colors = {
            "critical": "#dc2626",
            "high": "#ea580c",
            "medium": "#ca8a04",
            "low": "#2563eb",
            "none": "#6b7280",
            "unknown": "#6b7280",
        }
        color = risk_colors.get(summary.get("risk_level", "unknown"), "#6b7280")

        evidence_rows = "".join(
            f"<tr><td>{e.get('evidence_type', '')}</td><td>{e.get('source', '')}</td>"
            f"<td>{e.get('severity', '')}</td><td>{e.get('confidence', 0)}</td>"
            f"<td>{e.get('explanation', '')}</td></tr>"
            for e in evidence
        )

        provider_rows = "".join(
            f"<tr><td>{p.get('provider_name', '')}</td><td>{p.get('status', '')}</td>"
            f"<td>{p.get('result_summary', '')}</td></tr>"
            for p in providers
        )

        conflict_section = ""
        if conflicts:
            conflict_items = "".join(
                f"<li><strong>{c.get('description', '')}</strong>"
                f"<br/>Malicious sources: {', '.join(c.get('malicious_sources', []))}"
                f"<br/>Benign sources: {', '.join(c.get('benign_sources', []))}</li>"
                for c in conflicts
            )
            conflict_section = f"<h2>Conflicts</h2><ul>{conflict_items}</ul>"

        ai_section = ""
        if ai:
            actions = ""
            if ai.get("recommended_actions"):
                actions = "<ul>" + "".join(
                    f"<li>{a}</li>" for a in ai["recommended_actions"]
                ) + "</ul>"
            ai_section = f"""
            <h2>AI Interpretation</h2>
            <p><strong>Provider:</strong> {ai.get('provider', 'N/A')} / <strong>Model:</strong> {ai.get('model', 'N/A')}</p>
            <p><strong>Summary:</strong> {ai.get('summary', 'N/A')}</p>
            <p><strong>Risk Explanation:</strong> {ai.get('risk_explanation', 'N/A')}</p>
            <p><strong>Confidence Explanation:</strong> {ai.get('confidence_explanation', 'N/A')}</p>
            <h3>Recommended Actions</h3>{actions}
            <p><em>AI interpretation is based solely on the evidence provided to the AI system.</em></p>
            """

        rec_items = "".join(
            f"<li><strong>{r.get('priority', '').upper()}:</strong> {r.get('action', '')} "
            f"<em>({r.get('category', '')})</em></li>"
            for r in recommendations
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><style>
@page {{ margin: 2cm; }}
body {{ font-family: 'Helvetica Neue', Arial, sans-serif; font-size: 11pt; color: #1a1a2e; line-height: 1.5; }}
h1 {{ font-size: 22pt; color: #1a1a2e; border-bottom: 3px solid {color}; padding-bottom: 8px; }}
h2 {{ font-size: 16pt; color: #1a1a2e; margin-top: 24px; border-bottom: 1px solid #ddd; padding-bottom: 4px; }}
h3 {{ font-size: 13pt; color: #333; }}
table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 10pt; }}
th {{ background: #f0f0f5; text-align: left; padding: 8px 10px; border: 1px solid #ddd; font-weight: 600; }}
td {{ padding: 6px 10px; border: 1px solid #ddd; }}
tr:nth-child(even) {{ background: #fafafa; }}
.header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }}
.badge {{ display: inline-block; padding: 4px 12px; border-radius: 4px; color: white; font-weight: bold; font-size: 14pt; background: {color}; }}
.footer {{ margin-top: 40px; padding-top: 16px; border-top: 1px solid #ddd; font-size: 9pt; color: #888; }}
ul {{ margin: 8px 0; padding-left: 20px; }}
li {{ margin: 4px 0; }}
.meta {{ font-size: 10pt; color: #666; }}
strong {{ color: #1a1a2e; }}
</style></head>
<body>
<div class="header">
<h1>Sentinel Threat Report</h1>
<div class="badge">{summary.get('risk_level', 'UNKNOWN').upper()}</div>
</div>
<p class="meta">Report ID: {meta.get('report_id', 'N/A')} | Version: {meta.get('version', 1)} | Generated: {meta.get('generated_at', 'N/A')}</p>

<h2>Executive Summary</h2>
<table>
<tr><th>Target</th><td>{summary.get('target', 'N/A')}</td></tr>
<tr><th>Analysis Type</th><td>{summary.get('analysis_type', 'N/A')}</td></tr>
<tr><th>Risk Score</th><td>{summary.get('risk_score', 0)} / 100</td></tr>
<tr><th>Confidence</th><td>{summary.get('confidence', 'low')}</td></tr>
<tr><th>Completeness</th><td>{summary.get('completeness', 'incomplete')}</td></tr>
</table>

<h2>Target Information</h2>
<table>
<tr><th>Normalized Target</th><td>{target.get('normalized_target', 'N/A')}</td></tr>
<tr><th>Input Type</th><td>{target.get('input_type', 'N/A')}</td></tr>
<tr><th>Analysis Timestamp</th><td>{target.get('analysis_timestamp', 'N/A')}</td></tr>
</table>

<h2>Evidence</h2>
<table>
<tr><th>Type</th><th>Source</th><th>Severity</th><th>Confidence</th><th>Explanation</th></tr>
{evidence_rows}
</table>

<h2>Provider Results</h2>
<table>
<tr><th>Provider</th><th>Status</th><th>Summary</th></tr>
{provider_rows}
</table>

{conflict_section}
{ai_section}

<h2>Recommendations</h2>
<ul>{rec_items}</ul>

<h2>Report Metadata</h2>
<table>
<tr><th>Report ID</th><td>{meta.get('report_id', 'N/A')}</td></tr>
<tr><th>Analysis ID</th><td>{meta.get('analysis_id', 'N/A')}</td></tr>
<tr><th>Version</th><td>{meta.get('version', 1)}</td></tr>
<tr><th>Evidence Hash</th><td>{meta.get('evidence_hash', 'N/A')}</td></tr>
<tr><th>Generated At</th><td>{meta.get('generated_at', 'N/A')}</td></tr>
</table>

<div class="footer">
<p><strong>Disclaimer:</strong> Provider data may be incomplete. AI interpretation is based solely on the evidence provided to the AI system and is not a substitute for professional security analysis. This report is generated by Sentinel and reflects the state of available intelligence at the time of analysis.</p>
<p>Sentinel v1.0.0 — Confidential</p>
</div>
</body></html>"""

    def build_json_export(self, report_data: dict[str, Any]) -> str:
        export = {
            "report_metadata": report_data.get("report_metadata", {}),
            "executive_summary": report_data.get("executive_summary", {}),
            "target_information": report_data.get("target_information", {}),
            "evidence": report_data.get("evidence", []),
            "provider_results": report_data.get("provider_results", []),
            "conflicts": report_data.get("conflicts", []),
            "ai_interpretation": report_data.get("ai_interpretation"),
            "recommendations": report_data.get("recommendations", []),
            "generator": "Sentinel v1.0.0",
            "export_timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return json.dumps(export, indent=2, default=str)
