"""
Emergency scan report writer — JSON + PDF.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import config
from recovery.models import Finding

logger = logging.getLogger(__name__)


class RecoveryReport:
    """Generate security_report.json and CyberX_Security_Report.pdf."""

    def __init__(self, report_dir: Optional[Path] = None) -> None:
        self.report_dir = Path(report_dir or config.REPORT_DIR)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def build_summary(self, findings: list[Finding], actions: dict[str, Any] | None = None) -> dict[str, Any]:
        actions = actions or {}
        high = sum(1 for f in findings if f.risk == "HIGH")
        medium = sum(1 for f in findings if f.risk == "MEDIUM")
        low = sum(1 for f in findings if f.risk == "LOW")
        quarantined = sum(1 for f in findings if f.quarantined)
        review = sum(
            1
            for f in findings
            if f.risk in ("HIGH", "MEDIUM") and not f.quarantined
        )
        return {
            "product": config.APP_NAME,
            "version": config.APP_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_completed": True,
            "threats_found": len(findings),
            "high_risk": high,
            "medium_risk": medium,
            "low_risk": low,
            "actions": {
                "quarantined": quarantined,
                "requires_review": review,
                **actions,
            },
            "findings": [f.to_dict() for f in findings],
        }

    def write_json(
        self,
        findings: list[Finding],
        actions: dict[str, Any] | None = None,
        filename: str = "security_report.json",
    ) -> Path:
        payload = self.build_summary(findings, actions)
        path = self.report_dir / filename
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        logger.info("Recovery JSON report: %s", path)
        return path

    def write_pdf(
        self,
        findings: list[Finding],
        actions: dict[str, Any] | None = None,
        filename: str = "CyberX_Security_Report.pdf",
    ) -> Path:
        summary = self.build_summary(findings, actions)
        path = self.report_dir / filename
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import cm
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        except ImportError:
            # Fallback text
            txt = path.with_suffix(".txt")
            lines = [
                "Cyber X Guardian Report",
                "",
                "Scan completed",
                f"Threats found: {summary['threats_found']}",
                f"High Risk: {summary['high_risk']}",
                f"Medium: {summary['medium_risk']}",
                f"Actions: {summary['actions']}",
                "",
            ]
            for f in findings[:50]:
                lines.append(f"[{f.risk}] {f.name} — {f.reason}")
            txt.write_text("\n".join(lines), encoding="utf-8")
            return txt

        doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm)
        styles = getSampleStyleSheet()
        styles.add(
            ParagraphStyle(
                name="CXGTitle",
                parent=styles["Title"],
                textColor=colors.HexColor("#0B1F33"),
            )
        )
        story = [
            Paragraph("Cyber X Guardian Report", styles["CXGTitle"]),
            Paragraph("Emergency Security Scan & PC Recovery", styles["Normal"]),
            Spacer(1, 0.3 * cm),
            Paragraph("Scan completed", styles["Heading2"]),
            Paragraph(f"Threats found: <b>{summary['threats_found']}</b>", styles["Normal"]),
            Paragraph(f"High Risk: <b>{summary['high_risk']}</b>", styles["Normal"]),
            Paragraph(f"Medium: <b>{summary['medium_risk']}</b>", styles["Normal"]),
            Paragraph(
                f"Actions: <b>{summary['actions'].get('quarantined', 0)}</b> quarantined, "
                f"<b>{summary['actions'].get('requires_review', 0)}</b> requires review",
                styles["Normal"],
            ),
            Spacer(1, 0.5 * cm),
        ]

        data = [["Risk", "Category", "Name", "Path", "Action"]]
        for f in findings[:60]:
            data.append(
                [
                    f.risk,
                    f.category,
                    (f.name or "")[:28],
                    (f.path or "")[:36],
                    (f.recommended_action or "")[:22],
                ]
            )
        table = Table(data, colWidths=[2 * cm, 2.4 * cm, 3.5 * cm, 5.5 * cm, 3.2 * cm])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F33")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F4F7FA"), colors.white]),
                ]
            )
        )
        story.append(table)
        doc.build(story)
        logger.info("Recovery PDF report: %s", path)
        return path
