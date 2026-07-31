"""
JSON and PDF incident / security reports.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import config
from database import db
from utils.risk import SecurityEvent

logger = logging.getLogger(__name__)


class ReportGenerator:
    def __init__(self, report_dir: Optional[Path] = None) -> None:
        self.report_dir = Path(report_dir or config.REPORT_DIR)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def write_json(self, events: list[SecurityEvent] | list[dict], title: str = "Security Report") -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = self.report_dir / f"report_{stamp}.json"
        payload: dict[str, Any] = {
            "title": title,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "product": config.APP_NAME,
            "version": config.APP_VERSION,
            "event_count": len(events),
            "events": [e.to_dict() if isinstance(e, SecurityEvent) else e for e in events],
        }
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        logger.info("JSON report written: %s", path)
        return path

    def write_pdf(
        self,
        events: list[SecurityEvent] | list[dict],
        title: str = "Cyber X Guardian — Security Report",
        notes: str = "",
    ) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = self.report_dir / f"report_{stamp}.pdf"
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import cm
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        except ImportError:
            logger.error("reportlab not installed; writing text fallback")
            txt = path.with_suffix(".txt")
            lines = [title, "", notes, ""]
            for e in events:
                d = e.to_dict() if isinstance(e, SecurityEvent) else e
                lines.append(f"- [{d.get('risk_level')}] {d.get('title')}: {d.get('reason')}")
            txt.write_text("\n".join(lines), encoding="utf-8")
            return txt

        doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm)
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name="CXGTitle", parent=styles["Title"], textColor=colors.HexColor("#0B1F33")))
        story = [
            Paragraph(title, styles["CXGTitle"]),
            Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}", styles["Normal"]),
            Paragraph(f"{config.APP_NAME} v{config.APP_VERSION}", styles["Normal"]),
            Spacer(1, 0.5 * cm),
        ]
        if notes:
            story.append(Paragraph(notes.replace("\n", "<br/>"), styles["Normal"]))
            story.append(Spacer(1, 0.4 * cm))

        data = [["Time", "Risk", "Type", "Title", "Action"]]
        for e in events[:80]:
            d = e.to_dict() if isinstance(e, SecurityEvent) else e
            data.append(
                [
                    str(d.get("timestamp", ""))[:19],
                    str(d.get("risk_level", "")),
                    str(d.get("threat_type", ""))[:18],
                    str(d.get("title", ""))[:40],
                    str(d.get("action_taken") or "-")[:24],
                ]
            )
        table = Table(data, colWidths=[3.2 * cm, 1.8 * cm, 3 * cm, 5 * cm, 3 * cm])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F33")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F4F7FA"), colors.white]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(table)
        doc.build(story)
        logger.info("PDF report written: %s", path)
        return path

    def create_incident_report(self, event: SecurityEvent, ai_notes: str = "") -> Path:
        incident_id = str(uuid.uuid4())
        json_path = self.write_json([event], title=f"Incident: {event.title}")
        pdf_path = self.write_pdf([event], title=f"Incident Report — {event.title}", notes=ai_notes)
        db.create_incident(
            incident_id=incident_id,
            title=event.title,
            severity=event.risk_level.value,
            event_ids=[event.event_id],
            report_path=str(pdf_path),
            notes=ai_notes,
        )
        return pdf_path


report_generator = ReportGenerator()
