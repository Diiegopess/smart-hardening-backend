"""Exportador PDF con resumen y fichas paginables, sin tabla de resultados."""

import io
from html import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.hardening.models import AuditReport
from app.hardening.presentation.catalog import HardeningPresentationCatalog
from app.hardening.schemas import AuditReportExportRequest
from .base import (
    BaseReportExporter,
    finding_fields,
    ordered_report_findings,
    section_metrics,
)


def _sanitize_text(text: object, catalog: HardeningPresentationCatalog) -> str:
    if text is None or text == "":
        return catalog.export_labels["missing_value"]
    lines = str(text).expandtabs(4).split("\n")
    return "<br/>".join(
        "&nbsp;" * (len(line) - len(line.lstrip(" "))) + escape(line.lstrip(" "))
        for line in lines
    )


class PDFReportExporter(BaseReportExporter):
    content_type = "application/pdf"
    file_extension = "pdf"

    def export(self, report: AuditReport | AuditReportExportRequest) -> bytes:
        labels = self.catalog.export_labels
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Heading1"],
            fontSize=18,
            leading=22,
            textColor=colors.HexColor("#0F172A"),
        )
        subtitle_style = ParagraphStyle(
            "ReportSubtitle",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#475569"),
        )
        cell_style = ParagraphStyle(
            "CellText",
            parent=styles["Normal"],
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#1E293B"),
        )
        finding_style = ParagraphStyle(
            "FindingText",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            spaceAfter=7,
            textColor=colors.HexColor("#1E293B"),
        )

        elements = []

        # Título y Cabecera
        elements.append(Paragraph(escape(labels["report_title"]), title_style))
        elements.append(
            Paragraph(
                f"{escape(labels['evaluation_id'])}: "
                f"{_sanitize_text(report.id, self.catalog)}",
                subtitle_style,
            )
        )
        device_name = getattr(report, "device_name", None)
        if device_name:
            elements.append(
                Paragraph(
                    f"{escape(labels['device'])}: "
                    f"{_sanitize_text(device_name, self.catalog)}",
                    subtitle_style,
                )
            )
        if getattr(report, "executed_at", None):
            elements.append(
                Paragraph(
                    f"{escape(labels['execution_date'])}: "
                    f"{report.executed_at.strftime('%Y-%m-%d %H:%M:%S')}",
                    subtitle_style,
                )
            )
        elements.append(Spacer(1, 12))

        # Resumen Métricas
        summary_data = [
            [
                Paragraph(f"<b>{escape(labels['compliance_score'])}</b>", cell_style),
                Paragraph(f"<b>{escape(labels['approved'])}</b>", cell_style),
                Paragraph(f"<b>{escape(labels['partial'])}</b>", cell_style),
                Paragraph(f"<b>{escape(labels['failed'])}</b>", cell_style),
                Paragraph(f"<b>{escape(labels['not_applicable'])}</b>", cell_style),
            ],
            [
                Paragraph(f"{getattr(report, 'score', 0.0):.1f}%", cell_style),
                Paragraph(str(getattr(report, "total_passed", 0)), cell_style),
                Paragraph(str(getattr(report, "total_partial", 0)), cell_style),
                Paragraph(str(getattr(report, "total_failed", 0)), cell_style),
                Paragraph(str(getattr(report, "total_not_applicable", 0)), cell_style),
            ],
        ]
        summary_table = Table(summary_data, colWidths=[125, 100, 90, 100, 90])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ]
            )
        )
        elements.append(summary_table)
        elements.append(Spacer(1, 16))

        sections = getattr(report, "sections", None) or [report]
        for section in sections:
            section_name = getattr(section, "name", None)
            if section_name:
                elements.append(Paragraph(escape(section_name), styles["Heading2"]))
                elements.append(
                    Paragraph(
                        escape(section_metrics(section, self.catalog)),
                        subtitle_style,
                    )
                )
                elements.append(Spacer(1, 8))

        if getattr(report, "sections", None):
            elements.append(
                Paragraph(
                    escape(labels["findings_details"]), styles["Heading2"]
                )
            )
        for finding, section_name in ordered_report_findings(report):
            for index, (label, value) in enumerate(
                finding_fields(finding, section_name, self.catalog)
            ):
                elements.append(
                    Paragraph(
                        f"<b>{escape(label)}:</b> "
                        f"{_sanitize_text(value, self.catalog)}",
                        styles["Heading3"] if index == 0 else finding_style,
                    )
                )
            elements.append(Spacer(1, 12))

        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()