"""Exportador DOCX con resumen y fichas de hallazgos, sin tabla de resultados."""

import io
from docx import Document
from docx.shared import Pt, RGBColor

from app.hardening.models import AuditReport
from app.hardening.schemas import AuditReportExportRequest
from .base import (
    BaseReportExporter,
    finding_fields,
    ordered_report_findings,
    section_metrics,
)


class DOCXReportExporter(BaseReportExporter):
    content_type = (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    file_extension = "docx"

    def export(self, report: AuditReport | AuditReportExportRequest) -> bytes:
        labels = self.catalog.export_labels
        doc = Document()

        # Título
        title = doc.add_heading(labels["report_title"], level=0)
        title.runs[0].font.color.rgb = RGBColor(15, 23, 42)

        # Detalles
        p_info = doc.add_paragraph()
        p_info.add_run(f"{labels['evaluation_id']}: ").bold = True
        p_info.add_run(f"{report.id}\n")
        device_name = getattr(report, "device_name", None)
        if device_name:
            p_info.add_run(f"{labels['device']}: ").bold = True
            p_info.add_run(f"{device_name}\n")
        p_info.add_run(f"{labels['execution_date']}: ").bold = True
        p_info.add_run(f"{report.executed_at.strftime('%Y-%m-%d %H:%M:%S')}\n")
        p_info.add_run(f"{labels['global_score']}: ").bold = True
        p_info.add_run(f"{getattr(report, 'score', 0.0):.1f}%")
        doc.add_paragraph(section_metrics(report, self.catalog))

        for section in getattr(report, "sections", None) or [report]:
            section_name = getattr(section, "name", None)
            doc.add_heading(section_name or labels["section_details"], level=1)
            if section_name:
                doc.add_paragraph(section_metrics(section, self.catalog))

        if getattr(report, "sections", None):
            doc.add_heading(labels["findings_details"], level=1)
        for finding, section_name in ordered_report_findings(report):
            fields = finding_fields(finding, section_name, self.catalog)
            for index, (label, value) in enumerate(fields):
                paragraph = doc.add_paragraph(style="Heading 3" if index == 0 else None)
                paragraph.paragraph_format.space_after = Pt(16 if index == len(fields) - 1 else 6)
                paragraph.add_run(f"{label}: ").bold = True
                paragraph.add_run(value)

        buffer = io.BytesIO()
        doc.save(buffer)
        buffer.seek(0)
        return buffer.getvalue()