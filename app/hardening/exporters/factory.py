"""Factoría y catálogo de exportadores de reportes de Hardening."""

from typing import Dict, Type
from fastapi import HTTPException, status

from .base import BaseReportExporter
from .docx_exporter import DOCXReportExporter
from .pdf_exporter import PDFReportExporter

EXPORTER_REGISTRY: Dict[str, Type[BaseReportExporter]] = {
    "pdf": PDFReportExporter,
    "docx": DOCXReportExporter,
}


def get_report_exporter(format_type: str) -> BaseReportExporter:
    """
    Retorna una instancia del exportador correspondiente según el formato solicitado.
    Lanza HTTPException 400 si el formato no está soportado.
    """
    normalized_format = (format_type or "").strip().lower()
    exporter_cls = EXPORTER_REGISTRY.get(normalized_format)

    if not exporter_cls:
        supported = ", ".join(EXPORTER_REGISTRY.keys())
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Formato de exportación '{format_type}' no soportado. Formatos válidos: {supported}.",
        )

    return exporter_cls()