"""Carga y valida catálogos JSON usados por la presentación de Hardening."""

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from string import Formatter
from types import MappingProxyType
from typing import Dict, List, Literal, Mapping, Pattern

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import settings


_REQUIRED_MESSAGE_FIELDS = {
    "expected_label": {"values"},
    "legacy_field_failure": {"field"},
    "legacy_evaluation_failure": set(),
    "legacy_observed_value": {"field"},
    "legacy_any_of_failure": set(),
    "collection_forbidden_values": {"field", "values"},
    "collection_equals": {"field", "value"},
    "collection_not_equals": {"field", "value"},
    "collection_configured": {"field"},
    "collection_result_summary": {"status", "score"},
    "element_label": set(),
    "export_status_score": {"status", "score"},
    "export_scope_partition": {"scope", "partition"},
    "export_section_metrics": {
        "score_label",
        "score",
        "approved_label",
        "approved",
        "partial_label",
        "partial",
        "failed_label",
        "failed",
        "not_applicable_label",
        "not_applicable",
    },
}

_REQUIRED_EXPORT_LABELS = {
    "report_title",
    "evaluation_id",
    "device",
    "execution_date",
    "global_score",
    "score",
    "compliance_score",
    "approved",
    "partial",
    "failed",
    "not_applicable",
    "not_applicable_plural",
    "section_details",
    "findings_details",
    "rule_id",
    "control",
    "control_and_criterion",
    "criterion",
    "scope",
    "status",
    "severity",
    "observed_result",
    "interpretation",
    "technical_evidence",
    "risk_purpose",
    "defaulted_fields",
    "recommended_action",
    "remediation_command",
    "partition",
    "missing_value",
    "severity_critical",
    "severity_high",
    "severity_medium",
    "severity_low",
}


class _PresentationCatalogFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[2]
    locale: str
    value_labels: Dict[str, str] = Field(min_length=1)
    field_labels: Dict[str, str] = Field(min_length=1)
    status_labels: Dict[str, str] = Field(min_length=1)
    observed_summaries: Dict[str, str] = Field(min_length=1)
    messages: Dict[str, str] = Field(min_length=1)
    export_labels: Dict[str, str] = Field(min_length=1)
    placeholders: List[str] = Field(min_length=1)
    redundant_explanations: List[str] = Field(min_length=1)
    redundant_explanation_prefix: str = Field(min_length=1)
    partial_redundancy_prefix: str = Field(min_length=1)
    partial_redundancy_suffix: str = Field(min_length=1)
    unavailable_value: str = Field(min_length=1)
    unclassified_status: str = Field(min_length=1)
    unknown_observed_summary: str = Field(min_length=1)

    @field_validator(
        "value_labels",
        "field_labels",
        "status_labels",
        "observed_summaries",
        "messages",
        "export_labels",
        mode="before",
    )
    @classmethod
    def normalize_label_keys(cls, values: object) -> object:
        if not isinstance(values, dict):
            return values
        normalized: Dict[str, str] = {}
        for key, value in values.items():
            if (
                not isinstance(key, str)
                or not key.strip()
                or not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError("Las claves y traducciones deben ser textos no vacíos.")
            normalized_key = key.strip().casefold()
            if normalized_key in normalized:
                raise ValueError(f"Clave de traducción duplicada: {key!r}.")
            normalized[normalized_key] = value
        return normalized

    @field_validator("placeholders", "redundant_explanations")
    @classmethod
    def validate_phrases(cls, values: List[str]) -> List[str]:
        if not values or any(not value.strip() for value in values):
            raise ValueError("Las frases del catálogo no pueden estar vacías.")
        return [value.strip() for value in values]


@dataclass(frozen=True)
class HardeningPresentationCatalog:
    value_labels: Mapping[str, str]
    field_labels: Mapping[str, str]
    status_labels: Mapping[str, str]
    observed_summaries: Mapping[str, str]
    messages: Mapping[str, str]
    export_labels: Mapping[str, str]
    placeholders: tuple[str, ...]
    redundant_explanations: tuple[str, ...]
    redundant_explanation_prefix: str
    partial_redundancy_prefix: str
    partial_redundancy_suffix: str
    unavailable_value: str
    unclassified_status: str
    unknown_observed_summary: str
    _value_pattern: Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "value_labels",
            MappingProxyType(
                {key.casefold(): value for key, value in self.value_labels.items()}
            ),
        )
        object.__setattr__(
            self,
            "field_labels",
            MappingProxyType(
                {key.casefold(): value for key, value in self.field_labels.items()}
            ),
        )
        object.__setattr__(
            self,
            "status_labels",
            MappingProxyType(
                {key.casefold(): value for key, value in self.status_labels.items()}
            ),
        )
        object.__setattr__(
            self,
            "observed_summaries",
            MappingProxyType(
                {key.casefold(): value for key, value in self.observed_summaries.items()}
            ),
        )
        object.__setattr__(
            self,
            "messages",
            MappingProxyType(
                {key.casefold(): value for key, value in self.messages.items()}
            ),
        )
        object.__setattr__(
            self,
            "export_labels",
            MappingProxyType(
                {key.casefold(): value for key, value in self.export_labels.items()}
            ),
        )
        object.__setattr__(
            self,
            "placeholders",
            tuple(value.casefold() for value in self.placeholders),
        )
        object.__setattr__(
            self,
            "redundant_explanations",
            tuple(value.casefold() for value in self.redundant_explanations),
        )
        object.__setattr__(
            self, "redundant_explanation_prefix", self.redundant_explanation_prefix.casefold()
        )
        object.__setattr__(
            self, "partial_redundancy_prefix", self.partial_redundancy_prefix.casefold()
        )
        object.__setattr__(
            self, "partial_redundancy_suffix", self.partial_redundancy_suffix.casefold()
        )
        word_labels = tuple(
            term for term in self.value_labels if term != "0.0.0.0"
        )
        alternatives = []
        if word_labels:
            alternatives.append(
                r"(?<![\w-])(?:"
                + "|".join(
                    re.escape(term)
                    for term in sorted(word_labels, key=len, reverse=True)
                )
                + r")(?![\w-])"
            )
        if "0.0.0.0" in self.value_labels:
            alternatives.append(r"(?<![\w.])0\.0\.0\.0(?![\w.])")
        pattern = re.compile("|".join(alternatives) or r"(?!x)x", re.IGNORECASE)
        object.__setattr__(self, "_value_pattern", pattern)

    @property
    def value_pattern(self) -> Pattern[str]:
        return self._value_pattern


@lru_cache(maxsize=16)
def load_presentation_catalog(locale: str) -> HardeningPresentationCatalog:
    if not re.fullmatch(r"[a-z]{2}(?:-[A-Z]{2})?", locale):
        raise ValueError(f"Formato de idioma no soportado: {locale!r}.")

    path = (
        Path(__file__).parent
        / "catalogs"
        / "fortinet"
        / f"{locale}.json"
    )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"No existe el catálogo de presentación Fortinet para {locale!r}: {path}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"El catálogo de presentación {path} no contiene JSON válido."
        ) from exc

    catalog_data = _PresentationCatalogFile.model_validate(payload)
    if catalog_data.locale != locale:
        raise ValueError(
            f"El locale declarado en {path} no coincide con {locale!r}."
        )
    missing_messages = _REQUIRED_MESSAGE_FIELDS.keys() - catalog_data.messages.keys()
    if missing_messages:
        raise ValueError(
            f"Faltan mensajes requeridos en el catálogo {path}: "
            f"{sorted(missing_messages)}."
        )
    missing_export_labels = _REQUIRED_EXPORT_LABELS - catalog_data.export_labels.keys()
    if missing_export_labels:
        raise ValueError(
            f"Faltan etiquetas de exportación en el catálogo {path}: "
            f"{sorted(missing_export_labels)}."
        )
    for key, expected_fields in _REQUIRED_MESSAGE_FIELDS.items():
        try:
            template_fields = {
                field_name
                for _, field_name, _, _ in Formatter().parse(catalog_data.messages[key])
                if field_name
            }
        except ValueError as exc:
            raise ValueError(
                f"La plantilla {key!r} del catálogo {path} es inválida."
            ) from exc
        if not expected_fields.issubset(template_fields):
            raise ValueError(
                f"La plantilla {key!r} del catálogo {path} debe incluir "
                f"{sorted(expected_fields)}."
            )

    return HardeningPresentationCatalog(
        value_labels=catalog_data.value_labels,
        field_labels=catalog_data.field_labels,
        status_labels=catalog_data.status_labels,
        observed_summaries=catalog_data.observed_summaries,
        messages=catalog_data.messages,
        export_labels=catalog_data.export_labels,
        placeholders=tuple(catalog_data.placeholders),
        redundant_explanations=tuple(catalog_data.redundant_explanations),
        redundant_explanation_prefix=catalog_data.redundant_explanation_prefix,
        partial_redundancy_prefix=catalog_data.partial_redundancy_prefix,
        partial_redundancy_suffix=catalog_data.partial_redundancy_suffix,
        unavailable_value=catalog_data.unavailable_value,
        unclassified_status=catalog_data.unclassified_status,
        unknown_observed_summary=catalog_data.unknown_observed_summary,
    )


DEFAULT_HARDENING_PRESENTATION_CATALOG = load_presentation_catalog(
    settings.HARDENING_PRESENTATION_LOCALE
)
