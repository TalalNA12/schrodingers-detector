"""Offline pe-v1 feature extraction preparation reusing live ingestion and extractor logic.

Integration boundary:
    Tayyeba's ``research/prepare_dataset.py`` will provide an audited manifest
    containing ``sha256``, ``group_id``, ``partition`` (``train``/``val``/``test``),
    and ``label``. Real malware extraction remains prohibited until SEC-01..SEC-20
    (including isolated lab SEC-04) are verified and approved.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from backend.modules.classifier import EXPECTED_EXTRACTOR_VERSION
from backend.modules.ingestion import ingest_bytes
from backend.modules.pe_extractor import (
    CATEGORY_MAP_VERSION,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    extract_pe_features,
)
from research.dataset import ValidatedDataset, load_dataset_records

EXTRACTOR_IDENTIFIER = EXPECTED_EXTRACTOR_VERSION


@dataclass(frozen=True, slots=True)
class InMemorySampleSpec:
    """Harmless in-memory sample specification for offline extraction verification."""

    raw_bytes: bytes
    label: int
    partition: str
    sample_id: str | None = None
    group_id: str | None = None
    filename: str | None = None


def extract_fixture_row(spec: InMemorySampleSpec) -> dict[str, Any]:
    """Ingest harmless in-memory PE bytes, compute SHA-256, and extract pe-v1 row."""
    ingested = ingest_bytes(spec.raw_bytes, filename=spec.filename)
    result = extract_pe_features(ingested.raw_bytes)
    if result.feature_schema_version != FEATURE_SCHEMA_VERSION:
        raise ValueError("Unexpected extractor feature_schema_version.")
    if result.category_map_version != CATEGORY_MAP_VERSION:
        raise ValueError("Unexpected extractor category_map_version.")

    row: dict[str, Any] = {
        "sha256": ingested.sha256,
        "sample_id": spec.sample_id if spec.sample_id is not None else ingested.sha256,
        "partition": spec.partition,
        "label": spec.label,
        "filename": ingested.filename,
    }
    if spec.group_id is not None:
        row["group_id"] = spec.group_id

    for name in FEATURE_NAMES:
        row[name] = result.feature_vector[name]

    return row


def extract_fixtures_to_dataset(
    specs: Sequence[InMemorySampleSpec],
    *,
    require_all_partitions: bool = True,
    dataset_kind: Literal["synthetic", "genuine"] = "synthetic",
) -> ValidatedDataset:
    """Convert harmless in-memory PE specs into a validated numerical dataset."""
    rows = [extract_fixture_row(spec) for spec in specs]
    return load_dataset_records(
        rows,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        category_map_version=CATEGORY_MAP_VERSION,
        require_all_partitions=require_all_partitions,
        dataset_kind=dataset_kind,
    )


def records_from_extracted_dicts(
    records: Sequence[Mapping[str, Any]],
    *,
    require_all_partitions: bool = True,
    dataset_kind: Literal["synthetic", "genuine"] = "synthetic",
) -> ValidatedDataset:
    """Validate pre-extracted feature records into a ValidatedDataset."""
    return load_dataset_records(
        records,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        category_map_version=CATEGORY_MAP_VERSION,
        require_all_partitions=require_all_partitions,
        dataset_kind=dataset_kind,
    )
