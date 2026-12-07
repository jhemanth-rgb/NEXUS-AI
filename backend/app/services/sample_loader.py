"""Loader utility for reference sample AI architectures."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import DEFAULT_SAMPLE_ARCHITECTURE
from app.models.architecture import ArchitectureSchema


def load_sample_architecture(
    file_path: Path = DEFAULT_SAMPLE_ARCHITECTURE,
) -> ArchitectureSchema:
    """Read and validate the sample architecture JSON specification."""
    if not file_path.exists():
        raise FileNotFoundError(f"Sample architecture file not found: {file_path}")

    raw_payload = json.loads(file_path.read_text(encoding="utf-8"))
    return ArchitectureSchema.model_validate(raw_payload)
