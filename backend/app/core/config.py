"""Configuration settings for the NEXUS AI Architecture Intelligence Engine."""

from pathlib import Path
from typing import Final

PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parents[3]
SAMPLE_SYSTEMS_DIR: Final[Path] = PROJECT_ROOT / "sample_systems"
DEFAULT_SAMPLE_ARCHITECTURE: Final[Path] = (
    SAMPLE_SYSTEMS_DIR / "enterprise_copilot_mesh.json"
)


class Settings:
    """Application settings with safe defaults for local development."""

    app_name: str = "NEXUS AI — Architecture Intelligence Engine"
    app_version: str = "0.2.0"
    api_v1_prefix: str = "/api/v1"
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ]


settings = Settings()
