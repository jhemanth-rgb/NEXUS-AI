"""Architecture validation, sample retrieval, and NetworkX graph analysis endpoints."""

from fastapi import APIRouter, HTTPException, status

from app.models.architecture import (
    ArchitectureAnalysisResponse,
    ArchitectureSchema,
    ValidationResponse,
)
from app.services.graph_engine import analyze_architecture
from app.services.sample_loader import load_sample_architecture

router = APIRouter(prefix="/architectures", tags=["Architecture Intelligence"])


@router.get(
    "/sample",
    response_model=ArchitectureSchema,
    summary="Retrieve sample AI architecture",
    description="Loads and returns the validated reference multi-agent architecture from sample_systems/.",
)
def get_sample_architecture() -> ArchitectureSchema:
    """Return the reference sample architecture JSON schema."""
    try:
        return load_sample_architecture()
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to load sample architecture: {exc}",
        ) from exc


@router.post(
    "/validate",
    response_model=ValidationResponse,
    summary="Validate an AI architecture JSON schema",
    description=(
        "Validates node schemas, edge references, duplicate IDs, trust levels, and data classifications."
    ),
)
def validate_architecture(architecture: ArchitectureSchema) -> ValidationResponse:
    """Validate an architecture payload and report structural pre-checks."""
    analysis = analyze_architecture(architecture)
    return ValidationResponse(
        valid=True,
        architecture_id=architecture.architecture_id,
        architecture_name=architecture.name,
        node_count=len(architecture.nodes),
        edge_count=len(architecture.edges),
        warnings=analysis.analysis_warnings,
        message="Architecture schema is structurally valid.",
    )


@router.post(
    "/analyze",
    response_model=ArchitectureAnalysisResponse,
    summary="Run NetworkX structural architecture analysis",
    description=(
        "Builds a directed NetworkX graph and computes dependency traversal, reachability, "
        "single points of failure, blast radius, trust-boundary crossings, and sensitive-data flow paths."
    ),
)
def analyze_architecture_endpoint(
    architecture: ArchitectureSchema,
) -> ArchitectureAnalysisResponse:
    """Execute deterministic NetworkX structural intelligence on the submitted architecture."""
    try:
        return analyze_architecture(architecture)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Architecture graph analysis failed: {exc}",
        ) from exc
