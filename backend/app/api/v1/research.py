"""Read-only Research Benchmarks & Methodology artifact endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.v1.deps import get_current_user
from app.models.auth import AuthenticatedUser
from app.services.research_service import (
    BenchmarkArtifactInvalidError,
    BenchmarkArtifactNotFoundError,
    load_verified_research_benchmarks,
)

router = APIRouter(prefix="/research", tags=["Research Benchmarks"])


@router.get(
    "/benchmarks",
    summary="Retrieve verified Stage 9C/9D benchmark results and metadata",
    description=(
        "Reads checked-in benchmark/results.json strictly read-only, verifies its SHA-256 "
        "checksum, and returns E1-E5 evaluation summaries, detailed records, hypotheses, and limitations."
    ),
)
def get_research_benchmarks(
    _: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return read-only verified benchmark results without executing heavy benchmark loops."""
    try:
        return load_verified_research_benchmarks()
    except BenchmarkArtifactNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except BenchmarkArtifactInvalidError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to load research benchmark artifact.",
        ) from exc
