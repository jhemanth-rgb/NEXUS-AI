"""Health check endpoint for the NEXUS AI backend."""

from fastapi import APIRouter

from app.core.config import settings
from app.models.architecture import HealthResponse

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health check",
    description="Returns service readiness and active NetworkX graph intelligence engine metadata.",
)
def get_health() -> HealthResponse:
    """Return API liveness and graph engine version details."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        graph_engine="networkx",
    )
