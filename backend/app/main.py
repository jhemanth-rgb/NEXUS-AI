"""FastAPI application entrypoint for the NEXUS AI Architecture Intelligence Engine."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.architectures import router as architectures_router
from app.api.v1.health import router as health_router
from app.core.config import settings


def create_app() -> FastAPI:
    """Instantiate and configure the FastAPI application."""
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "NEXUS AI Backend — Deterministic NetworkX structural graph intelligence for "
            "multi-agent AI architectures. Structural findings are explicitly separated "
            "from runtime security detection."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(health_router, prefix=settings.api_v1_prefix)
    application.include_router(architectures_router, prefix=settings.api_v1_prefix)

    return application


app = create_app()
