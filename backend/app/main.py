"""FastAPI application entrypoint for the NEXUS AI Architecture Intelligence Engine."""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.v1.architectures import router as architectures_router
from app.api.v1.auth import router as auth_router
from app.api.v1.deps import resolve_optional_bearer_user
from app.api.v1.health import router as health_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.posture import router as posture_router
from app.api.v1.research import router as research_router
from app.api.v1.shadowleak import router as shadowleak_router
from app.api.v1.telemetry import router as telemetry_router
from app.api.v1.whatif import router as whatif_router
from app.api.v1.workspaces import router as workspaces_router
from app.core.config import settings
from app.core.logging_utils import (
    app_logger,
    configure_logging,
    emit_http_access_log,
    get_request_id,
    reset_request_id,
    sanitize_incoming_request_id,
    set_request_id,
)
from app.core.metrics import (
    HTTP_REQUESTS_IN_PROGRESS,
    classify_error_category,
    cleanup_worker_multiprocess_files,
    extract_route_label,
    normalize_http_method,
    record_background_task_failure,
    record_http_request,
    render_prometheus_metrics,
)
from app.db.database import DatabaseUnavailableError, close_postgres_pool, init_postgres_pool
from app.db.seed import initialize_and_seed_database
from app.services.rate_limit_service import clear_rate_limit_caches


class _PayloadTooLargeError(Exception):
    """Internal signal raised when streamed request bytes exceed configured limit."""


class RequestCorrelationMiddleware:
    """Outermost ASGI middleware assigning safe correlation IDs and catching uncaught failures."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        header_name = settings.request_id_header
        header_key = header_name.lower().encode("latin-1")
        headers = dict(scope.get("headers") or ())
        incoming = headers.get(header_key)
        decoded = incoming.decode("latin-1", errors="ignore") if incoming is not None else None
        request_id = sanitize_incoming_request_id(decoded) or f"req-{uuid.uuid4().hex[:16]}"

        state = scope.get("state")
        if not isinstance(state, dict):
            state = {}
            scope["state"] = state
        state["request_id"] = request_id

        token = set_request_id(request_id)
        response_started = False
        status_code = 500
        method = normalize_http_method(scope.get("method"))
        start_time = time.perf_counter()
        HTTP_REQUESTS_IN_PROGRESS.labels(method=method).inc()

        async def send_with_request_id(message: dict[str, Any]) -> None:
            nonlocal response_started, status_code
            if message.get("type") == "http.response.start":
                response_started = True
                status_code = int(message.get("status", 500))
                raw_headers: list[tuple[bytes, bytes]] = [
                    (k, v)
                    for k, v in (message.get("headers") or [])
                    if k.lower() != header_key
                ]
                raw_headers.append((header_key, request_id.encode("latin-1")))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        except Exception:
            app_logger.exception(
                "Unhandled ASGI exception on %s %s",
                method,
                extract_route_label(scope),
                extra={"request_id": request_id, "error_category": "server_error"},
            )
            if not response_started:
                fallback = JSONResponse(
                    status_code=500,
                    content={
                        "detail": "An unexpected internal error occurred.",
                        "error_code": "INTERNAL_SERVER_ERROR",
                        "request_id": request_id,
                    },
                    headers={header_name: request_id},
                )
                await fallback(scope, receive, send_with_request_id)
        finally:
            HTTP_REQUESTS_IN_PROGRESS.labels(method=method).dec()
            duration_seconds = max(0.0, time.perf_counter() - start_time)
            route_label = extract_route_label(scope)
            error_category = classify_error_category(status_code)
            try:
                record_http_request(
                    method=method,
                    route=route_label,
                    status_code=status_code,
                    duration_seconds=duration_seconds,
                )
            except Exception:
                pass
            try:
                emit_http_access_log(
                    request_id=request_id,
                    method=method,
                    route=route_label,
                    status_code=status_code,
                    duration_ms=duration_seconds * 1000.0,
                    error_category=error_category,
                )
            except Exception:
                pass
            reset_request_id(token)


class RequestBodySizeLimitMiddleware:
    """ASGI middleware bounding HTTP request body sizes before JSON parsing."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def _limit_for_path(self, path: str) -> int:
        arch_paths = {
            f"{settings.api_v1_prefix}/architectures/analyze",
            f"{settings.api_v1_prefix}/architectures/validate",
        }
        if path.rstrip("/") in arch_paths:
            return settings.max_arch_body_bytes
        return settings.max_request_body_bytes

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = self._limit_for_path(str(scope.get("path", "")))
        req_id = get_request_id()
        headers = dict(scope.get("headers") or ())
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                content_length = int(raw_cl.decode("ascii").strip())
                if content_length < 0:
                    raise ValueError("negative content-length")
            except (UnicodeDecodeError, ValueError):
                res = JSONResponse(
                    status_code=400,
                    content={
                        "detail": "Invalid Content-Length header.",
                        "error_code": "INVALID_CONTENT_LENGTH",
                        "request_id": req_id,
                    },
                )
                await res(scope, receive, send)
                return
            if content_length > limit:
                res = JSONResponse(
                    status_code=413,
                    content={
                        "detail": f"Request payload exceeds maximum allowed size ({limit} bytes).",
                        "error_code": "PAYLOAD_TOO_LARGE",
                        "request_id": req_id,
                    },
                )
                await res(scope, receive, send)
                return

        received_bytes = 0

        async def bounded_receive() -> dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                received_bytes += len(chunk)
                if received_bytes > limit:
                    raise _PayloadTooLargeError()
            return message

        async def send_with_rate_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                state = scope.get("state")
                rl_headers: dict[str, str] | None = (
                    state.get("rate_limit_headers")
                    if isinstance(state, dict)
                    else None
                )
                if rl_headers:
                    raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers") or [])
                    existing = {k.lower() for k, _ in raw_headers}
                    for hk, hv in rl_headers.items():
                        bk = hk.lower().encode("latin-1")
                        if bk not in existing:
                            raw_headers.append((bk, hv.encode("latin-1")))
                    message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, bounded_receive, send_with_rate_headers)
        except _PayloadTooLargeError:
            res = JSONResponse(
                status_code=413,
                content={
                    "detail": f"Request payload exceeds maximum allowed size ({limit} bytes).",
                    "error_code": "PAYLOAD_TOO_LARGE",
                    "request_id": req_id,
                },
            )
            await res(scope, receive, send)
        except Exception:
            app_logger.exception(
                "Unhandled exception during %s %s",
                scope.get("method", "UNKNOWN"),
                scope.get("path", "/"),
                extra={"request_id": req_id},
            )
            res = JSONResponse(
                status_code=500,
                content={
                    "detail": "An unexpected internal error occurred.",
                    "error_code": "INTERNAL_SERVER_ERROR",
                    "request_id": req_id,
                },
            )
            await res(scope, receive, send)


def _register_exception_handlers(application: FastAPI) -> None:
    """Register global sanitized HTTP, validation, and internal-error handlers."""

    @application.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        req_id = get_request_id()
        detail: Any = (
            "An internal service error occurred."
            if exc.status_code >= 500
            else exc.detail
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": detail,
                "error_code": f"HTTP_{exc.status_code}",
                "request_id": req_id,
            },
            headers=exc.headers,
        )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        req_id = get_request_id()
        sanitized_errors = [
            {
                "type": err.get("type", "validation_error"),
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": str(err.get("msg", "Invalid input.")),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "detail": sanitized_errors,
                "error_code": "VALIDATION_ERROR",
                "request_id": req_id,
            },
        )

    @application.exception_handler(DatabaseUnavailableError)
    async def database_unavailable_handler(
        request: Request,
        _: DatabaseUnavailableError,
    ) -> JSONResponse:
        req_id = get_request_id()
        route_label = extract_route_label(request.scope)
        app_logger.warning(
            "Transient database unavailability during %s %s",
            normalize_http_method(request.method),
            route_label,
            extra={"request_id": req_id, "error_category": "service_unavailable"},
        )
        return JSONResponse(
            status_code=503,
            content={
                "detail": "Database service temporarily unavailable. Please retry shortly.",
                "error_code": "DATABASE_UNAVAILABLE",
                "request_id": req_id,
            },
            headers={"Retry-After": "2"},
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        _: Exception,
    ) -> JSONResponse:
        req_id = get_request_id()
        route_label = extract_route_label(request.scope)
        app_logger.exception(
            "Unhandled exception during %s %s",
            normalize_http_method(request.method),
            route_label,
            extra={"request_id": req_id, "error_category": "server_error"},
        )
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An unexpected internal error occurred.",
                "error_code": "INTERNAL_SERVER_ERROR",
                "request_id": req_id,
            },
        )


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Validate security/runtime configuration, configure logging, and initialize database pools."""
    try:
        settings.validate_runtime_config()
        configure_logging()
        init_postgres_pool()
        initialize_and_seed_database()
    except Exception:
        record_background_task_failure("startup_init")
        raise
    try:
        yield
    finally:
        try:
            clear_rate_limit_caches()
            close_postgres_pool()
            cleanup_worker_multiprocess_files()
        except Exception:
            record_background_task_failure("lifespan_cleanup")


def create_app() -> FastAPI:
    """Instantiate and configure the FastAPI application."""
    try:
        configure_logging()
    except RuntimeError:
        pass
    try:
        docs_enabled = settings.enable_api_docs
    except RuntimeError:
        docs_enabled = False

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "NEXUS AI Backend — Deterministic NetworkX structural graph intelligence and "
            "SQLite-persisted security posture APIs for multi-agent AI architectures."
        ),
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )

    _register_exception_handlers(application)

    # Middleware order (Starlette wraps last-added outermost):
    # RequestCorrelationMiddleware -> CORSMiddleware -> RequestBodySizeLimitMiddleware -> Router
    # Startup validation of CORS/docs/security config happens strictly in lifespan();
    # safe getattr fallback prevents module-import crash before ASGI startup runs.
    try:
        cors_origins = settings.cors_origins
        cors_methods = settings.cors_allow_methods
        cors_headers = settings.cors_allow_headers
        cors_expose = settings.cors_expose_headers
    except RuntimeError:
        cors_origins = []
        cors_methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        cors_headers = ["Authorization", "Content-Type", "X-Request-ID"]
        cors_expose = ["X-Request-ID"]

    application.add_middleware(RequestBodySizeLimitMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=cors_methods,
        allow_headers=cors_headers,
        expose_headers=cors_expose,
    )
    application.add_middleware(RequestCorrelationMiddleware)

    application.include_router(health_router, prefix=settings.api_v1_prefix)
    application.include_router(auth_router, prefix=settings.api_v1_prefix)
    application.include_router(architectures_router, prefix=settings.api_v1_prefix)
    application.include_router(workspaces_router, prefix=settings.api_v1_prefix)
    application.include_router(posture_router, prefix=settings.api_v1_prefix)
    application.include_router(telemetry_router, prefix=settings.api_v1_prefix)
    application.include_router(incidents_router, prefix=settings.api_v1_prefix)
    application.include_router(shadowleak_router, prefix=settings.api_v1_prefix)
    application.include_router(whatif_router, prefix=settings.api_v1_prefix)
    application.include_router(research_router, prefix=settings.api_v1_prefix)

    @application.get("/metrics", include_in_schema=False)
    def get_internal_metrics(request: Request) -> Response:
        if not settings.metrics_enabled:
            raise HTTPException(status_code=404, detail="Metrics endpoint is disabled.")
        current_user = resolve_optional_bearer_user(request)
        if current_user is not None and current_user.role == "DEMO":
            raise HTTPException(
                status_code=403,
                detail="Prometheus metrics are restricted from demo sessions.",
            )
        if settings.demo_enabled and not settings.allow_public_metrics_in_demo:
            if current_user is None:
                raise HTTPException(
                    status_code=401,
                    detail="Metrics access requires administrator authentication while public demo mode is enabled.",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            if getattr(current_user, "role", None) != "ADMIN":
                raise HTTPException(
                    status_code=403,
                    detail="Administrator role is required for metrics access.",
                )
        payload, content_type = render_prometheus_metrics()
        return Response(content=payload, media_type=content_type)

    return application


app = create_app()
