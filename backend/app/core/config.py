"""Configuration settings for the NEXUS AI Architecture Intelligence Engine."""

import hashlib
import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlparse

PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parents[3]
BACKEND_DIR: Final[Path] = PROJECT_ROOT / "backend"
SAMPLE_SYSTEMS_DIR: Final[Path] = PROJECT_ROOT / "sample_systems"
DEFAULT_SAMPLE_ARCHITECTURE: Final[Path] = (
    SAMPLE_SYSTEMS_DIR / "enterprise_copilot_mesh.json"
)
DEFAULT_DATABASE_PATH: Final[Path] = BACKEND_DIR / "data" / "nexus.db"
DEFAULT_BENCHMARK_RESULTS_PATH: Final[Path] = PROJECT_ROOT / "benchmark" / "results.json"


@dataclass(frozen=True)
class WorkspaceSeedSpec:
    """Declarative specification for seeding a default workspace."""

    id: str
    name: str
    environment: str
    architecture_file: Path


WORKSPACE_SEED_CATALOG: Final[tuple[WorkspaceSeedSpec, ...]] = (
    WorkspaceSeedSpec(
        id="ws-enterprise-mesh",
        name="Enterprise Copilot Mesh",
        environment="SANDBOX · US-EAST",
        architecture_file=SAMPLE_SYSTEMS_DIR / "enterprise_copilot_mesh.json",
    ),
    WorkspaceSeedSpec(
        id="ws-finops-swarm",
        name="FinOps Autonomous Swarm",
        environment="SANDBOX · EU-CENTRAL",
        architecture_file=SAMPLE_SYSTEMS_DIR / "finops_autonomous_swarm.json",
    ),
    WorkspaceSeedSpec(
        id="ws-support-rag",
        name="Customer RAG Pipeline",
        environment="SANDBOX · AP-SOUTH",
        architecture_file=SAMPLE_SYSTEMS_DIR / "customer_rag_pipeline.json",
    ),
)

DEMO_WORKSPACE_CATALOG: Final[tuple[WorkspaceSeedSpec, ...]] = (
    WorkspaceSeedSpec(
        id="ws-demo-enterprise-mesh",
        name="Enterprise Copilot Mesh (Demo)",
        environment="DEMO · SANDBOX · US-EAST",
        architecture_file=SAMPLE_SYSTEMS_DIR / "enterprise_copilot_mesh.json",
    ),
    WorkspaceSeedSpec(
        id="ws-demo-finops-swarm",
        name="FinOps Autonomous Swarm (Demo)",
        environment="DEMO · SANDBOX · EU-CENTRAL",
        architecture_file=SAMPLE_SYSTEMS_DIR / "finops_autonomous_swarm.json",
    ),
    WorkspaceSeedSpec(
        id="ws-demo-support-rag",
        name="Customer RAG Pipeline (Demo)",
        environment="DEMO · SANDBOX · AP-SOUTH",
        architecture_file=SAMPLE_SYSTEMS_DIR / "customer_rag_pipeline.json",
    ),
)

DEMO_WORKSPACE_IDS: Final[frozenset[str]] = frozenset(
    spec.id for spec in DEMO_WORKSPACE_CATALOG
)


def _parse_bool_env(env_name: str, default: bool) -> bool:
    """Parse boolean environment flags strictly so typos fail loudly at startup."""
    raw = os.getenv(env_name)
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip().lower()
    if cleaned in {"1", "true", "yes", "on"}:
        return True
    if cleaned in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(
        f"Configuration error: {env_name} must be a boolean (got '{raw.strip()}')."
    )


def _parse_bounded_int(
    env_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    """Parse an integer environment setting and validate it falls within safe operational bounds."""
    raw = os.getenv(env_name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(
            f"Configuration error: {env_name} must be an integer (got '{raw.strip()}')."
        ) from exc
    if parsed < min_value or parsed > max_value:
        raise RuntimeError(
            f"Configuration error: {env_name}={parsed} must be between {min_value} and {max_value}."
        )
    return parsed


ALLOWED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"production", "staging", "development"})
_KEY_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _derive_default_kid(secret: str) -> str:
    return f"k-{hashlib.sha256(secret.encode('utf-8')).hexdigest()[:12]}"


class Settings:
    """Application settings with safe production defaults and explicit dev mode."""

    app_name: str = "NEXUS AI — Architecture Intelligence Engine"
    app_version: str = "0.2.0"
    api_v1_prefix: str = "/api/v1"
    _ephemeral_dev_secret: str | None = None

    @property
    def environment(self) -> str:
        raw = os.getenv("NEXUS_ENV")
        cleaned = raw.strip().lower() if raw is not None else "production"
        if not cleaned or cleaned not in ALLOWED_ENVIRONMENTS:
            raise RuntimeError(
                "Configuration error: NEXUS_ENV must be 'development', 'staging', or 'production'."
            )
        return cleaned

    @property
    def is_development(self) -> bool:
        return self.environment == "development"

    @property
    def cors_origins(self) -> list[str]:
        raw = os.getenv("NEXUS_CORS_ORIGINS", "").strip()
        if not raw:
            if self.is_development:
                return [
                    "http://localhost:5173",
                    "http://127.0.0.1:5173",
                    "http://localhost:4173",
                    "http://127.0.0.1:4173",
                ]
            raise RuntimeError(
                "NEXUS_CORS_ORIGINS environment variable must be explicitly configured when NEXUS_ENV != 'development'."
            )

        origins: list[str] = []
        for item in raw.split(","):
            origin = item.strip().rstrip("/")
            if not origin:
                continue
            if origin == "*":
                raise RuntimeError(
                    "Configuration error: wildcard '*' origin in NEXUS_CORS_ORIGINS is forbidden with credentialed CORS."
                )
            parsed = urlparse(origin)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise RuntimeError(
                    f"Configuration error: invalid origin '{origin}' in NEXUS_CORS_ORIGINS."
                )
            origins.append(f"{parsed.scheme}://{parsed.netloc}")
        if not origins:
            raise RuntimeError(
                "Configuration error: NEXUS_CORS_ORIGINS must specify at least one valid origin."
            )
        return origins

    @property
    def cors_allow_methods(self) -> list[str]:
        raw = os.getenv("NEXUS_CORS_ALLOW_METHODS", "GET,POST,PUT,PATCH,DELETE,OPTIONS").strip()
        allowed = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
        methods = [m.strip().upper() for m in raw.split(",") if m.strip()]
        if not methods or "*" in methods or any(m not in allowed for m in methods):
            raise RuntimeError(
                "Configuration error: NEXUS_CORS_ALLOW_METHODS must contain explicit HTTP methods (wildcard '*' is forbidden)."
            )
        return methods

    @property
    def cors_allow_headers(self) -> list[str]:
        raw = os.getenv("NEXUS_CORS_ALLOW_HEADERS", "Authorization,Content-Type,X-Request-ID").strip()
        headers = [h.strip() for h in raw.split(",") if h.strip()]
        if not headers or "*" in headers:
            raise RuntimeError(
                "Configuration error: NEXUS_CORS_ALLOW_HEADERS must list explicit headers (wildcard '*' is forbidden)."
            )
        return headers

    @property
    def cors_expose_headers(self) -> list[str]:
        raw = os.getenv(
            "NEXUS_CORS_EXPOSE_HEADERS",
            "X-Request-ID,X-RateLimit-Limit,X-RateLimit-Remaining,X-RateLimit-Reset,Retry-After",
        ).strip()
        headers = [h.strip() for h in raw.split(",") if h.strip()]
        if "*" in headers:
            raise RuntimeError(
                "Configuration error: NEXUS_CORS_EXPOSE_HEADERS cannot contain wildcard '*'."
            )
        return headers

    @property
    def enable_api_docs(self) -> bool:
        return _parse_bool_env("NEXUS_ENABLE_API_DOCS", self.is_development)

    @property
    def request_id_header(self) -> str:
        raw = os.getenv("NEXUS_REQUEST_ID_HEADER", "X-Request-ID").strip() or "X-Request-ID"
        if not re.fullmatch(r"[A-Za-z0-9-]+", raw) or len(raw) > 64:
            raise RuntimeError(
                f"Configuration error: invalid NEXUS_REQUEST_ID_HEADER '{raw}'."
            )
        return raw

    @property
    def log_level(self) -> str:
        raw = os.getenv("NEXUS_LOG_LEVEL", "INFO").strip().upper() or "INFO"
        if raw not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise RuntimeError(
                f"Configuration error: NEXUS_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR, or CRITICAL (got '{raw}')."
            )
        return raw

    @property
    def log_format(self) -> str:
        raw = os.getenv("NEXUS_LOG_FORMAT", "json").strip().lower() or "json"
        if raw not in {"json", "text"}:
            raise RuntimeError(
                f"Configuration error: NEXUS_LOG_FORMAT must be 'json' or 'text' (got '{raw}')."
            )
        return raw

    @property
    def service_name(self) -> str:
        raw = os.getenv("NEXUS_SERVICE_NAME", "nexus-ai-backend").strip() or "nexus-ai-backend"
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw):
            raise RuntimeError(
                f"Configuration error: invalid NEXUS_SERVICE_NAME '{raw}'."
            )
        return raw

    @property
    def metrics_enabled(self) -> bool:
        return _parse_bool_env("NEXUS_METRICS_ENABLED", True)

    @property
    def demo_enabled(self) -> bool:
        """Feature flag for public read-only demo mode (disabled by default)."""
        return _parse_bool_env("NEXUS_DEMO_ENABLED", False)

    @property
    def demo_token_ttl_minutes(self) -> int:
        """Short-lived TTL bound for ephemeral stateless demo tokens."""
        return _parse_bounded_int("NEXUS_DEMO_TOKEN_TTL_MINUTES", 15, min_value=1, max_value=60)

    @property
    def allow_public_metrics_in_demo(self) -> bool:
        """Whether unauthenticated /metrics scraping stays open when public demo mode is enabled."""
        return _parse_bool_env("NEXUS_DEMO_ALLOW_PUBLIC_METRICS", False)

    @property
    def access_token_ttl_minutes(self) -> int:
        return _parse_bounded_int("NEXUS_ACCESS_TOKEN_TTL_MINUTES", 30, min_value=1, max_value=1440)

    def get_auth_secret(self) -> str:
        env_secret = os.getenv("NEXUS_AUTH_SECRET", "").strip()
        if env_secret:
            if not self.is_development and len(env_secret) < 32:
                raise RuntimeError(
                    "NEXUS_AUTH_SECRET must be at least 32 characters when NEXUS_ENV != 'development'."
                )
            return env_secret

        if self.is_development:
            if self._ephemeral_dev_secret is None:
                self._ephemeral_dev_secret = secrets.token_urlsafe(48)
            return self._ephemeral_dev_secret

        raise RuntimeError(
            "NEXUS_AUTH_SECRET environment variable must be set when NEXUS_ENV != 'development'."
        )

    @property
    def auth_key_id(self) -> str:
        raw = os.getenv("NEXUS_AUTH_KEY_ID", "").strip()
        if raw:
            if not _KEY_ID_PATTERN.fullmatch(raw):
                raise RuntimeError(
                    "Configuration error: NEXUS_AUTH_KEY_ID must match [A-Za-z0-9._-]{1,64}."
                )
            return raw
        return _derive_default_kid(self.get_auth_secret())

    def get_auth_verification_keyring(self) -> tuple[dict[str, str], tuple[str, ...]]:
        """Return ({kid: secret}, ordered_secrets) with current signing key first plus previous keys."""
        current_secret = self.get_auth_secret()
        current_kid = self.auth_key_id
        keyring: dict[str, str] = {current_kid: current_secret}
        ordered_secrets: list[str] = [current_secret]

        raw_prev = os.getenv("NEXUS_AUTH_PREVIOUS_SECRETS", "").strip()
        if not raw_prev:
            return keyring, tuple(ordered_secrets)

        for idx, raw_entry in enumerate(raw_prev.split(","), start=1):
            entry = raw_entry.strip()
            if not entry:
                continue
            explicit_kid: str | None = None
            secret_val = entry
            if ":" in entry:
                candidate_kid, remainder = entry.split(":", 1)
                if _KEY_ID_PATTERN.fullmatch(candidate_kid.strip()):
                    explicit_kid = candidate_kid.strip()
                    secret_val = remainder.strip()
            if not secret_val:
                raise RuntimeError(
                    f"Configuration error: NEXUS_AUTH_PREVIOUS_SECRETS entry #{idx} must not be empty."
                )
            if not self.is_development and len(secret_val) < 32:
                raise RuntimeError(
                    f"NEXUS_AUTH_PREVIOUS_SECRETS entry #{idx} must be at least 32 characters "
                    "when NEXUS_ENV != 'development'."
                )
            resolved_kid = explicit_kid or _derive_default_kid(secret_val)
            existing = keyring.get(resolved_kid)
            if existing is not None and existing != secret_val:
                raise RuntimeError(
                    f"Configuration error: duplicate JWT key id '{resolved_kid}' assigned to distinct secrets."
                )
            keyring[resolved_kid] = secret_val
            if secret_val not in ordered_secrets:
                ordered_secrets.append(secret_val)

        return keyring, tuple(ordered_secrets)

    @property
    def bootstrap_admin_email(self) -> str | None:
        val = os.getenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
        return val or None

    @property
    def bootstrap_admin_password(self) -> str | None:
        val = os.getenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "")
        return val if val else None

    @property
    def bootstrap_admin_name(self) -> str:
        return os.getenv("NEXUS_BOOTSTRAP_ADMIN_NAME", "Platform Administrator").strip() or "Platform Administrator"

    @property
    def database_path(self) -> Path:
        env_path = os.getenv("NEXUS_DB_PATH")
        if env_path is not None:
            cleaned = env_path.strip()
            if not cleaned:
                raise RuntimeError("Configuration error: NEXUS_DB_PATH cannot be empty when set.")
            return Path(cleaned)
        return DEFAULT_DATABASE_PATH

    @property
    def benchmark_results_path(self) -> Path | None:
        env_path = os.getenv("NEXUS_BENCHMARK_RESULTS_PATH")
        if env_path is not None:
            cleaned = env_path.strip()
            if not cleaned:
                raise RuntimeError(
                    "Configuration error: NEXUS_BENCHMARK_RESULTS_PATH cannot be empty when set."
                )
            return Path(cleaned)
        return None

    @property
    def database_url(self) -> str | None:
        val = os.getenv("NEXUS_DB_URL", "").strip()
        if not val:
            return None
        parsed = urlparse(val)
        if parsed.scheme not in {"postgresql", "postgres"}:
            raise RuntimeError(
                "Configuration error: NEXUS_DB_URL must use a 'postgresql://' or 'postgres://' scheme."
            )
        if not parsed.hostname or not parsed.path.lstrip("/"):
            raise RuntimeError(
                "Configuration error: NEXUS_DB_URL must specify a valid PostgreSQL host and database name."
            )
        return val

    @property
    def db_backend(self) -> str:
        return "postgresql" if self.database_url is not None else "sqlite"

    @property
    def db_pool_min_size(self) -> int:
        return _parse_bounded_int("NEXUS_DB_POOL_MIN_SIZE", 1, min_value=1, max_value=50)

    @property
    def db_pool_max_size(self) -> int:
        return _parse_bounded_int("NEXUS_DB_POOL_MAX_SIZE", 10, min_value=1, max_value=200)

    @property
    def db_pool_timeout_seconds(self) -> int:
        return _parse_bounded_int("NEXUS_DB_POOL_TIMEOUT_SECONDS", 10, min_value=1, max_value=120)

    @property
    def db_connect_timeout_seconds(self) -> int:
        return _parse_bounded_int("NEXUS_DB_CONNECT_TIMEOUT_SECONDS", 5, min_value=1, max_value=60)

    # --- Stage 10B.2A: Input, Payload & Graph Complexity Limits ---

    @property
    def max_arch_nodes(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_ARCH_NODES", 128, min_value=1, max_value=2000)

    @property
    def max_arch_edges(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_ARCH_EDGES", 1024, min_value=0, max_value=20000)

    @property
    def max_id_length(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_ID_LENGTH", 128, min_value=16, max_value=512)

    @property
    def max_name_length(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_NAME_LENGTH", 160, min_value=16, max_value=512)

    @property
    def max_relationship_length(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_RELATIONSHIP_LENGTH", 96, min_value=16, max_value=256)

    @property
    def max_description_length(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_DESCRIPTION_LENGTH", 1024, min_value=64, max_value=8192)

    @property
    def max_node_permissions(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_NODE_PERMISSIONS", 32, min_value=1, max_value=256)

    @property
    def max_permission_length(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_PERMISSION_LENGTH", 128, min_value=8, max_value=512)

    @property
    def max_metadata_bytes(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_METADATA_BYTES", 4096, min_value=256, max_value=65536)

    @property
    def max_metadata_keys(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_METADATA_KEYS", 32, min_value=1, max_value=256)

    @property
    def max_metadata_depth(self) -> int:
        return _parse_bounded_int("NEXUS_MAX_METADATA_DEPTH", 4, min_value=1, max_value=16)

    @property
    def max_arch_body_bytes(self) -> int:
        return _parse_bounded_int(
            "NEXUS_MAX_ARCH_BODY_BYTES", 524_288, min_value=4096, max_value=10_485_760
        )

    @property
    def max_request_body_bytes(self) -> int:
        return _parse_bounded_int(
            "NEXUS_MAX_REQUEST_BODY_BYTES", 1_048_576, min_value=4096, max_value=10_485_760
        )

    @property
    def graph_path_cutoff(self) -> int:
        return _parse_bounded_int("NEXUS_GRAPH_PATH_CUTOFF", 8, min_value=2, max_value=12)

    @property
    def graph_bridge_cutoff(self) -> int:
        return _parse_bounded_int("NEXUS_GRAPH_BRIDGE_CUTOFF", 4, min_value=2, max_value=8)

    @property
    def graph_max_path_inspections(self) -> int:
        return _parse_bounded_int(
            "NEXUS_GRAPH_MAX_PATH_INSPECTIONS", 5000, min_value=100, max_value=100_000
        )

    @property
    def whatif_max_hops(self) -> int:
        return _parse_bounded_int("NEXUS_WHATIF_MAX_HOPS", 5, min_value=1, max_value=10)

    # --- Stage 10B.2B: Configurable Rate Limiting & Proxy Trust ---

    @property
    def rate_limit_enabled(self) -> bool:
        return _parse_bool_env("NEXUS_RATE_LIMIT_ENABLED", True)

    @property
    def rate_limit_backend(self) -> str:
        val = os.getenv("NEXUS_RATE_LIMIT_BACKEND", "sqlite").strip().lower() or "sqlite"
        if val not in {"sqlite", "redis", "memory"}:
            raise RuntimeError(
                f"Configuration error: NEXUS_RATE_LIMIT_BACKEND must be 'sqlite', 'redis', or 'memory' (got '{val}')."
            )
        return val

    @property
    def redis_url(self) -> str | None:
        val = os.getenv("NEXUS_REDIS_URL", "").strip()
        return val or None

    @property
    def rate_limit_fail_closed(self) -> bool:
        return _parse_bool_env("NEXUS_RATE_LIMIT_FAIL_CLOSED", True)

    @property
    def rate_limit_login_max(self) -> int:
        return _parse_bounded_int("NEXUS_RATE_LIMIT_LOGIN_MAX", 10, min_value=1, max_value=1000)

    @property
    def rate_limit_login_window_seconds(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_LOGIN_WINDOW_SECONDS", 60, min_value=1, max_value=86400
        )

    @property
    def rate_limit_auth_sensitive_max(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_AUTH_SENSITIVE_MAX", 15, min_value=1, max_value=1000
        )

    @property
    def rate_limit_auth_sensitive_window_seconds(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_AUTH_SENSITIVE_WINDOW_SECONDS", 60, min_value=1, max_value=86400
        )

    @property
    def rate_limit_analysis_max(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_ANALYSIS_MAX", 15, min_value=1, max_value=1000
        )

    @property
    def rate_limit_analysis_window_seconds(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_ANALYSIS_WINDOW_SECONDS", 60, min_value=1, max_value=86400
        )

    @property
    def rate_limit_mutation_max(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_MUTATION_MAX", 30, min_value=1, max_value=5000
        )

    @property
    def rate_limit_mutation_window_seconds(self) -> int:
        return _parse_bounded_int(
            "NEXUS_RATE_LIMIT_MUTATION_WINDOW_SECONDS", 60, min_value=1, max_value=86400
        )

    @property
    def trusted_proxy_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        raw = os.getenv("NEXUS_TRUSTED_PROXIES", "").strip()
        if not raw:
            return ()
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in raw.split(","):
            item = entry.strip()
            if not item:
                continue
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError as exc:
                raise RuntimeError(
                    f"Configuration error: invalid NEXUS_TRUSTED_PROXIES entry '{item}'."
                ) from exc
        return tuple(nets)

    def validate_runtime_config(self) -> None:
        """Eagerly validate auth secret, complexity bounds, and rate-limit safety at startup."""
        self.get_auth_secret()
        _ = (
            self.environment,
            self.benchmark_results_path,
            self.access_token_ttl_minutes,
            self.demo_enabled,
            self.demo_token_ttl_minutes,
            self.allow_public_metrics_in_demo,
            self.max_arch_nodes,
            self.max_arch_edges,
            self.max_id_length,
            self.max_name_length,
            self.max_relationship_length,
            self.max_description_length,
            self.max_node_permissions,
            self.max_permission_length,
            self.max_metadata_bytes,
            self.max_metadata_keys,
            self.max_metadata_depth,
            self.max_arch_body_bytes,
            self.max_request_body_bytes,
            self.graph_path_cutoff,
            self.graph_bridge_cutoff,
            self.graph_max_path_inspections,
            self.whatif_max_hops,
            self.rate_limit_login_max,
            self.rate_limit_login_window_seconds,
            self.rate_limit_auth_sensitive_max,
            self.rate_limit_auth_sensitive_window_seconds,
            self.rate_limit_analysis_max,
            self.rate_limit_analysis_window_seconds,
            self.rate_limit_mutation_max,
            self.rate_limit_mutation_window_seconds,
            self.trusted_proxy_networks,
            self.cors_origins,
            self.cors_allow_methods,
            self.cors_allow_headers,
            self.cors_expose_headers,
            self.enable_api_docs,
            self.request_id_header,
            self.log_level,
            self.log_format,
        )

        # Enforce non-bypassable production & backend compatibility invariants
        self.get_auth_verification_keyring()
        db_target = self.database_path
        active_db_backend = self.db_backend
        if active_db_backend == "postgresql":
            if self.db_pool_max_size < self.db_pool_min_size:
                raise RuntimeError(
                    "Configuration error: NEXUS_DB_POOL_MAX_SIZE must be >= NEXUS_DB_POOL_MIN_SIZE."
                )
            _ = (
                self.db_pool_timeout_seconds,
                self.db_connect_timeout_seconds,
            )
            try:
                import psycopg as _psycopg_pkg  # noqa: F401
                import psycopg_pool as _psycopg_pool_pkg  # noqa: F401
            except ImportError as exc:
                raise RuntimeError(
                    "Configuration error: NEXUS_DB_URL requires 'psycopg' and 'psycopg_pool' packages."
                ) from exc
            if self.rate_limit_backend == "sqlite":
                raise RuntimeError(
                    "Configuration error: NEXUS_RATE_LIMIT_BACKEND='sqlite' cannot be used with "
                    "PostgreSQL; set NEXUS_RATE_LIMIT_BACKEND='redis' and NEXUS_REDIS_URL."
                )
            if not self.is_development and self.rate_limit_backend != "redis":
                raise RuntimeError(
                    "Configuration error: PostgreSQL deployments require NEXUS_RATE_LIMIT_BACKEND='redis' "
                    "when NEXUS_ENV != 'development'."
                )
        if self.bootstrap_admin_password is not None and len(self.bootstrap_admin_password) < 10:
            raise RuntimeError(
                "Configuration error: NEXUS_BOOTSTRAP_ADMIN_PASSWORD must be at least 10 characters."
            )
        if bool(self.bootstrap_admin_email) ^ bool(self.bootstrap_admin_password):
            raise RuntimeError(
                "Configuration error: NEXUS_BOOTSTRAP_ADMIN_EMAIL and NEXUS_BOOTSTRAP_ADMIN_PASSWORD "
                "must both be set together."
            )

        if not self.is_development:
            if str(db_target) == ":memory:":
                raise RuntimeError(
                    "NEXUS_DB_PATH=':memory:' is forbidden when NEXUS_ENV != 'development'."
                )
            if not self.rate_limit_enabled:
                raise RuntimeError(
                    "NEXUS_RATE_LIMIT_ENABLED cannot be false when NEXUS_ENV != 'development'."
                )
            if self.rate_limit_backend == "memory":
                raise RuntimeError(
                    "NEXUS_RATE_LIMIT_BACKEND='memory' is only permitted when NEXUS_ENV == 'development'; "
                    "use 'sqlite' or 'redis' for shared multi-worker enforcement."
                )
            if not self.rate_limit_fail_closed:
                raise RuntimeError(
                    "NEXUS_RATE_LIMIT_FAIL_CLOSED cannot be false when NEXUS_ENV != 'development'."
                )

        if self.rate_limit_backend == "redis":
            if not self.redis_url:
                raise RuntimeError(
                    "NEXUS_REDIS_URL must be configured when NEXUS_RATE_LIMIT_BACKEND='redis'."
                )
            parsed_redis = urlparse(self.redis_url)
            if parsed_redis.scheme not in {"redis", "rediss", "unix"}:
                raise RuntimeError(
                    "Configuration error: NEXUS_REDIS_URL must use redis://, rediss://, or unix:// scheme."
                )
            if parsed_redis.scheme in {"redis", "rediss"} and not parsed_redis.netloc:
                raise RuntimeError(
                    "Configuration error: NEXUS_REDIS_URL must specify a valid host."
                )
            if parsed_redis.scheme == "unix" and not parsed_redis.path:
                raise RuntimeError(
                    "Configuration error: NEXUS_REDIS_URL unix socket URL must specify a socket path."
                )
            try:
                import redis as _redis_pkg  # noqa: F401
            except ImportError as exc:
                raise RuntimeError(
                    "Configuration error: NEXUS_RATE_LIMIT_BACKEND='redis' requires the 'redis' Python package."
                ) from exc


settings = Settings()
