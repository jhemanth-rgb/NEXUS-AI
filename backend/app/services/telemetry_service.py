"""Telemetry Service: SQLite event recording and time-range attack pressure aggregation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.db.database import DbConnection
from app.db.repositories import TelemetryRepository
from app.models.command_center import (
    AttackPressurePoint,
    AttackPressureResponse,
    AttackPressureTotals,
    TimeRangeType,
)
from app.services.topology_utils import require_workspace

VALID_CATEGORIES = frozenset(
    {"prompt_injection", "tool_hijack", "shadow_exfil", "memory_poisoning"}
)

CATEGORY_TO_DEFENSE_LAYER: dict[str, str] = {
    "prompt_injection": "input-filtering",
    "tool_hijack": "tool-permissions",
    "memory_poisoning": "memory-isolation",
    "shadow_exfil": "output-inspection",
}


def record_telemetry_event(
    conn: DbConnection,
    workspace_id: str,
    category: str,
    blocked: bool,
    containment_ms: float = 0.0,
    source_node_id: str | None = None,
    target_node_id: str | None = None,
    timestamp: str | None = None,
) -> int:
    """Persist a single adversarial telemetry event for the workspace."""
    workspace = require_workspace(conn, workspace_id)
    if category not in VALID_CATEGORIES:
        raise ValueError(
            f"Unsupported telemetry category '{category}'. Expected one of {sorted(VALID_CATEGORIES)}."
        )

    valid_node_ids = {node.id for node in workspace.architecture.nodes}
    if source_node_id is not None and source_node_id not in valid_node_ids:
        raise ValueError(
            f"Source node '{source_node_id}' does not exist in workspace '{workspace_id}'."
        )
    if target_node_id is not None and target_node_id not in valid_node_ids:
        raise ValueError(
            f"Target node '{target_node_id}' does not exist in workspace '{workspace_id}'."
        )

    if timestamp is not None:
        try:
            normalized_ts: str | None = _parse_iso(timestamp).isoformat()
        except ValueError as exc:
            raise ValueError(
                "Invalid ISO-8601 telemetry timestamp; expected valid datetime string."
            ) from exc
    else:
        normalized_ts = None

    layer_id = CATEGORY_TO_DEFENSE_LAYER[category]
    return TelemetryRepository.record_event(
        conn=conn,
        workspace_id=workspace_id,
        category=category,
        blocked=blocked,
        containment_ms=containment_ms,
        source_node_id=source_node_id,
        target_node_id=target_node_id,
        defense_layer_id=layer_id,
        timestamp=normalized_ts,
    )


def _build_buckets(
    now: datetime, time_range: TimeRangeType
) -> tuple[datetime, list[tuple[str, datetime, datetime]]]:
    if time_range == "1H":
        bucket_span = timedelta(minutes=10)
        count = 6
        fmt = "%H:%M"
    elif time_range == "24H":
        bucket_span = timedelta(hours=4)
        count = 6
        fmt = "%H:%M"
    elif time_range == "7D":
        bucket_span = timedelta(days=1)
        count = 7
        fmt = "%a"
    else:  # 30D
        bucket_span = timedelta(days=7)
        count = 4
        fmt = "W%W"

    window_start = now - (bucket_span * count)
    buckets: list[tuple[str, datetime, datetime]] = []
    for idx in range(count):
        start = window_start + (bucket_span * idx)
        end = start + bucket_span
        label = f"W{idx + 1}" if time_range == "30D" else end.strftime(fmt)
        buckets.append((label, start, end))
    return window_start, buckets


def _parse_iso(ts: str) -> datetime:
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def get_attack_pressure(
    conn: DbConnection,
    workspace_id: str,
    time_range: TimeRangeType = "24H",
    reference_now: datetime | None = None,
) -> AttackPressureResponse:
    """Aggregate real SQLite telemetry_events into time-range attack pressure buckets."""
    require_workspace(conn, workspace_id)
    now = reference_now.astimezone(UTC) if reference_now else datetime.now(UTC)
    window_start, buckets = _build_buckets(now, time_range)

    counts: list[dict[str, int]] = [
        {
            "prompt_injection": 0,
            "tool_hijack": 0,
            "shadow_exfil": 0,
            "memory_poisoning": 0,
        }
        for _ in buckets
    ]

    total_events = 0
    total_blocked = 0
    containment_values: list[float] = []

    for row in TelemetryRepository.list_events(conn, workspace_id):
        ev_time = _parse_iso(str(row["timestamp"]))
        if ev_time < window_start or ev_time > now:
            continue

        total_events += 1
        if int(row["blocked"]) == 1:
            total_blocked += 1
            containment_values.append(float(row["containment_ms"]))

        cat = str(row["category"])
        if cat not in VALID_CATEGORIES:
            continue

        for b_idx, (_, b_start, b_end) in enumerate(buckets):
            if b_start <= ev_time <= b_end:
                counts[b_idx][cat] += 1
                break

    points = [
        AttackPressurePoint(
            time=label,
            prompt_injection=counts[idx]["prompt_injection"],
            tool_hijack=counts[idx]["tool_hijack"],
            shadow_exfil=counts[idx]["shadow_exfil"],
            memory_poisoning=counts[idx]["memory_poisoning"],
        )
        for idx, (label, _, _) in enumerate(buckets)
    ]

    block_rate = (
        round((total_blocked / total_events) * 100.0, 1) if total_events > 0 else 0.0
    )
    mean_ms = (
        round(sum(containment_values) / len(containment_values), 1)
        if containment_values
        else 0.0
    )

    return AttackPressureResponse(
        workspace_id=workspace_id,
        time_range=time_range,
        points=points,
        totals=AttackPressureTotals(
            total_events=total_events,
            total_blocked=total_blocked,
            block_rate_percent=block_rate,
            mean_containment_ms=mean_ms,
        ),
        provenance="COMPUTED",
    )
