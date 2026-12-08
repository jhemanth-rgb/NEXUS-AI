"""Read-only Research Benchmark Service serving verified Stage 9C/9D artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Final

from app.core.config import (
    DEFAULT_BENCHMARK_RESULTS_PATH,
    PROJECT_ROOT,
    settings,
)

BENCHMARK_RESULTS_PATH: Final[Path] = DEFAULT_BENCHMARK_RESULTS_PATH
CANONICAL_RESULTS_SHA256: Final[str] = (
    "31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0"
)


class BenchmarkArtifactNotFoundError(FileNotFoundError):
    """Raised when the read-only benchmark/results.json artifact cannot be located."""

    def __init__(self, checked_paths: list[Path], configured_path: Path | None) -> None:
        self.checked_paths = checked_paths
        self.configured_path = configured_path
        searched = ", ".join(str(p) for p in checked_paths)
        if configured_path is not None:
            message = (
                f"Configured benchmark artifact was not found at '{configured_path}' "
                f"(checked: {searched}). Verify NEXUS_BENCHMARK_RESULTS_PATH points to a readable results.json file."
            )
        else:
            message = (
                f"Benchmark artifact results.json was not found (checked: {searched}). "
                "Set NEXUS_BENCHMARK_RESULTS_PATH or mount benchmark/results.json read-only."
            )
        super().__init__(message)


class BenchmarkArtifactInvalidError(RuntimeError):
    """Raised when the located benchmark artifact cannot be parsed as a valid JSON object."""


def _dedupe_paths(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    ordered: list[Path] = []
    for candidate in paths:
        key = str(candidate)
        if key not in seen:
            seen.add(key)
            ordered.append(candidate)
    return ordered


def resolve_benchmark_results_path(
    explicit_path: str | Path | None = None,
) -> tuple[Path, list[Path]]:
    """Resolve benchmark/results.json using explicit NEXUS_BENCHMARK_RESULTS_PATH or safe fallbacks."""
    configured: Path | None = (
        Path(explicit_path) if explicit_path is not None else settings.benchmark_results_path
    )

    if configured is not None:
        expanded = configured.expanduser()
        candidates = (
            [expanded]
            if expanded.is_absolute()
            else _dedupe_paths([expanded, PROJECT_ROOT / expanded])
        )
    else:
        cwd = Path.cwd()
        candidates = _dedupe_paths(
            [
                DEFAULT_BENCHMARK_RESULTS_PATH,
                cwd / "benchmark" / "results.json",
                cwd.parent / "benchmark" / "results.json",
                Path("/app/benchmark/results.json"),
                Path("/data/benchmark/results.json"),
            ]
        )

    for candidate in candidates:
        if candidate.is_file():
            return candidate, candidates

    raise BenchmarkArtifactNotFoundError(candidates, configured)

EXPERIMENT_REGISTRY: Final[list[dict[str, Any]]] = [
    {
        "id": "E1",
        "code": "E1",
        "hypothesis_id": "H1",
        "title": "ShadowLeak Classification Accuracy & False-Positive Adjudication",
        "hypothesis": "Expanding synthetic evaluation beyond clear extremes to >=20 fixtures preserves high recall (>=0.90) on direct and bridge hazards while surfacing measurable false-positive sensitivity on borderline partial-control cases.",
        "verdict": "Partially supported",
        "outcome_status": "PARTIAL",
        "fixture_count": 25,
        "methodology": "Evaluates 22 binary-labelled fixtures (13 hazardous, 9 safe) plus 3 explicitly isolated ambiguous boundary cases across 10 topology classes using unmodified shadowleak_engine.py, separating architecture-level metrics from strict finding-level, deduplicated unique-exposure, and conservative raw-alert views.",
        "supporting_docs": [
            "docs/EVALUATION_AND_BENCHMARKS.md#4-experiment-e1--shadowleak-classification--false-positive-adjudication",
            "research/RESEARCH_METHODOLOGY.md#3-shadowleak-research-methodology-shadowleak_enginepy",
        ],
        "reproduce_command": "backend/.venv/bin/python benchmark/run_benchmarks.py --experiments E1 --no-write --quiet",
    },
    {
        "id": "E2",
        "code": "E2",
        "hypothesis_id": "H2",
        "title": "Metadata Sensitivity, Boundary Mutations & Monotonicity Analysis",
        "hypothesis": "Single-variable increases in trust crossings or removals of egress allowlists/DLP produce monotonic non-decreasing exposure and non-increasing baseline resilience, while quarantine reduces exposure.",
        "verdict": "Not supported (universal property falsified: 8/16 monotonic, 8 counterexamples)",
        "outcome_status": "COUNTEREXAMPLES",
        "fixture_count": 16,
        "methodology": "Applies 16 controlled single-variable mutations spanning trust boundaries, trust levels, allowlist metadata/permissions, egress DLP, encryption at rest, and node quarantine across egress_pipeline and internal_pipeline.",
        "supporting_docs": [
            "docs/EVALUATION_AND_BENCHMARKS.md#5-experiment-e2--metadata-sensitivity--counterexamples",
            "research/RESEARCH_METHODOLOGY.md#6-research-questions--testable-hypotheses",
        ],
        "reproduce_command": "backend/.venv/bin/python benchmark/run_benchmarks.py --experiments E2 --no-write --quiet",
    },
    {
        "id": "E3",
        "code": "E3",
        "hypothesis_id": "H3",
        "title": "WhatIf Non-Additive Convergence, Quarantine Containment & Baseline Isolation",
        "hypothesis": "Converging diamond DAGs bound sink impact at the strongest single branch (<=92.0), repeated runs show 0.0 variance, clearing restores baseline metrics with 0.0 error, and target quarantine zeroes deltas.",
        "verdict": "Supported (within synthetic testbed bounds)",
        "outcome_status": "PASSED",
        "fixture_count": 7,
        "methodology": "Executes 13 scenario runs across 4 synthetic topologies (including diamond_dag, deep_chain_6hop, db_only) plus 3 seeded workspaces, alongside 5 consecutive repeatability checks and clear_whatif_simulation baseline recovery verification.",
        "supporting_docs": [
            "docs/EVALUATION_AND_BENCHMARKS.md#6-experiment-e3--whatif-simulation-convergence-quarantine--isolation",
            "research/RESEARCH_METHODOLOGY.md#4-whatif-counterfactual-research-methodology-whatif_enginepy",
        ],
        "reproduce_command": "backend/.venv/bin/python benchmark/run_benchmarks.py --experiments E3 --no-write --quiet",
    },
    {
        "id": "E4",
        "code": "E4",
        "hypothesis_id": "H4",
        "title": "Defense Layer Stress, Hop-Level Attenuation & Mitigation Ranking Stability",
        "hypothesis": "Declared sandboxes and scoped permissions attenuate cascade propagation by >=10.0 pp exploratory threshold per guarded hop with 100% deterministic mitigation rankings.",
        "verdict": "Partially supported (3/4 comparisons >=10.0 pp; scoped policy alone = 9.0 pp; 100% ranking stability)",
        "outcome_status": "PARTIAL",
        "fixture_count": 2,
        "methodology": "Evaluates 4 parallel branches on e4-hop-attenuation-bench (unguarded, sandbox, policy, sandbox+policy) plus multi-layer defense stresses and 5 repeated runs across 2 workspaces.",
        "supporting_docs": [
            "docs/EVALUATION_AND_BENCHMARKS.md#7-experiment-e4--defense-stress-hop-attenuation--mitigation-ranking",
            "research/RESEARCH_METHODOLOGY.md#4-whatif-counterfactual-research-methodology-whatif_enginepy",
        ],
        "reproduce_command": "backend/.venv/bin/python benchmark/run_benchmarks.py --experiments E4 --no-write --quiet",
    },
    {
        "id": "E5",
        "code": "E5",
        "hypothesis_id": "H5",
        "title": "Per-Stage & Total Pipeline Latency Scaling",
        "hypothesis": "Per-workspace analysis and simulation execution stays sub-second from 8 to 64 nodes under sparse and bounded denser topologies.",
        "verdict": "Supported (max 151.78 ms at 64 denser nodes, bounded by path/hop caps)",
        "outcome_status": "PASSED",
        "fixture_count": 10,
        "methodology": "Times 1 warmup + 10 measured iterations across sparse (8..108 edges) and denser (11..231 edges, forward lookahead <=3) graphs for graph_analysis, shadowleak_analysis, defense_evaluation, whatif_simulation, and summed total_pipeline.",
        "supporting_docs": [
            "docs/EVALUATION_AND_BENCHMARKS.md#8-experiment-e5--per-stage--total-pipeline-latency-scaling",
            "research/LIMITATIONS_AND_FUTURE_WORK.md#13-graph-traversal-cutoffs--scoring-approximations",
        ],
        "reproduce_command": "backend/.venv/bin/python benchmark/run_benchmarks.py --experiments E5 --warmup 1 --iterations 10 --no-write --quiet",
    },
]

RESEARCH_FINDINGS_METADATA: Final[dict[str, Any]] = {
    "conclusions": [
        {
            "id": "C1",
            "title": "Architecture-Level Hazard Separation Achieved; Raw Alert Noise Requires Deduplication",
            "detail": "ShadowLeak achieved 1.0000 architecture-level Precision/Recall (TP=13, FP=0, TN=9, FN=0) across 22 binary fixtures and 0.9412 deduplicated unique-exposure precision, but raw out-of-the-box finding precision was 0.4118 strict (0.5000 conservative) due to 15 trailing-suffix and cyclic-unrolling duplicate alerts plus 1 genuine internal-edge false positive (fx-e1-22).",
            "source_doc": "docs/EVALUATION_AND_BENCHMARKS.md",
        },
        {
            "id": "C2",
            "title": "Single-Variable Monotonicity Does Not Hold Universally (8/16 Counterexamples)",
            "detail": "Caps (internal <=36.0), clamps (trust_drop <=14.0), shared token branches (allowlist/egress_dlp), ignored metadata booleans, undeclared-crossing resolution, and top-8 exposure mean shifts produce non-monotonic plateaus or sign reversals across 8 of 16 controlled perturbations.",
            "source_doc": "docs/EVALUATION_AND_BENCHMARKS.md",
        },
        {
            "id": "C3",
            "title": "Deterministic WhatIf Convergence & Isolation Verified",
            "detail": "Non-additive max-path updates keep diamond sinks bounded (76.4 <= 92.0), repeated runs yield 0.0 variance, quarantined targets yield 0.0 deltas, and clear_whatif_simulation restores baseline resilience with 0.0 error and 0 residual simulated incidents.",
            "source_doc": "docs/EVALUATION_AND_BENCHMARKS.md",
        },
        {
            "id": "C4",
            "title": "Sub-Second Scaling Depends on Algorithmic Cutoffs",
            "detail": "All 10 test topologies (8 to 64 nodes) completed full 4-stage execution in <=151.78 ms, bounded explicitly by cutoff=8 (max 50 paths), read-exfil bridge cutoff=4 (max 24 bridges), and WhatIf max_hops=5.",
            "source_doc": "docs/EVALUATION_AND_BENCHMARKS.md",
        },
    ],
    "limitations": [
        {
            "id": "L1",
            "title": "Structural Specification Analysis Only (No Live Runtime Interception)",
            "detail": "NEXUS-AI inspects validated ArchitectureSchema JSON declarations. It does not inspect live LLM prompts, tool payloads, or HTTP webhooks, and structural scores do not prove runtime breach probability.",
            "source_doc": "research/LIMITATIONS_AND_FUTURE_WORK.md",
        },
        {
            "id": "L2",
            "title": "Synthetic Repository Fixtures & Keyword Token Coupling",
            "detail": "Benchmarks use authored synthetic and reference sample topologies rather than external incident postmortems; defense scoring relies on canonical permission substrings (e.g., tokenized, allowlist, egress_dlp) rather than arbitrary enterprise IAM policies.",
            "source_doc": "research/LIMITATIONS_AND_FUTURE_WORK.md",
        },
        {
            "id": "L3",
            "title": "Path & Hop Cutoffs (50-Path / 24-Bridge / 5-Hop Saturation)",
            "detail": "E5 shows sensitive_data_flow_paths hitting its 50-path return cap at >=28 sparse / >=16 denser nodes and read_exfil_bridges hitting its 24-bridge cap on >=16 denser nodes; chains >8 hops or cascades >5 hops are excluded.",
            "source_doc": "docs/EVALUATION_AND_BENCHMARKS.md",
        },
        {
            "id": "L4",
            "title": "Clamped Attenuation Edge Case (9.0 pp < 10.0 pp Threshold)",
            "detail": "In E4, scoped policy token (-0.12) subtracted from pre-clamp 0.95 yields 83.0 against an upper-clamped unguarded baseline (92.0), producing 9.0 pp attenuation rather than 10.0+ pp.",
            "source_doc": "docs/EVALUATION_AND_BENCHMARKS.md",
        },
    ],
    "future_work": [
        "Automated topology discovery from Kubernetes/Terraform/LangGraph manifests and policy normalization beyond literal token matching.",
        "Hybrid correlation mapping live OpenTelemetry / AI-gateway DLP logs onto declared graph edges to detect topology drift.",
        "External benchmark calibration against agentic red-team suites (e.g., InjecAgent / ToolEmu traces) and empirical incident taxonomies.",
        "Raw ShadowLeak trailing-suffix and cyclic-unrolling alert deduplication to bring out-of-the-box finding precision near deduplicated 0.9412.",
    ],
    "supporting_documents": [
        {
            "path": "research/RESEARCH_METHODOLOGY.md",
            "title": "Formal System Model, ShadowLeak/WhatIf Methodology, Literature & Hypotheses",
        },
        {
            "path": "research/LIMITATIONS_AND_FUTURE_WORK.md",
            "title": "Technical & Scientific Boundaries + Future Research Extensions",
        },
        {
            "path": "docs/EVALUATION_AND_BENCHMARKS.md",
            "title": "Complete Stage 9C/9D Empirical Evaluation Report (E1-E5)",
        },
        {
            "path": "benchmark/fixtures.py",
            "title": "Deterministic Benchmark Topology & Mutation Fixtures",
        },
        {
            "path": "benchmark/run_benchmarks.py",
            "title": "Isolated Temporary-SQLite Reproducible Evaluation Runner",
        },
    ],
    "reproduction_commands": [
        {
            "id": "verify-ci-gate",
            "label": "Verify Canonical Checksum & E1-E4 Parity (Read-Only)",
            "command": "backend/.venv/bin/python scripts/verify_ci_benchmarks.py",
        },
        {
            "id": "dry-run-e1-e4",
            "label": "Dry-Run Deterministic Experiments (No File Writes)",
            "command": "backend/.venv/bin/python benchmark/run_benchmarks.py --no-write --quiet",
        },
        {
            "id": "verify-sha256",
            "label": "Verify Locked benchmark/results.json SHA-256 Checksum",
            "command": "shasum -a 256 benchmark/results.json",
        },
        {
            "id": "full-regen-all",
            "label": "Run Full E1-E5 Benchmark Suite (Warmup=1, Iterations=10, Dry-Run)",
            "command": "backend/.venv/bin/python benchmark/run_benchmarks.py --experiments E1,E2,E3,E4,E5 --warmup 1 --iterations 10 --no-write",
        },
        {
            "id": "backend-tests",
            "label": "Run Full Backend Regression & Benchmark Parity Test Suite",
            "command": "backend/.venv/bin/pytest backend/tests -v",
        },
    ],
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_verified_research_benchmarks() -> dict[str, Any]:
    """Load benchmark/results.json strictly read-only with live SHA-256 verification."""
    resolved_path, _ = resolve_benchmark_results_path()

    actual_sha = _sha256_file(resolved_path)
    try:
        raw = json.loads(resolved_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkArtifactInvalidError(
            f"Benchmark artifact at '{resolved_path}' could not be parsed as valid UTF-8 JSON."
        ) from exc
    if not isinstance(raw, dict):
        raise BenchmarkArtifactInvalidError(
            f"Benchmark artifact at '{resolved_path}' must contain a JSON object root."
        )
    experiments = raw.get("experiments", {})

    # Trim per-vector ExplainableFinding repeats in E1 fixture rows so response remains compact
    e1_raw = experiments.get("E1", {})
    e1_trimmed = {
        **e1_raw,
        "binary_fixture_results": [
            {k: v for k, v in item.items() if k != "vectors"}
            for item in e1_raw.get("binary_fixture_results", [])
        ],
        "ambiguous_boundary_cases": [
            {k: v for k, v in item.items() if k != "vectors"}
            for item in e1_raw.get("ambiguous_boundary_cases", [])
        ],
    }

    return {
        "provenance": "BENCHMARK",
        "artifact_path": str(resolved_path),
        "schema_version": raw.get("schema_version"),
        "executed_at_utc": raw.get("executed_at_utc"),
        "results_sha256": actual_sha,
        "expected_sha256": CANONICAL_RESULTS_SHA256,
        "checksum_verified": actual_sha == CANONICAL_RESULTS_SHA256,
        "configuration": raw.get("configuration", {}),
        "environment": raw.get("environment", {}),
        "summary": raw.get("summary", {}),
        "experiments": {
            "E1": e1_trimmed,
            "E2": experiments.get("E2", {}),
            "E3": experiments.get("E3", {}),
            "E4": experiments.get("E4", {}),
            "E5": experiments.get("E5", {}),
        },
        "experiment_registry": EXPERIMENT_REGISTRY,
        "research_findings": RESEARCH_FINDINGS_METADATA,
    }
