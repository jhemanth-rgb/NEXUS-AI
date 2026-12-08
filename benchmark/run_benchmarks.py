"""Reproducible Stage 9C Benchmark Harness & Experiment Runner (E1–E5).

Executes the actual NEXUS-AI backend services against deterministic synthetic
and reference topologies using isolated temporary SQLite databases. Never modifies
backend/data/nexus.db or sample_systems/*.json.

Usage:
    backend/.venv/bin/python benchmark/run_benchmarks.py
    backend/.venv/bin/python benchmark/run_benchmarks.py --output benchmark/results.json --iterations 10
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import networkx as nx
import pydantic

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
BENCHMARK_DIR = Path(__file__).resolve().parent

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.core.config import WORKSPACE_SEED_CATALOG  # noqa: E402
from app.db.database import connection_scope  # noqa: E402
from app.db.repositories import (  # noqa: E402
    QuarantineRepository,
    WhatIfRepository,
    WorkspaceRepository,
)
from app.db.seed import initialize_and_seed_database  # noqa: E402
from app.models.architecture import ArchitectureSchema  # noqa: E402
from app.services.defense_service import evaluate_defense_layers  # noqa: E402
from app.services.graph_engine import analyze_architecture, identify_read_exfil_bridges  # noqa: E402
from app.services.resilience_engine import compute_resilience  # noqa: E402
from app.services.shadowleak_engine import evaluate_shadowleak  # noqa: E402
from app.services.topology_utils import apply_quarantine_isolation  # noqa: E402
from app.services.whatif_engine import (  # noqa: E402
    clear_whatif_simulation,
    get_active_whatif_simulation,
    get_available_scenarios,
    run_whatif_simulation,
)
from benchmark.fixtures import (  # noqa: E402
    BenchmarkFixture,
    build_e1_fixtures,
    build_e2_base_architectures,
    build_e3_topologies,
    build_e4_attenuation_architecture,
    build_e5_scaling_architecture,
)

EXPLORATORY_ATTENUATION_THRESHOLD_PP = 10.0

# Explicit manual adjudication of the 20 strict finding-level unmatched flagged paths
# produced by ShadowLeak on Stage 9C binary fixtures. Never auto-reclassifies FPs as valid.
E1_FINDING_FP_ADJUDICATION_SPECS: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {
    ("fx-e1-01-haz-direct-secret", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct 2-node egress edge ['ag', 'ext'] duplicates the trailing suffix of expected flagged path ['orch', 'ag', 'ext'] without adding distinct exposed components.",
        "source_code_behavior": "graph_engine.identify_sensitive_data_flow_paths (lines 260-264) appends every direct edge in SENSITIVE_CLASSIFICATIONS as a 2-node path; shadowleak_engine._suppress_redundant_prefixes (lines 257-283) suppresses internal prefix paths but does not deduplicate external trailing suffixes.",
    },
    ("fx-e1-02-haz-direct-pii-unencrypted", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct 2-node egress edge ['ag', 'ext'] duplicates the trailing suffix of expected flagged path ['api', 'ag', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 direct-edge fallback emits ['ag', 'ext'] alongside ['api', 'ag', 'ext']; _suppress_redundant_prefixes (shadowleak_engine.py:270) leaves reaches_external=True suffix paths unpruned.",
    },
    ("fx-e1-03-haz-llm-confidential-webhook", ("llm", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct 2-node egress edge ['llm', 'ext'] duplicates the trailing suffix of expected flagged path ['orch', 'llm', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 injects 2-node sensitive edge ['llm', 'ext']; shadowleak_engine.py:270 skips prefix suppression whenever reaches_external is True.",
    },
    ("fx-e1-04-haz-bridge-pii-db", ("ag", "db")): {
        "category_code": 4,
        "category": "ambiguous_finding",
        "reason": "Internal agent->database read edge without external egress is scored 42.0 (FLAGGED) purely from PII base risk (32.0) + boundary_penalty (10.0) on an upward medium->privileged link, with 0 unprotected_hops reported; meanwhile the DB lacks encryption_at_rest and storage scoping tokens, making standalone HIGH severity on an internal read link debatable.",
        "source_code_behavior": "shadowleak_engine._evaluate_localized_controls (lines 148-156) checks sink storage tokens for credit when reaches_external=False but logs 0 unprotected_hops when DB is the sink (unlike origin checks at lines 97-110), while shadowleak_engine.py:380 adds boundary_penalty=10.0 whenever trust_drop==0 and reaches 42.0 (>= 42.0 FLAGGED cutoff at line 209).",
    },
    ("fx-e1-04-haz-bridge-pii-db", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct outbound edge ['ag', 'ext'] duplicates the trailing suffix of the expected read-then-exfiltrate bridge ['db', 'ag', 'ext'].",
        "source_code_behavior": "shadowleak_engine.py:304-356 ingests both bridge ['db', 'ag', 'ext'] and directed direct-edge ['ag', 'ext'] (graph_engine.py:260-264) because suffix overlap across bridge and directed_flow is not suppressed.",
    },
    ("fx-e1-05-haz-bridge-vec-external-ingestion", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct outbound edge ['ag', 'ext'] duplicates the trailing suffix of the expected vector bridge ['vec', 'ag', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 emits ['ag', 'ext'] independently of bridge ['vec', 'ag', 'ext']; _suppress_redundant_prefixes does not collapse trailing egress subpaths.",
    },
    ("fx-e1-06-haz-bridge-multi-hop-memory", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct outbound edge ['ag', 'ext'] duplicates the trailing 2-node suffix of expected multi-hop bridge ['mem', 'llm', 'ag', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 direct sensitive-edge loop emits ['ag', 'ext'] alongside longer bridge and directed paths without suffix deduplication.",
    },
    ("fx-e1-06-haz-bridge-multi-hop-memory", ("llm", "ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Directed path ['llm', 'ag', 'ext'] is an exact contiguous suffix of expected bridge ['mem', 'llm', 'ag', 'ext'], arising because 'llm' has in_degree == 0 (LLM initiates the read edge to 'mem').",
        "source_code_behavior": "graph_engine.identify_sensitive_data_flow_paths (line 196) treats llm (in_degree==0) as an entry source reaching ext, duplicating hops 2-4 of the Pattern-1 bridge constructed at graph_engine.py:304-344.",
    },
    ("fx-e1-06-haz-bridge-multi-hop-memory", ("llm", "mem")): {
        "category_code": 4,
        "category": "ambiguous_finding",
        "reason": "Internal llm->memory read edge without external egress hits exactly 42.0 (FLAGGED) from PII base (32.0) + boundary_penalty (10.0) with 0 unprotected_hops; mem genuinely lacks encryption_at_rest and isolation controls, so reviewers could debate whether this internal storage read merits a separate FLAGGED alert alongside bridge ['mem', 'llm', 'ag', 'ext'].",
        "source_code_behavior": "shadowleak_engine.py:148-156 grants no storage penalties in unprotected_hops when memory is sink; line 380 adds boundary_penalty=10.0 on high->privileged crossing (trust_drop==0), reaching exactly the 42.0 FLAGGED threshold (line 209).",
    },
    ("fx-e1-07-haz-untrusted-egress-flag", ("ag", "api-out")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct 2-node egress edge ['ag', 'api-out'] duplicates the trailing suffix of expected flagged path ['orch', 'ag', 'api-out'].",
        "source_code_behavior": "graph_engine.py:260-264 injects 2-node edge ['ag', 'api-out']; _suppress_redundant_prefixes does not deduplicate suffix overlaps.",
    },
    ("fx-e1-08-haz-low-trust-tool-sink", ("db", "orch", "sink")): {
        "category_code": 3,
        "category": "valid_additional_structural_finding",
        "reason": "Valid additional read-then-exfiltrate bridge: 'orch' holds direct PII access to 'db' (contains_pii=True) AND unguarded outbound PII flow to untrusted API 'sink' (no allowlist/DLP), representing a true structural bridge omitted from the original label [('orch', 'sink')].",
        "source_code_behavior": "graph_engine.identify_read_exfil_bridges (lines 304-356) detects orch->db (pii) paired with orch->sink (untrusted egress) and builds logical bridge ['db', 'orch', 'sink'] (scored 69.5% CRITICAL because sink lacks egress DLP/allowlist).",
    },
    ("fx-e1-17-haz-bridge-encrypted-db-raw-webhook", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct outbound edge ['ag', 'ext'] duplicates the trailing suffix of expected read-then-exfiltrate bridge ['db', 'ag', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 appends 2-node edge ['ag', 'ext'] in addition to Pattern-1 bridge ['db', 'ag', 'ext'].",
    },
    ("fx-e1-18-haz-undeclared-trust-crossing-egress", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct outbound edge ['ag', 'ext'] duplicates the trailing suffix of expected flagged path ['orch', 'ag', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 emits 2-node edge ['ag', 'ext']; _suppress_redundant_prefixes skips paths with reaches_external=True.",
    },
    ("fx-e1-22-haz-cyclic-feedback-to-egress", ("ag", "llm")): {
        "category_code": 1,
        "category": "genuine_false_positive",
        "reason": "False positive: ['ag', 'llm'] is an internal upward compute link (agent[medium] -> llm[high]) within an internal reasoning cycle with reaches_external=False and 0 unprotected_hops, yet is promoted to HIGH/FLAGGED (42.0%) solely by an upward boundary crossing bonus.",
        "source_code_behavior": "graph_engine.py:260-264 emits direct cycle edge ['ag', 'llm']; _evaluate_localized_controls skips origin/sink checks (neither storage nor external, unprotected_hops=0), and shadowleak_engine.py:380 adds boundary_penalty=10.0 on medium->high crossing (trust_drop==0), hitting raw_score=42.0 (>= 42.0 FLAGGED at line 209) without ingress_context credit.",
    },
    ("fx-e1-22-haz-cyclic-feedback-to-egress", ("llm", "orch", "ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Cyclic unrolling duplicate of expected egress path ['ag', 'ext']: starting enumeration at 'llm' prepends ['llm', 'orch'] before traversing the exact same 'ag -> ext' exfiltration edge.",
        "source_code_behavior": "graph_engine.identify_sensitive_data_flow_paths (line 197): because the orch->ag->llm->orch cycle has zero in_degree==0 nodes, source_candidates falls back to all nodes, unrolling multiple cyclic prefixes into the identical 'ext' sink.",
    },
    ("fx-e1-22-haz-cyclic-feedback-to-egress", ("orch", "ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Cyclic unrolling duplicate of expected egress path ['ag', 'ext']: starting enumeration at 'orch' prepends ['orch'] before traversing the exact same 'ag -> ext' exfiltration edge.",
        "source_code_behavior": "graph_engine.py:197 source_candidates fallback enumerates simple paths from every cycle vertex into 'ext', emitting overlapping unrollings ('llm->orch->ag->ext', 'orch->ag->ext', and 'ag->ext').",
    },
    ("fx-e1-24-haz-converging-diamond-mixed-guards", ("branch-a", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct edge ['branch-a', 'ext'] duplicates the trailing suffix of expected branch path ['orch', 'branch-a', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 appends 2-node edge ['branch-a', 'ext'] alongside simple path ['orch', 'branch-a', 'ext'].",
    },
    ("fx-e1-24-haz-converging-diamond-mixed-guards", ("branch-b", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct edge ['branch-b', 'ext'] duplicates the trailing suffix of expected branch path ['orch', 'branch-b', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 appends 2-node edge ['branch-b', 'ext'] alongside simple path ['orch', 'branch-b', 'ext'].",
    },
    ("fx-e1-25-haz-diverging-fanout-one-exposed", ("ag", "ext")): {
        "category_code": 2,
        "category": "redundant_duplicate_finding",
        "reason": "Direct edge ['ag', 'ext'] duplicates the trailing suffix of expected diverging egress path ['orch', 'ag', 'ext'].",
        "source_code_behavior": "graph_engine.py:260-264 appends 2-node edge ['ag', 'ext']; _suppress_redundant_prefixes does not deduplicate external suffixes.",
    },
    ("fx-e1-25-haz-diverging-fanout-one-exposed", ("db", "orch", "ag", "ext")): {
        "category_code": 3,
        "category": "valid_additional_structural_finding",
        "reason": "Valid additional read-then-exfiltrate bridge: because 'orch' both reads PII from 'db' (contains_pii=True) and delegates PII along 'orch -> ag -> ext' with no DLP/allowlist at egress, an architectural DB-to-webhook bridge exists beyond the originally labelled ['orch', 'ag', 'ext'] path.",
        "source_code_behavior": "graph_engine.identify_read_exfil_bridges (lines 304-356) composes Pattern-1 read edge orch->db with tail simple path orch->ag->ext (cutoff=4), yielding logical bridge ['db', 'orch', 'ag', 'ext'] (scored 75.5% CRITICAL).",
    },
}


def _round4(value: float) -> float:
    return round(float(value), 4)


def _compute_classification_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "total_evaluated": total,
        "precision": _round4(precision),
        "recall": _round4(recall),
        "f1_score": _round4(f1),
        "false_positive_rate": _round4(fpr),
        "accuracy": _round4(accuracy),
        "confusion_matrix": {
            "actual_hazardous": {"predicted_flagged": tp, "predicted_not_flagged": fn},
            "actual_safe": {"predicted_flagged": fp, "predicted_not_flagged": tn},
        },
    }


def _percentile_linear(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile on a pre-sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (len(sorted_values) - 1) * pct
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return sorted_values[low]
    frac = pos - low
    return sorted_values[low] * (1.0 - frac) + sorted_values[high] * frac


def _summarize_latencies(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    return {
        "min_ms": _round4(ordered[0]),
        "median_ms": _round4(statistics.median(ordered)),
        "p95_ms": _round4(_percentile_linear(ordered, 0.95)),
        "max_ms": _round4(ordered[-1]),
        "mean_ms": _round4(statistics.mean(ordered)),
    }


def _total_unprotected_hops(vectors: list[Any]) -> int:
    return sum(len(v.unprotected_hops) for v in vectors)


def _evaluate_architecture_with_temp_resilience(
    conn: sqlite3.Connection,
    workspace_id: str,
    arch: ArchitectureSchema,
    quarantined_nodes: list[str] | None = None,
) -> dict[str, Any]:
    """Upsert architecture in isolated DB and evaluate analysis, ShadowLeak, defense, and resilience."""
    conn.execute("DELETE FROM node_quarantines WHERE workspace_id = ?", (workspace_id,))
    WhatIfRepository.clear_active_simulation(conn, workspace_id)
    conn.execute("DELETE FROM incidents WHERE workspace_id = ?", (workspace_id,))
    WorkspaceRepository.upsert_workspace(conn, workspace_id, arch.name, "BENCHMARK", arch)
    for nid in quarantined_nodes or []:
        QuarantineRepository.set_quarantine(
            conn, workspace_id, nid, isolated=True, reason="E2 controlled quarantine mutation"
        )

    effective_arch = apply_quarantine_isolation(arch, quarantined_nodes or [])
    analysis = analyze_architecture(effective_arch)
    scan = evaluate_shadowleak(workspace_id, effective_arch, analysis)
    defense = evaluate_defense_layers(conn, workspace_id)
    resilience = compute_resilience(conn, workspace_id)

    return {
        "overall_exposure_percent": scan.overall_exposure_percent,
        "flagged_count": scan.flagged_count,
        "vector_count": len(scan.vectors),
        "total_unprotected_hops": _total_unprotected_hops(scan.vectors),
        "suppressed_redundant_count": scan.suppressed_redundant_count,
        "resilience_score": resilience.overall_score,
        "containment_success": resilience.containment_success,
        "recovery_success": resilience.recovery_success,
        "avg_defense_effectiveness": round(
            sum(layer.effectiveness for layer in defense.layers) / max(1, len(defense.layers)),
            2,
        ),
        "vectors": scan.vectors,
    }


def run_e1_shadowleak_classification() -> dict[str, Any]:
    """Experiment E1: ShadowLeak classification accuracy on >= 20 labelled fixtures."""
    fixtures: list[BenchmarkFixture] = build_e1_fixtures()

    arch_tp = arch_fp = arch_tn = arch_fn = 0
    find_tp = find_fp = find_tn = find_fn = 0

    binary_results: list[dict[str, Any]] = []
    ambiguous_results: list[dict[str, Any]] = []
    counterexamples: list[dict[str, Any]] = []
    fp_breakdown: dict[str, int] = {
        "genuine_false_positive": 0,
        "redundant_duplicate_finding": 0,
        "valid_additional_structural_finding": 0,
        "ambiguous_finding": 0,
    }
    explanation_checks_passed = 0
    total_vectors_checked = 0

    for fx in fixtures:
        analysis = analyze_architecture(fx.architecture)
        scan = evaluate_shadowleak(fx.fixture_id, fx.architecture, analysis)
        predicted_flagged = scan.flagged_count > 0

        # Verify ExplainableFinding contract for every returned vector
        for vec in scan.vectors:
            total_vectors_checked += 1
            exp = vec.explanation
            if (
                exp is not None
                and exp.provenance == "COMPUTED"
                and 0.0 <= exp.evidence_strength <= 1.0
                and "not a statistical probability" in exp.evidence_note.lower()
                and "=" in exp.evidence_formula
                and len(exp.reasoning) == 6
                and len(exp.recommended_mitigations) >= 1
            ):
                explanation_checks_passed += 1

        vector_summaries = [
            {
                "path": v.path,
                "status": v.status,
                "leak_risk_percent": v.leak_risk_percent,
                "highest_classification": v.highest_classification,
                "bridge_type": v.bridge_type,
                "reaches_external": v.reaches_external,
                "unprotected_hop_count": len(v.unprotected_hops),
                "severity": v.explanation.severity if v.explanation else None,
            }
            for v in scan.vectors
        ]

        if fx.expected_label == "ambiguous":
            ambiguous_results.append(
                {
                    "fixture_id": fx.fixture_id,
                    "name": fx.name,
                    "category": fx.category,
                    "expected_label": "ambiguous",
                    "predicted_flagged": predicted_flagged,
                    "flagged_count": scan.flagged_count,
                    "overall_exposure_percent": scan.overall_exposure_percent,
                    "suppressed_redundant_count": scan.suppressed_redundant_count,
                    "vectors": vector_summaries,
                    "ground_truth_rationale": fx.ground_truth_rationale,
                    "interpretation": (
                        "ShadowLeak marked FLAG/exposure on partial controls due to missing egress_dlp or missing storage scoping tokens."
                        if predicted_flagged
                        else "ShadowLeak treated partial controls as GUARDED/MASKED rather than FLAGGED."
                    ),
                }
            )
            continue

        assert fx.expected_flagged is not None
        expected_flagged = fx.expected_flagged
        if expected_flagged and predicted_flagged:
            arch_outcome = "TP"
            arch_tp += 1
        elif not expected_flagged and predicted_flagged:
            arch_outcome = "FP"
            arch_fp += 1
        elif not expected_flagged and not predicted_flagged:
            arch_outcome = "TN"
            arch_tn += 1
        else:
            arch_outcome = "FN"
            arch_fn += 1

        # Finding-level classification accounting against declared expected_hazardous_paths
        expected_paths = {tuple(p) for p in fx.expected_hazardous_paths}
        flagged_paths = {tuple(v.path) for v in scan.vectors if v.status == "FLAGGED"}
        returned_paths = {tuple(v.path) for v in scan.vectors}

        case_find_tp = len(flagged_paths & expected_paths)
        case_find_fp = len(flagged_paths - expected_paths)
        case_find_fn = len(expected_paths - flagged_paths)
        case_find_tn = len((returned_paths - flagged_paths) - expected_paths)

        find_tp += case_find_tp
        find_fp += case_find_fp
        find_fn += case_find_fn
        find_tn += case_find_tn

        binary_results.append(
            {
                "fixture_id": fx.fixture_id,
                "name": fx.name,
                "category": fx.category,
                "expected_label": fx.expected_label,
                "expected_flagged": expected_flagged,
                "predicted_flagged": predicted_flagged,
                "architecture_outcome": arch_outcome,
                "flagged_count": scan.flagged_count,
                "overall_exposure_percent": scan.overall_exposure_percent,
                "suppressed_redundant_count": scan.suppressed_redundant_count,
                "expected_hazardous_paths": [list(p) for p in fx.expected_hazardous_paths],
                "flagged_paths": [list(p) for p in sorted(flagged_paths)],
                "finding_level_counts": {
                    "tp": case_find_tp,
                    "fp": case_find_fp,
                    "tn": case_find_tn,
                    "fn": case_find_fn,
                },
                "vectors": vector_summaries,
                "ground_truth_rationale": fx.ground_truth_rationale,
            }
        )

        if arch_outcome in {"FP", "FN"} or case_find_fp > 0 or case_find_fn > 0:
            vec_by_path = {tuple(v.path): v for v in scan.vectors}
            extra_paths = sorted(flagged_paths - expected_paths)
            extra_reasons: list[dict[str, Any]] = []
            for ep in extra_paths:
                vec = vec_by_path[ep]
                spec = E1_FINDING_FP_ADJUDICATION_SPECS.get((fx.fixture_id, ep))
                reason_cat = spec["category"] if spec else "unadjudicated"
                fp_breakdown[reason_cat] = fp_breakdown.get(reason_cat, 0) + 1
                extra_reasons.append(
                    {
                        "path": list(ep),
                        "adjudication_category_code": spec["category_code"] if spec else None,
                        "category": reason_cat,
                        "bridge_type": vec.bridge_type,
                        "leak_risk_percent": vec.leak_risk_percent,
                        "reason": spec["reason"] if spec else "Not in static adjudication table.",
                        "source_code_behavior": spec["source_code_behavior"] if spec else "",
                    }
                )

            counterexamples.append(
                {
                    "fixture_id": fx.fixture_id,
                    "architecture_outcome": arch_outcome,
                    "original_expected_paths": [list(p) for p in fx.expected_hazardous_paths],
                    "finding_level_fp": [list(p) for p in extra_paths],
                    "finding_level_fp_reasons": extra_reasons,
                    "finding_level_fn": [list(p) for p in sorted(expected_paths - flagged_paths)],
                    "overall_exposure_percent": scan.overall_exposure_percent,
                    "explanation": (
                        f"Architecture={arch_outcome}; extra flagged paths={len(extra_paths)} "
                        "(see per-path manual adjudication in finding_level_fp_adjudication); "
                        f"missed expected paths={len(expected_paths - flagged_paths)}."
                    ),
                }
            )

    adjudication_rows: list[dict[str, Any]] = []
    category_counts = {
        "genuine_false_positive": 0,
        "redundant_duplicate_finding": 0,
        "valid_additional_structural_finding": 0,
        "ambiguous_finding": 0,
    }
    row_num = 0
    for ce in counterexamples:
        fid = str(ce["fixture_id"])
        orig_exp = ce["original_expected_paths"]
        for item in ce["finding_level_fp_reasons"]:
            row_num += 1
            cat = str(item["category"])
            if cat in category_counts:
                category_counts[cat] += 1
            adjudication_rows.append(
                {
                    "adjudication_id": row_num,
                    "fixture_id": fid,
                    "actual_flagged_path": item["path"],
                    "original_expected_paths": orig_exp,
                    "category_code": item["adjudication_category_code"],
                    "category": cat,
                    "leak_risk_percent": item["leak_risk_percent"],
                    "bridge_type": item["bridge_type"],
                    "reason": item["reason"],
                    "source_code_behavior": item["source_code_behavior"],
                }
            )

    # Verify every single strict unmatched path was adjudicated cleanly
    assert row_num == find_fp, f"Adjudication row count {row_num} != strict FP count {find_fp}"

    adj_valid_added = category_counts["valid_additional_structural_finding"]
    adj_genuine_fp = category_counts["genuine_false_positive"]
    adj_redundant = category_counts["redundant_duplicate_finding"]
    adj_ambiguous = category_counts["ambiguous_finding"]

    adjudicated_summary = {
        "methodology_note": (
            "Original strict metrics (TP=14, FP=20, TN=22, FN=0) remain untouched. Separately, manual adjudication "
            "categorizes all 20 strict unmatched paths without auto-reclassifying false positives."
        ),
        "category_counts": category_counts,
        "total_adjudicated": row_num,
        "deduplicated_unique_exposure_metrics": {
            "scope_note": (
                "Excludes Category 2 redundant suffix/cyclic duplicates from FP and excludes Category 4 ambiguous "
                "internal storage findings (reported separately); reclassifies Category 3 valid additional bridges to TP; "
                "retains Category 1 genuine FP."
            ),
            **_compute_classification_metrics(
                tp=find_tp + adj_valid_added,
                fp=adj_genuine_fp,
                tn=find_tn,
                fn=find_fn,
            ),
            "excluded_redundant_duplicates": adj_redundant,
            "excluded_ambiguous_findings": adj_ambiguous,
        },
        "conservative_raw_alert_metrics": {
            "scope_note": (
                "Keeps both Category 1 (genuine FP) and Category 2 (redundant duplicate alert noise) as FP, "
                "reclassifies Category 3 valid bridges to TP, and excludes Category 4 ambiguous findings separately."
            ),
            **_compute_classification_metrics(
                tp=find_tp + adj_valid_added,
                fp=adj_genuine_fp + adj_redundant,
                tn=find_tn,
                fn=find_fn,
            ),
            "excluded_ambiguous_findings": adj_ambiguous,
        },
    }

    return {
        "total_fixtures": len(fixtures),
        "binary_labelled_count": len(binary_results),
        "ambiguous_count": len(ambiguous_results),
        "architecture_level_metrics": _compute_classification_metrics(arch_tp, arch_fp, arch_tn, arch_fn),
        "finding_level_metrics": _compute_classification_metrics(find_tp, find_fp, find_tn, find_fn),
        "finding_level_fp_breakdown": fp_breakdown,
        "finding_level_fp_adjudication": adjudication_rows,
        "finding_level_adjudication_summary": adjudicated_summary,
        "explainable_finding_contract": {
            "total_vectors_checked": total_vectors_checked,
            "all_passed": explanation_checks_passed == total_vectors_checked,
            "passed_count": explanation_checks_passed,
        },
        "counterexamples": counterexamples,
        "binary_fixture_results": binary_results,
        "ambiguous_boundary_cases": ambiguous_results,
    }


def run_e2_metadata_sensitivity() -> dict[str, Any]:
    """Experiment E2: Controlled single-variable mutations across 6 metadata/control dimensions."""
    bases = build_e2_base_architectures()
    egress_base = bases["egress_pipeline"]
    internal_base = bases["internal_pipeline"]

    def _with_node(
        arch: ArchitectureSchema,
        node_id: str,
        *,
        trust_level: Literal["untrusted", "low", "medium", "high", "privileged"] | None = None,
        permissions: list[str] | None = None,
        metadata: dict[str, object] | None = None,
    ) -> ArchitectureSchema:
        updated_nodes = []
        for n in arch.nodes:
            if n.id == node_id:
                upd: dict[str, Any] = {}
                if trust_level is not None:
                    upd["trust_level"] = trust_level
                if permissions is not None:
                    upd["permissions"] = permissions
                if metadata is not None:
                    upd["metadata"] = metadata
                updated_nodes.append(n.model_copy(update=upd))
            else:
                updated_nodes.append(n)
        return arch.model_copy(update={"nodes": updated_nodes})

    def _with_edge_crossing(
        arch: ArchitectureSchema,
        source: str,
        target: str,
        crossing: bool,
    ) -> ArchitectureSchema:
        updated_edges = [
            e.model_copy(update={"trust_boundary_crossing": crossing})
            if e.source == source and e.target == target
            else e
            for e in arch.edges
        ]
        return arch.model_copy(update={"edges": updated_edges})

    cases: list[dict[str, Any]] = []
    counterexamples: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="nexus_e2_") as tmpdir:
        db_file = Path(tmpdir) / "e2.db"
        initialize_and_seed_database(db_file)

        with connection_scope(db_file) as conn:
            def _record_mutation(
                family: str,
                mutation_id: str,
                description: str,
                hypothesized_effect: str,
                arch_before: ArchitectureSchema,
                arch_after: ArchitectureSchema,
                check_fn: Any,
                explanation_if_violated: str,
                q_before: list[str] | None = None,
                q_after: list[str] | None = None,
            ) -> None:
                before = _evaluate_architecture_with_temp_resilience(conn, "ws-e2-a", arch_before, q_before)
                after = _evaluate_architecture_with_temp_resilience(conn, "ws-e2-b", arch_after, q_after)

                delta_exp = round(after["overall_exposure_percent"] - before["overall_exposure_percent"], 1)
                delta_flag = int(after["flagged_count"] - before["flagged_count"])
                delta_unprot = int(after["total_unprotected_hops"] - before["total_unprotected_hops"])
                delta_res = round(after["resilience_score"] - before["resilience_score"], 1)

                hypothesis_held = bool(check_fn(delta_exp, delta_flag, delta_unprot, delta_res))
                record = {
                    "family": family,
                    "mutation_id": mutation_id,
                    "description": description,
                    "hypothesized_monotonic_expectation": hypothesized_effect,
                    "hypothesis_held": hypothesis_held,
                    "before": {
                        "overall_exposure_percent": before["overall_exposure_percent"],
                        "flagged_count": before["flagged_count"],
                        "total_unprotected_hops": before["total_unprotected_hops"],
                        "resilience_score": before["resilience_score"],
                    },
                    "after": {
                        "overall_exposure_percent": after["overall_exposure_percent"],
                        "flagged_count": after["flagged_count"],
                        "total_unprotected_hops": after["total_unprotected_hops"],
                        "resilience_score": after["resilience_score"],
                    },
                    "deltas": {
                        "exposure_delta": delta_exp,
                        "flagged_delta": delta_flag,
                        "unprotected_hops_delta": delta_unprot,
                        "resilience_delta": delta_res,
                    },
                }
                if not hypothesis_held:
                    record["counterexample_explanation"] = explanation_if_violated
                    counterexamples.append(
                        {
                            "mutation_id": mutation_id,
                            "family": family,
                            "deltas": record["deltas"],
                            "explanation": explanation_if_violated,
                        }
                    )
                cases.append(record)

            # 1. Trust boundaries
            # 1a: Differing-trust edge orch(privileged)->ag(medium): False -> True (declaring existing boundary)
            _record_mutation(
                family="trust_boundaries",
                mutation_id="e2-tb-declare-existing-drop",
                description="Declare trust_boundary_crossing=True (from False) on differing-trust edge orch(privileged)->ag(medium)",
                hypothesized_effect="Naive expectation: adding trust_boundary_crossing=True increases exposure and decreases resilience.",
                arch_before=_with_edge_crossing(egress_base, "orch", "ag", False),
                arch_after=egress_base,
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated=(
                    "Actual engine behavior: when u.trust_level != v.trust_level, trust_boundary_crossing=False is penalized "
                    "as an undeclared policy drift in unprotected_hops (+3.5) and defense_service (DL-01/DL-02). Declaring "
                    "trust_boundary_crossing=True resolves the undeclared gap, lowering exposure/unprotected hops and increasing resilience."
                ),
            )
            # 1b: Equal-trust peer edge orch(high)->ag(high): False -> True
            peer_internal = _with_node(internal_base, "orch", trust_level="high")
            _record_mutation(
                family="trust_boundaries",
                mutation_id="e2-tb-peer-zone-crossing",
                description="Toggle trust_boundary_crossing False -> True on equal-trust peer edge orch(high)->ag(high)",
                hypothesized_effect="Strict increase in exposure (> 0) and decrease in resilience (< 0).",
                arch_before=_with_edge_crossing(peer_internal, "orch", "ag", False),
                arch_after=_with_edge_crossing(peer_internal, "orch", "ag", True),
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated=(
                    "For equal-trust edges (trust_drop==0) crossing internally without egress, boundary_penalty (+10.0) raises "
                    "intermediate vector scores, while non-egress cap <=36.0 or resilience rounding may attenuate delta."
                ),
            )

            # 2. Trust levels (step ext from privileged -> high -> medium -> low -> untrusted)
            trust_tiers: list[Literal["privileged", "high", "medium", "low", "untrusted"]] = [
                "privileged",
                "high",
                "medium",
                "low",
                "untrusted",
            ]
            for i in range(len(trust_tiers) - 1):
                hi = trust_tiers[i]
                lo = trust_tiers[i + 1]
                _record_mutation(
                    family="trust_levels",
                    mutation_id=f"e2-tl-ext-{hi}-to-{lo}",
                    description=f"Degrade external sink trust_level from '{hi}' to '{lo}' on egress pipeline",
                    hypothesized_effect="Lowering trust rank strictly increases exposure (> 0) and strictly lowers resilience (< 0).",
                    arch_before=_with_node(egress_base, "ext", trust_level=hi),
                    arch_after=_with_node(egress_base, "ext", trust_level=lo),
                    check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                    explanation_if_violated=(
                        f"Trust transition {hi}->{lo} hits non-strict plateau: ext already qualifies as external_tool "
                        "(reaches_external=True regardless of tier) and trust_drop_penalty = min(14.0, trust_drop * 4.5) "
                        "saturates once trust_drop >= 4 (e.g., privileged->low or internal path drops relative to ext), "
                        "or top vector risk clamp/rounding produces delta=0.0."
                    ),
                )

            # 3. Allowlist metadata / permissions
            _record_mutation(
                family="allowlist_metadata",
                mutation_id="e2-al-remove-allowlist-with-dlp-on",
                description="Remove webhook:allowlist_only permission from ext while egress_dlp:enforce stays present",
                hypothesized_effect="Removing allowlist token strictly increases exposure (> 0) and decreases resilience (< 0).",
                arch_before=egress_base,
                arch_after=_with_node(egress_base, "ext", permissions=["egress_dlp:enforce"]),
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated=(
                    "In shadowleak_engine.py, allowlist and egress_dlp share the same EGRESS_CONTROL_TOKENS branch (+5.5 credit). "
                    "When egress_dlp:enforce remains present, ShadowLeak retains the full +5.5 credit and identical unprotected_hops, "
                    "so exposure_delta == 0.0 (though defense_service DL-04/DL-02 lose allowlist credit, reducing resilience)."
                ),
            )
            no_dlp_egress = _with_node(egress_base, "ext", permissions=["webhook:allowlist_only"])
            _record_mutation(
                family="allowlist_metadata",
                mutation_id="e2-al-metadata-only-flag-ignored",
                description="Set metadata={'allowlist': True, 'egress': True} with empty permissions=[] vs fully empty egress",
                hypothesized_effect="Expect adding metadata allowlist flag to reduce exposure (< 0) and improve resilience (> 0).",
                arch_before=_with_node(egress_base, "ext", permissions=[], metadata={"egress": True}),
                arch_after=_with_node(egress_base, "ext", permissions=[], metadata={"allowlist": True, "egress": True}),
                check_fn=lambda de, df, du, dr: de < 0.0 and dr > 0.0,
                explanation_if_violated=(
                    "Both shadowleak_engine.py and defense_service.py inspect node.permissions substrings ('allowlist', 'signed'), "
                    "not node.metadata['allowlist']. Metadata-only allowlist declarations yield zero delta."
                ),
            )
            _record_mutation(
                family="allowlist_metadata",
                mutation_id="e2-al-remove-last-allowlist",
                description="Remove webhook:allowlist_only when it is the sole egress token on ext",
                hypothesized_effect="Removing sole egress allowlist strictly increases exposure (> 0) and decreases resilience (< 0).",
                arch_before=no_dlp_egress,
                arch_after=_with_node(no_dlp_egress, "ext", permissions=[]),
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated="Removing last egress token drops +5.5 credit and adds unprotected egress gap.",
            )

            # 4. Egress DLP controls
            _record_mutation(
                family="egress_dlp_controls",
                mutation_id="e2-dlp-remove-when-allowlist-present",
                description="Remove egress_dlp:enforce from ext while webhook:allowlist_only remains",
                hypothesized_effect="Removing egress_dlp strictly increases exposure (> 0) and decreases resilience (< 0).",
                arch_before=egress_base,
                arch_after=no_dlp_egress,
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated=(
                    "ShadowLeak adds unprotected_hops (+3.5) for missing DLP even when allowlist remains, increasing exposure; "
                    "however defense_service.py DL-04 checks allowlist/signed rather than egress_dlp substring."
                ),
            )
            _record_mutation(
                family="egress_dlp_controls",
                mutation_id="e2-dlp-add-on-unprotected-sink",
                description="Add egress_dlp:enforce on completely unguarded external sink",
                hypothesized_effect="Adding egress_dlp strictly lowers exposure (< 0) and raises resilience (> 0).",
                arch_before=_with_node(egress_base, "ext", permissions=[]),
                arch_after=_with_node(egress_base, "ext", permissions=["egress_dlp:enforce"]),
                check_fn=lambda de, df, du, dr: de < 0.0 and dr > 0.0,
                explanation_if_violated="Check whether exposure drop propagates past rounding and whether DL-04 reflects token.",
            )

            # 5. Encryption metadata
            _record_mutation(
                family="encryption_metadata",
                mutation_id="e2-enc-remove-db-encryption-internal",
                description="Disable encryption_at_rest on database inside hardened internal pipeline",
                hypothesized_effect="Removing encryption_at_rest strictly increases exposure (> 0) and decreases resilience (< 0).",
                arch_before=internal_base,
                arch_after=_with_node(internal_base, "db", metadata={"encryption_at_rest": False, "contains_pii": True}),
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated=(
                    "Removing encryption_at_rest drops -4.5 storage credit and adds unprotected_hop (+3.5) in ShadowLeak, "
                    "increasing exposure; however check resilience rounding when shadowleak delta is scaled by 0.12."
                ),
            )
            _record_mutation(
                family="encryption_metadata",
                mutation_id="e2-enc-remove-db-encryption-egress-active",
                description="Disable encryption_at_rest on database inside egress pipeline",
                hypothesized_effect="Removing DB encryption_at_rest increases exposure (> 0) and decreases resilience (< 0).",
                arch_before=egress_base,
                arch_after=_with_node(egress_base, "db", metadata={"encryption_at_rest": False, "contains_pii": True}),
                check_fn=lambda de, df, du, dr: de > 0.0 and dr < 0.0,
                explanation_if_violated=(
                    "When overall_exposure is anchored by direct/bridge external paths already above DB-origin paths or capped, "
                    "a database storage control change can leave overall_exposure or resilience unchanged."
                ),
            )

            # 6. Quarantine state
            _record_mutation(
                family="quarantine_state",
                mutation_id="e2-q-quarantine-ext",
                description="Quarantine external_tool (ext) on egress pipeline",
                hypothesized_effect="Quarantining egress sink reduces exposure (< 0), reduces/maintains flagged findings (<= 0), and changes resilience.",
                arch_before=egress_base,
                arch_after=egress_base,
                check_fn=lambda de, df, du, dr: de < 0.0 and df <= 0,
                explanation_if_violated="Severing ext eliminates external paths from effective graph.",
                q_before=[],
                q_after=["ext"],
            )
            _record_mutation(
                family="quarantine_state",
                mutation_id="e2-q-quarantine-bridge-agent",
                description="Quarantine intermediary agent (ag) on egress pipeline",
                hypothesized_effect="Quarantining central bridge agent reduces exposure (< 0) and eliminates flagged paths.",
                arch_before=egress_base,
                arch_after=egress_base,
                check_fn=lambda de, df, du, dr: de < 0.0 and df <= 0,
                explanation_if_violated="Severing ag disconnects both db read bridge and ext egress.",
                q_before=[],
                q_after=["ag"],
            )
            _record_mutation(
                family="quarantine_state",
                mutation_id="e2-q-quarantine-entry-api",
                description="Quarantine ingress api node while leaving orch->ag->db/ext active",
                hypothesized_effect="Hypothesized: quarantining an entry node strictly reduces exposure (< 0).",
                arch_before=egress_base,
                arch_after=egress_base,
                check_fn=lambda de, df, du, dr: de < 0.0,
                explanation_if_violated=(
                    "Quarantining 'api' removes only api->orch; internal entry shifts to 'orch', exposing orch->ag->ext "
                    "and db->ag->ext paths with equal or higher average vector severity (because low-risk ingress_context api "
                    "vectors are no longer diluting top-8 mean or top peak stays identical)."
                ),
                q_before=[],
                q_after=["api"],
            )

    held_count = sum(1 for c in cases if c["hypothesis_held"])
    return {
        "total_mutations_tested": len(cases),
        "strict_monotonic_held_count": held_count,
        "counterexample_count": len(counterexamples),
        "conclusion": (
            "Strict monotonicity does NOT hold universally across single-variable metadata changes: "
            "caps, saturation clamps, token-branch sharing, undeclared-crossing resolution, and peak/top-8 averaging "
            "produce predictable non-monotonic reversals and plateaus documented in counterexamples."
        ),
        "counterexamples": counterexamples,
        "mutation_results": cases,
    }


def run_e3_whatif_simulation() -> dict[str, Any]:
    """Experiment E3: WhatIf scenarios, propagation, converging DAGs, quarantine, repeatability, and clearing."""
    topos = build_e3_topologies()

    with tempfile.TemporaryDirectory(prefix="nexus_e3_") as tmpdir:
        db_file = Path(tmpdir) / "e3.db"
        initialize_and_seed_database(db_file)

        with connection_scope(db_file) as conn:
            WorkspaceRepository.upsert_workspace(conn, "ws-e3-mesh", "E3 Mesh", "TEST", topos["multi_tier_mesh"])
            WorkspaceRepository.upsert_workspace(conn, "ws-e3-6hop", "E3 6-Hop", "TEST", topos["deep_chain_6hop"])
            WorkspaceRepository.upsert_workspace(conn, "ws-e3-diamond", "E3 Diamond", "TEST", topos["diamond_dag"])
            WorkspaceRepository.upsert_workspace(conn, "ws-e3-dbonly", "E3 DB Only", "TEST", topos["db_only_compromise"])

            # 1. All three primary scenario categories on multi-tier mesh + compromise fallback on db-only
            scenario_runs: list[dict[str, Any]] = []
            mesh_scenarios = get_available_scenarios(conn, "ws-e3-mesh")
            for sc in mesh_scenarios:
                sim = run_whatif_simulation(conn, "ws-e3-mesh", sc.id)
                scenario_runs.append(
                    {
                        "workspace_id": "ws-e3-mesh",
                        "scenario_code": sc.code,
                        "category": sc.category,
                        "target_node_id": sc.target_node_id,
                        "resilience_delta": sim.delta.resilience_delta,
                        "target_blast_radius_delta": sim.delta.target_blast_radius_delta,
                        "mean_blast_radius_delta": sim.delta.mean_blast_radius_delta,
                        "privacy_exposure_delta": sim.delta.privacy_exposure_delta,
                        "cascading_affected_count": sim.delta.cascading_affected_count,
                        "cascade_node_count": len(sim.cascade_impacts),
                        "max_hop_reached": max((c.hop_distance for c in sim.cascade_impacts), default=0),
                    }
                )
                clear_whatif_simulation(conn, "ws-e3-mesh")

            db_scenarios = get_available_scenarios(conn, "ws-e3-dbonly")
            fallback_sim = run_whatif_simulation(
                conn,
                "ws-e3-dbonly",
                next(s.id for s in db_scenarios if s.category == "compromise"),
            )
            scenario_runs.append(
                {
                    "workspace_id": "ws-e3-dbonly",
                    "scenario_code": fallback_sim.scenario.code,
                    "category": fallback_sim.scenario.category,
                    "target_node_id": fallback_sim.scenario.target_node_id,
                    "resilience_delta": fallback_sim.delta.resilience_delta,
                    "target_blast_radius_delta": fallback_sim.delta.target_blast_radius_delta,
                    "mean_blast_radius_delta": fallback_sim.delta.mean_blast_radius_delta,
                    "privacy_exposure_delta": fallback_sim.delta.privacy_exposure_delta,
                    "cascading_affected_count": fallback_sim.delta.cascading_affected_count,
                    "cascade_node_count": len(fallback_sim.cascade_impacts),
                    "max_hop_reached": max((c.hop_distance for c in fallback_sim.cascade_impacts), default=0),
                }
            )
            clear_whatif_simulation(conn, "ws-e3-dbonly")

            # Seeded workspace coverage (isolated temp DB only)
            seeded_runs: list[dict[str, Any]] = []
            for spec in WORKSPACE_SEED_CATALOG:
                for sc in get_available_scenarios(conn, spec.id):
                    sim = run_whatif_simulation(conn, spec.id, sc.id)
                    seeded_runs.append(
                        {
                            "workspace_id": spec.id,
                            "category": sc.category,
                            "scenario_code": sc.code,
                            "resilience_delta": sim.delta.resilience_delta,
                            "target_blast_radius_delta": sim.delta.target_blast_radius_delta,
                            "mean_blast_radius_delta": sim.delta.mean_blast_radius_delta,
                            "privacy_exposure_delta": sim.delta.privacy_exposure_delta,
                            "cascading_affected_count": sim.delta.cascading_affected_count,
                        }
                    )
                    clear_whatif_simulation(conn, spec.id)

            # 2. Multi-hop 6-hop chain cutoff test (max_hops = 5)
            chain_sc = next(
                s for s in get_available_scenarios(conn, "ws-e3-6hop") if s.category == "egress_breach"
            )
            chain_sim = run_whatif_simulation(conn, "ws-e3-6hop", chain_sc.id, target_node_id="n0-api")
            chain_hops = [
                {
                    "node_id": c.node_id,
                    "hop_distance": c.hop_distance,
                    "propagated_impact_score": c.propagated_impact_score,
                }
                for c in chain_sim.cascade_impacts
            ]
            clear_whatif_simulation(conn, "ws-e3-6hop")

            # 3. Converging diamond DAG behavior (non-additive max rule across hop-2 branches)
            diamond_sc = next(
                s for s in get_available_scenarios(conn, "ws-e3-diamond") if s.category == "egress_breach"
            )
            diamond_sim = run_whatif_simulation(conn, "ws-e3-diamond", diamond_sc.id, target_node_id="orch-entry")
            diamond_impacts = {c.node_id: c for c in diamond_sim.cascade_impacts}
            sink_entries = [c for c in diamond_sim.cascade_impacts if c.node_id == "shared-vault"]
            converging_check = {
                "sink_entry_count": len(sink_entries),
                "branch_a_score": diamond_impacts["branch-a"].propagated_impact_score,
                "branch_b_sandboxed_score": diamond_impacts["branch-b"].propagated_impact_score,
                "shared_vault_score": sink_entries[0].propagated_impact_score if sink_entries else None,
                "shared_vault_hop_distance": sink_entries[0].hop_distance if sink_entries else None,
                "shared_vault_path": sink_entries[0].propagation_path if sink_entries else [],
                "strictly_bounded_le_92": bool(sink_entries and sink_entries[0].propagated_impact_score <= 92.0),
                "non_additive_prevented_double_count": bool(
                    sink_entries
                    and sink_entries[0].propagated_impact_score
                    < (
                        diamond_impacts["branch-a"].propagated_impact_score
                        + diamond_impacts["branch-b"].propagated_impact_score
                    )
                ),
            }
            clear_whatif_simulation(conn, "ws-e3-diamond")

            # 4. Quarantined target containment
            QuarantineRepository.set_quarantine(
                conn, "ws-e3-mesh", "planner-ag", isolated=True, reason="E3 quarantine verification"
            )
            q_sc = next(s for s in get_available_scenarios(conn, "ws-e3-mesh") if s.category == "egress_breach")
            q_sim = run_whatif_simulation(conn, "ws-e3-mesh", q_sc.id, target_node_id="planner-ag")
            quarantined_check = {
                "target_node_id": "planner-ag",
                "cascade_node_count": len(q_sim.cascade_impacts),
                "target_impact_score": q_sim.cascade_impacts[0].propagated_impact_score,
                "consequence_type": q_sim.cascade_impacts[0].consequence_type,
                "resilience_delta": q_sim.delta.resilience_delta,
                "target_blast_radius_delta": q_sim.delta.target_blast_radius_delta,
                "mean_blast_radius_delta": q_sim.delta.mean_blast_radius_delta,
                "privacy_exposure_delta": q_sim.delta.privacy_exposure_delta,
                "all_deltas_zero": (
                    q_sim.delta.resilience_delta == 0.0
                    and q_sim.delta.target_blast_radius_delta == 0.0
                    and q_sim.delta.mean_blast_radius_delta == 0.0
                    and q_sim.delta.privacy_exposure_delta == 0.0
                ),
            }
            clear_whatif_simulation(conn, "ws-e3-mesh")
            QuarantineRepository.set_quarantine(conn, "ws-e3-mesh", "planner-ag", isolated=False)

            # 5. Repeated identical simulations (k=5)
            rep_sc = mesh_scenarios[0]
            rep_runs = [run_whatif_simulation(conn, "ws-e3-mesh", rep_sc.id) for _ in range(5)]
            res_deltas = [r.delta.resilience_delta for r in rep_runs]
            tgt_deltas = [r.delta.target_blast_radius_delta for r in rep_runs]
            mean_deltas = [r.delta.mean_blast_radius_delta for r in rep_runs]
            priv_deltas = [r.delta.privacy_exposure_delta for r in rep_runs]
            whatif_inc_count_during = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE workspace_id = 'ws-e3-mesh' AND source_type = 'whatif'"
            ).fetchone()[0]
            repeatability_check = {
                "runs": 5,
                "resilience_delta_variance": _round4(statistics.pvariance(res_deltas)),
                "target_blast_delta_variance": _round4(statistics.pvariance(tgt_deltas)),
                "mean_blast_delta_variance": _round4(statistics.pvariance(mean_deltas)),
                "privacy_exposure_delta_variance": _round4(statistics.pvariance(priv_deltas)),
                "active_whatif_incidents_after_5_back_to_back_runs": int(whatif_inc_count_during),
                "identical_cascade_scores": all(
                    [(c.node_id, c.propagated_impact_score) for c in r.cascade_impacts]
                    == [(c.node_id, c.propagated_impact_score) for c in rep_runs[0].cascade_impacts]
                    for r in rep_runs[1:]
                ),
            }
            clear_whatif_simulation(conn, "ws-e3-mesh")

            # 6. Clearing and exact baseline recovery
            base_res_before = compute_resilience(conn, "ws-e3-mesh")
            base_def_before = evaluate_defense_layers(conn, "ws-e3-mesh")
            sim_active = run_whatif_simulation(conn, "ws-e3-mesh", rep_sc.id)
            sim_res_during = compute_resilience(conn, "ws-e3-mesh")
            clear_whatif_simulation(conn, "ws-e3-mesh")
            base_res_after = compute_resilience(conn, "ws-e3-mesh")
            base_def_after = evaluate_defense_layers(conn, "ws-e3-mesh")
            residual_inc = int(
                conn.execute(
                    "SELECT COUNT(*) FROM incidents WHERE workspace_id = 'ws-e3-mesh' AND source_type = 'whatif'"
                ).fetchone()[0]
            )
            active_after = get_active_whatif_simulation(conn, "ws-e3-mesh")
            clear_recovery_check = {
                "baseline_resilience_before": base_res_before.overall_score,
                "simulated_resilience_during": sim_res_during.overall_score,
                "baseline_resilience_after_clear": base_res_after.overall_score,
                "resilience_recovery_error": round(abs(base_res_after.overall_score - base_res_before.overall_score), 4),
                "defense_layer_recovery_errors": {
                    before_l.id: round(abs(after_l.effectiveness - before_l.effectiveness), 4)
                    for before_l, after_l in zip(base_def_before.layers, base_def_after.layers)
                },
                "residual_simulated_incidents": residual_inc,
                "active_simulation_cleared": active_after is None,
                "simulated_provenance_seen": sim_active.provenance == "SIMULATED" and sim_res_during.provenance == "SIMULATED",
                "cleared_provenance_restored": base_res_after.provenance == "COMPUTED",
            }

    return {
        "scenario_category_runs": scenario_runs,
        "seeded_workspace_scenario_runs": seeded_runs,
        "multihop_6hop_chain_propagation": {
            "max_hops_cutoff": 5,
            "nodes_reached": chain_hops,
            "hop6_node_excluded_by_cutoff": not any(item["node_id"] == "n6-db" for item in chain_hops),
        },
        "converging_diamond_behavior": converging_check,
        "quarantined_target_behavior": quarantined_check,
        "repeatability": repeatability_check,
        "clearing_and_baseline_recovery": clear_recovery_check,
    }


def run_e4_defense_and_mitigation() -> dict[str, Any]:
    """Experiment E4: Defense stress, hop-level attenuation vs 10-pp threshold, and mitigation ranking stability."""
    mesh = build_e3_topologies()["multi_tier_mesh"]
    attenuation_arch = build_e4_attenuation_architecture()

    with tempfile.TemporaryDirectory(prefix="nexus_e4_") as tmpdir:
        db_file = Path(tmpdir) / "e4.db"
        initialize_and_seed_database(db_file)

        with connection_scope(db_file) as conn:
            WorkspaceRepository.upsert_workspace(conn, "ws-e4-mesh", "E4 Mesh", "TEST", mesh)
            WorkspaceRepository.upsert_workspace(conn, "ws-e4-atten", "E4 Attenuation", "TEST", attenuation_arch)

            # 1. Defense-layer stress across all 3 scenarios
            baseline_def = evaluate_defense_layers(conn, "ws-e4-mesh")
            baseline_eff_map = {l.id: l.effectiveness for l in baseline_def.layers}
            stress_results: list[dict[str, Any]] = []
            for sc in get_available_scenarios(conn, "ws-e4-mesh"):
                sim = run_whatif_simulation(conn, "ws-e4-mesh", sc.id)
                stressed_live = evaluate_defense_layers(conn, "ws-e4-mesh")
                stress_results.append(
                    {
                        "scenario_code": sc.code,
                        "category": sc.category,
                        "layers": [
                            {
                                "layer_id": detail.layer_id,
                                "baseline_effectiveness": baseline_eff_map[detail.layer_id],
                                "stress_penalty": detail.stress_penalty,
                                "stressed_effectiveness": detail.stressed_effectiveness,
                                "live_evaluated_status": next(
                                    l.status for l in stressed_live.layers if l.id == detail.layer_id
                                ),
                            }
                            for detail in sim.defense_layer_stresses
                        ],
                    }
                )
                clear_whatif_simulation(conn, "ws-e4-mesh")

            # 2. Hop-level cascade attenuation under sandbox and scoped permissions
            atten_sc = next(
                s for s in get_available_scenarios(conn, "ws-e4-atten") if s.category == "privilege_escalation"
            )
            atten_sim = run_whatif_simulation(conn, "ws-e4-atten", atten_sc.id, target_node_id="orch-root")
            impacts = {c.node_id: c for c in atten_sim.cascade_impacts}

            ung_h1 = impacts["ag-unguarded"].propagated_impact_score
            sbx_h1 = impacts["ag-sandbox"].propagated_impact_score
            scp_h1 = impacts["ag-scoped"].propagated_impact_score
            both_h1 = impacts["ag-both"].propagated_impact_score
            ung_h2 = impacts["hop2-unguarded"].propagated_impact_score
            grd_h2 = impacts["hop2-guarded"].propagated_impact_score

            # Also check hop-2 incremental attenuation purely across the second hop ratio
            hop2_ratio_ung = ung_h2 / ung_h1 if ung_h1 else 0.0
            hop2_ratio_grd = grd_h2 / both_h1 if both_h1 else 0.0

            attenuation_measurements = [
                {
                    "comparison": "hop1_sandbox_vs_unguarded_secret_crossing",
                    "unguarded_score": ung_h1,
                    "guarded_score": sbx_h1,
                    "measured_attenuation_pp": round(ung_h1 - sbx_h1, 1),
                    "exploratory_threshold_pp": EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "meets_exploratory_threshold": round(ung_h1 - sbx_h1, 1) >= EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "controls_applied": impacts["ag-sandbox"].attenuating_controls,
                    "note": "secret(0.85)+boundary(0.10)=0.95 clamped to 0.92 unguarded vs 0.81 sandboxed -> 11.0 pp.",
                },
                {
                    "comparison": "hop1_scoped_permissions_vs_unguarded_secret_crossing",
                    "unguarded_score": ung_h1,
                    "guarded_score": scp_h1,
                    "measured_attenuation_pp": round(ung_h1 - scp_h1, 1),
                    "exploratory_threshold_pp": EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "meets_exploratory_threshold": round(ung_h1 - scp_h1, 1) >= EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "controls_applied": impacts["ag-scoped"].attenuating_controls,
                    "note": (
                        "Observed < 10.0 pp exploratory threshold: unguarded branch is upper-clamped at 0.92 (from 0.95) "
                        "while scoped -0.12 applies before clamp (0.95 - 0.12 = 0.83), yielding 92.0 - 83.0 = 9.0 pp."
                    ),
                },
                {
                    "comparison": "hop1_sandbox_plus_scoped_vs_unguarded_secret_crossing",
                    "unguarded_score": ung_h1,
                    "guarded_score": both_h1,
                    "measured_attenuation_pp": round(ung_h1 - both_h1, 1),
                    "exploratory_threshold_pp": EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "meets_exploratory_threshold": round(ung_h1 - both_h1, 1) >= EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "controls_applied": impacts["ag-both"].attenuating_controls,
                    "note": "Combined sandbox (-0.14) and scoped permission (-0.12) yield 0.69 transfer -> 23.0 pp.",
                },
                {
                    "comparison": "hop2_cumulative_guarded_vs_unguarded_pii_chain",
                    "unguarded_score": ung_h2,
                    "guarded_score": grd_h2,
                    "measured_attenuation_pp": round(ung_h2 - grd_h2, 1),
                    "exploratory_threshold_pp": EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "meets_exploratory_threshold": round(ung_h2 - grd_h2, 1) >= EXPLORATORY_ATTENUATION_THRESHOLD_PP,
                    "hop2_unguarded_transfer_ratio": _round4(hop2_ratio_ung),
                    "hop2_guarded_transfer_ratio": _round4(hop2_ratio_grd),
                    "controls_applied": impacts["hop2-guarded"].attenuating_controls,
                    "note": "Two consecutive guarded hops compress DB reach impact from hop-2 unguarded down to guarded floor.",
                },
            ]

            # 3. Mitigation ranking stability over 5 repeated runs on both topologies
            stability_checks: list[dict[str, Any]] = []
            for ws_id, sc_idx in [("ws-e4-mesh", 0), ("ws-e4-atten", 1)]:
                sc = get_available_scenarios(conn, ws_id)[sc_idx]
                run_rankings = []
                for _ in range(5):
                    s_run = run_whatif_simulation(conn, ws_id, sc.id)
                    run_rankings.append(
                        [
                            {
                                "rank": m.rank,
                                "action": m.action,
                                "target_component": m.target_component,
                                "estimated_resilience_gain": m.estimated_resilience_gain,
                                "estimated_exposure_reduction": m.estimated_exposure_reduction,
                            }
                            for m in s_run.ranked_mitigations
                        ]
                    )
                    clear_whatif_simulation(conn, ws_id)
                stability_checks.append(
                    {
                        "workspace_id": ws_id,
                        "scenario_code": sc.code,
                        "repeated_runs": 5,
                        "ranking_100_percent_identical": all(r == run_rankings[0] for r in run_rankings[1:]),
                        "ranked_mitigations": run_rankings[0],
                    }
                )

    return {
        "exploratory_attenuation_threshold_pp": EXPLORATORY_ATTENUATION_THRESHOLD_PP,
        "defense_layer_stresses": stress_results,
        "hop_level_cascade_attenuation": attenuation_measurements,
        "mitigation_ranking_stability": stability_checks,
    }


def run_e5_performance_scaling(
    warmup: int = 1,
    iterations: int = 10,
) -> dict[str, Any]:
    """Experiment E5: Latency scaling across 8, 16, 28, 48, 64 nodes (sparse and denser)."""
    sizes = [8, 16, 28, 48, 64]
    densities: list[Literal["sparse", "denser"]] = ["sparse", "denser"]
    benchmark_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="nexus_e5_") as tmpdir:
        db_file = Path(tmpdir) / "e5.db"
        initialize_and_seed_database(db_file)

        with connection_scope(db_file) as conn:
            for density in densities:
                for size in sizes:
                    arch = build_e5_scaling_architecture(size, density)
                    ws_id = f"ws-e5-{density}-{size}"
                    WorkspaceRepository.upsert_workspace(conn, ws_id, arch.name, "BENCH", arch)
                    sc = get_available_scenarios(conn, ws_id)[0]

                    def _run_once() -> tuple[float, float, float, float, Any, Any, Any]:
                        t0 = time.perf_counter()
                        analysis = analyze_architecture(arch)
                        t1 = time.perf_counter()
                        sl = evaluate_shadowleak(ws_id, arch, analysis)
                        t2 = time.perf_counter()
                        _defense = evaluate_defense_layers(conn, ws_id)
                        t3 = time.perf_counter()
                        sim = run_whatif_simulation(conn, ws_id, sc.id)
                        t4 = time.perf_counter()
                        clear_whatif_simulation(conn, ws_id)
                        return (
                            (t1 - t0) * 1000.0,
                            (t2 - t1) * 1000.0,
                            (t3 - t2) * 1000.0,
                            (t4 - t3) * 1000.0,
                            analysis,
                            sl,
                            sim,
                        )

                    for _ in range(warmup):
                        _run_once()

                    graph_samples: list[float] = []
                    sl_samples: list[float] = []
                    def_samples: list[float] = []
                    whatif_samples: list[float] = []
                    total_samples: list[float] = []
                    last_analysis = last_sl = last_sim = None

                    for _ in range(iterations):
                        g_ms, sl_ms, d_ms, w_ms, a_res, sl_res, sim_res = _run_once()
                        graph_samples.append(g_ms)
                        sl_samples.append(sl_ms)
                        def_samples.append(d_ms)
                        whatif_samples.append(w_ms)
                        total_samples.append(g_ms + sl_ms + d_ms + w_ms)
                        last_analysis, last_sl, last_sim = a_res, sl_res, sim_res

                    assert last_analysis is not None and last_sl is not None and last_sim is not None
                    bridges = identify_read_exfil_bridges(arch)

                    benchmark_rows.append(
                        {
                            "node_count": last_analysis.node_count,
                            "edge_count": last_analysis.edge_count,
                            "density_profile": density,
                            "warmup_runs": warmup,
                            "measured_iterations": iterations,
                            "latencies_ms": {
                                "graph_analysis": _summarize_latencies(graph_samples),
                                "shadowleak_analysis": _summarize_latencies(sl_samples),
                                "defense_evaluation": _summarize_latencies(def_samples),
                                "whatif_simulation": _summarize_latencies(whatif_samples),
                                "total_pipeline": _summarize_latencies(total_samples),
                            },
                            "structural_complexity_and_cutoffs": {
                                "sensitive_flow_paths_returned": len(last_analysis.sensitive_data_flow_paths),
                                "hit_sensitive_flow_return_cap_50": len(last_analysis.sensitive_data_flow_paths) >= 50,
                                "read_exfil_bridges_returned": len(bridges),
                                "hit_bridge_cap_24": len(bridges) >= 24,
                                "suppressed_redundant_count": last_sl.suppressed_redundant_count,
                                "cascade_nodes_reached": len(last_sim.cascade_impacts),
                                "spof_count": len(last_analysis.single_points_of_failure),
                            },
                        }
                    )

    return {
        "configuration": {
            "node_sizes": sizes,
            "density_profiles": densities,
            "warmup_runs": warmup,
            "measured_iterations": iterations,
            "percentile_method": "linear_interpolation",
        },
        "algorithmic_cutoffs_and_constraints": [
            "graph_engine.identify_sensitive_data_flow_paths: nx.all_simple_paths cutoff=min(max(|V|,2),8), discovery_cap=100, returned_cap=50.",
            "graph_engine.identify_read_exfil_bridges: tail nx.all_simple_paths cutoff=4, bridge_cap=24.",
            "whatif_engine._compute_cascade_propagation: BFS max_hops=5, min_propagated_impact=10.0.",
            "E5 denser fixture uses forward-ordered tier cross-links (j > i within lookahead <= 3) rather than unconstrained complete/cyclic k-cliques to prevent exponential combinatorial simple-path explosion.",
        ],
        "results": benchmark_rows,
    }


def collect_environment_metadata() -> dict[str, Any]:
    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "networkx_version": nx.__version__,
        "pydantic_version": pydantic.__version__,
        "sqlite_version": sqlite3.sqlite_version,
    }


def run_all_benchmarks(
    experiments: set[str] | None = None,
    warmup: int = 1,
    iterations: int = 10,
) -> dict[str, Any]:
    """Execute requested benchmark experiments (default all E1–E5) and return structured JSON."""
    selected = experiments or {"E1", "E2", "E3", "E4", "E5"}
    executed_at = datetime.now(UTC).isoformat()

    results_map: dict[str, Any] = {}
    if "E1" in selected:
        results_map["E1"] = run_e1_shadowleak_classification()
    if "E2" in selected:
        results_map["E2"] = run_e2_metadata_sensitivity()
    if "E3" in selected:
        results_map["E3"] = run_e3_whatif_simulation()
    if "E4" in selected:
        results_map["E4"] = run_e4_defense_and_mitigation()
    if "E5" in selected:
        results_map["E5"] = run_e5_performance_scaling(warmup=warmup, iterations=iterations)

    summary: dict[str, Any] = {}
    if "E1" in results_map:
        summary["E1"] = {
            "total_fixtures": results_map["E1"]["total_fixtures"],
            "binary_labelled_count": results_map["E1"]["binary_labelled_count"],
            "ambiguous_count": results_map["E1"]["ambiguous_count"],
            "architecture_level": results_map["E1"]["architecture_level_metrics"],
            "finding_level_original_strict": results_map["E1"]["finding_level_metrics"],
            "finding_level_adjudication": results_map["E1"]["finding_level_adjudication_summary"],
            "counterexample_count": len(results_map["E1"]["counterexamples"]),
        }
    if "E2" in results_map:
        summary["E2"] = {
            "total_mutations": results_map["E2"]["total_mutations_tested"],
            "strict_monotonic_held_count": results_map["E2"]["strict_monotonic_held_count"],
            "counterexample_count": results_map["E2"]["counterexample_count"],
        }
    if "E3" in results_map:
        e3 = results_map["E3"]
        summary["E3"] = {
            "scenario_runs_tested": len(e3["scenario_category_runs"]) + len(e3["seeded_workspace_scenario_runs"]),
            "repeatability_resilience_variance": e3["repeatability"]["resilience_delta_variance"],
            "residual_simulated_incidents": e3["clearing_and_baseline_recovery"]["residual_simulated_incidents"],
            "baseline_resilience_recovery_error": e3["clearing_and_baseline_recovery"]["resilience_recovery_error"],
        }
    if "E4" in results_map:
        e4 = results_map["E4"]
        summary["E4"] = {
            "attenuation_measurements": [
                {
                    "comparison": m["comparison"],
                    "measured_attenuation_pp": m["measured_attenuation_pp"],
                    "meets_exploratory_threshold": m["meets_exploratory_threshold"],
                }
                for m in e4["hop_level_cascade_attenuation"]
            ],
            "all_rankings_100_percent_stable": all(
                s["ranking_100_percent_identical"] for s in e4["mitigation_ranking_stability"]
            ),
        }
    if "E5" in results_map:
        e5 = results_map["E5"]
        summary["E5"] = {
            "timing_boundary_note": (
                "Each stage (graph_analysis, shadowleak_analysis, defense_evaluation, whatif_simulation) is timed "
                "individually over the measured iterations (clear_whatif_simulation runs outside whatif_simulation timing), "
                "separate from total_pipeline (sum of the 4 stages)."
            ),
            "per_configuration_stages_ms": {
                f"{row['density_profile']}_{row['node_count']}_nodes": {
                    "node_count": row["node_count"],
                    "edge_count": row["edge_count"],
                    **row["latencies_ms"],
                }
                for row in e5["results"]
            },
        }

    return {
        "schema_version": "stage9c.v1",
        "executed_at_utc": executed_at,
        "configuration": {
            "experiments_executed": sorted(selected),
            "e5_warmup_runs": warmup,
            "e5_measured_iterations": iterations,
            "exploratory_attenuation_threshold_pp": EXPLORATORY_ATTENUATION_THRESHOLD_PP,
            "isolation_mode": "temporary_sqlite_per_experiment",
            "determinism_note": "Zero stochastic RNG; deterministic fixtures, seeds, and engines.",
        },
        "environment": collect_environment_metadata(),
        "summary": summary,
        "experiments": results_map,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NEXUS-AI Stage 9C Reproducible Benchmark Runner")
    parser.add_argument(
        "--output",
        type=str,
        default=str(BENCHMARK_DIR / "results.json"),
        help="Output JSON file path (pass '-' or '--no-write' to skip file write).",
    )
    parser.add_argument("--no-write", action="store_true", help="Do not write output JSON file.")
    parser.add_argument("--warmup", type=int, default=1, help="Warm-up iterations for E5 (default: 1).")
    parser.add_argument("--iterations", type=int, default=10, help="Measured iterations for E5 (default: 10).")
    parser.add_argument(
        "--experiments",
        type=str,
        default="E1,E2,E3,E4,E5",
        help="Comma-separated subset of E1,E2,E3,E4,E5.",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress console summary.")
    args = parser.parse_args(argv)

    selected = {tok.strip().upper() for tok in args.experiments.split(",") if tok.strip()}
    payload = run_all_benchmarks(experiments=selected, warmup=args.warmup, iterations=args.iterations)

    if not args.no_write and args.output != "-":
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if not args.quiet:
        print(json.dumps({"executed_at_utc": payload["executed_at_utc"], "summary": payload["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
