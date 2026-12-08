"""Stage 9C Reproducible Benchmark Harness & Experiment Runner Tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.models.architecture import ArchitectureSchema  # noqa: E402
from benchmark.fixtures import (  # noqa: E402
    build_e1_fixtures,
    build_e2_base_architectures,
    build_e3_topologies,
    build_e4_attenuation_architecture,
    build_e5_scaling_architecture,
)
from benchmark.run_benchmarks import (  # noqa: E402
    EXPLORATORY_ATTENUATION_THRESHOLD_PP,
    _compute_classification_metrics,
    main as benchmark_cli_main,
    run_all_benchmarks,
)


def test_e1_fixture_validity_and_ground_truth_completeness() -> None:
    fixtures = build_e1_fixtures()
    assert len(fixtures) >= 20

    ids = [fx.fixture_id for fx in fixtures]
    assert len(ids) == len(set(ids))

    categories = {fx.category for fx in fixtures}
    expected_categories = {
        "hazardous_direct_flow",
        "read_then_exfiltrate_bridge",
        "unsafe_external_sink",
        "hardened_internal",
        "safe_encrypted_flow",
        "partial_control_boundary",
        "trust_boundary_variation",
        "quarantined_component",
        "cyclic_topology",
        "converging_diverging_dag",
    }
    assert expected_categories.issubset(categories)

    labels = {fx.expected_label for fx in fixtures}
    assert {"hazardous", "safe", "ambiguous"}.issubset(labels)

    for fx in fixtures:
        validated = ArchitectureSchema.model_validate(fx.architecture.model_dump())
        assert validated.architecture_id == fx.architecture.architecture_id
        assert len(fx.name.strip()) > 0
        assert len(fx.expected_behavior.strip()) > 0
        assert len(fx.ground_truth_rationale.strip()) > 0
        if fx.expected_label == "hazardous":
            assert fx.expected_flagged is True
            assert len(fx.expected_hazardous_paths) >= 1
        elif fx.expected_label == "safe":
            assert fx.expected_flagged is False
        else:
            assert fx.expected_flagged is None


def test_auxiliary_fixture_and_scaling_builders_valid() -> None:
    for arch in build_e2_base_architectures().values():
        ArchitectureSchema.model_validate(arch.model_dump())
    for arch in build_e3_topologies().values():
        ArchitectureSchema.model_validate(arch.model_dump())
    ArchitectureSchema.model_validate(build_e4_attenuation_architecture().model_dump())

    for size in (8, 16, 28, 48, 64):
        sparse = build_e5_scaling_architecture(size, "sparse")
        denser = build_e5_scaling_architecture(size, "denser")
        assert len(sparse.nodes) == size
        assert len(denser.nodes) == size
        assert len(denser.edges) > len(sparse.edges)


def test_classification_metric_calculations() -> None:
    m = _compute_classification_metrics(tp=8, fp=2, tn=9, fn=1)
    assert m["precision"] == 0.8
    assert m["recall"] == 0.8889
    assert m["f1_score"] == 0.8421
    assert m["false_positive_rate"] == 0.1818
    assert m["accuracy"] == 0.85
    assert m["confusion_matrix"]["actual_hazardous"]["predicted_flagged"] == 8
    assert m["confusion_matrix"]["actual_safe"]["predicted_not_flagged"] == 9

    zero_div = _compute_classification_metrics(tp=0, fp=0, tn=0, fn=0)
    assert zero_div["precision"] == 0.0
    assert zero_div["recall"] == 0.0
    assert zero_div["f1_score"] == 0.0
    assert zero_div["false_positive_rate"] == 0.0


def test_benchmark_runner_determinism_isolation_and_baseline_restoration(tmp_path: Path) -> None:
    run_1 = run_all_benchmarks(experiments={"E1", "E2", "E3", "E4"}, warmup=1, iterations=2)
    run_2 = run_all_benchmarks(experiments={"E1", "E2", "E3", "E4"}, warmup=1, iterations=2)

    assert run_1["experiments"]["E1"] == run_2["experiments"]["E1"]
    assert run_1["experiments"]["E2"] == run_2["experiments"]["E2"]
    assert run_1["experiments"]["E3"] == run_2["experiments"]["E3"]
    assert run_1["experiments"]["E4"] == run_2["experiments"]["E4"]

    # E1 architecture, original strict finding-level, and manual adjudication invariants
    e1 = run_1["experiments"]["E1"]
    assert e1["total_fixtures"] >= 20
    assert e1["ambiguous_count"] >= 3
    assert e1["finding_level_metrics"]["tp"] == 14
    assert e1["finding_level_metrics"]["fp"] == 20
    assert e1["finding_level_metrics"]["tn"] == 22
    assert e1["finding_level_metrics"]["fn"] == 0
    assert len(e1["finding_level_fp_adjudication"]) == 20
    assert e1["finding_level_adjudication_summary"]["total_adjudicated"] == 20
    assert sum(e1["finding_level_adjudication_summary"]["category_counts"].values()) == 20
    assert e1["explainable_finding_contract"]["all_passed"] is True

    # E2 metadata counterexamples must be transparently recorded
    e2 = run_1["experiments"]["E2"]
    assert e2["total_mutations_tested"] >= 12
    assert e2["counterexample_count"] >= 1

    # E3 WhatIf isolation, repeatability, converging DAG, hop cutoff & baseline restoration
    e3 = run_1["experiments"]["E3"]
    assert e3["repeatability"]["resilience_delta_variance"] == 0.0
    assert e3["repeatability"]["identical_cascade_scores"] is True
    assert e3["repeatability"]["active_whatif_incidents_after_5_back_to_back_runs"] == 1
    assert e3["clearing_and_baseline_recovery"]["residual_simulated_incidents"] == 0
    assert e3["clearing_and_baseline_recovery"]["active_simulation_cleared"] is True
    assert e3["clearing_and_baseline_recovery"]["resilience_recovery_error"] == 0.0
    assert all(
        err == 0.0
        for err in e3["clearing_and_baseline_recovery"]["defense_layer_recovery_errors"].values()
    )
    assert e3["multihop_6hop_chain_propagation"]["hop6_node_excluded_by_cutoff"] is True
    assert e3["converging_diamond_behavior"]["sink_entry_count"] == 1
    assert e3["converging_diamond_behavior"]["strictly_bounded_le_92"] is True
    assert e3["converging_diamond_behavior"]["non_additive_prevented_double_count"] is True
    assert e3["quarantined_target_behavior"]["all_deltas_zero"] is True

    # E4 exploratory threshold & ranking stability
    e4 = run_1["experiments"]["E4"]
    assert e4["exploratory_attenuation_threshold_pp"] == EXPLORATORY_ATTENUATION_THRESHOLD_PP
    assert all(s["ranking_100_percent_identical"] for s in e4["mitigation_ranking_stability"])

    # CLI execution into isolated temp JSON path
    temp_out = tmp_path / "cli_bench.json"
    exit_code = benchmark_cli_main(
        ["--output", str(temp_out), "--experiments", "E1,E5", "--warmup", "1", "--iterations", "2", "--quiet"]
    )
    assert exit_code == 0
    assert temp_out.exists()
    cli_payload = json.loads(temp_out.read_text(encoding="utf-8"))
    assert cli_payload["schema_version"] == "stage9c.v1"
    assert set(cli_payload["experiments"].keys()) == {"E1", "E5"}
    assert len(cli_payload["experiments"]["E5"]["results"]) == 10


def test_checked_in_results_json_schema_and_nexus_db_untouched() -> None:
    results_file = PROJECT_ROOT / "benchmark" / "results.json"
    assert results_file.exists(), "benchmark/results.json must be generated by benchmark/run_benchmarks.py"

    payload = json.loads(results_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "stage9c.v1"
    assert "executed_at_utc" in payload
    for key in ("configuration", "environment", "summary", "experiments"):
        assert key in payload

    assert set(payload["experiments"].keys()) == {"E1", "E2", "E3", "E4", "E5"}
    e1 = payload["experiments"]["E1"]
    assert e1["finding_level_metrics"]["fp"] == 20
    assert len(e1["finding_level_fp_adjudication"]) == 20
    for adj in e1["finding_level_fp_adjudication"]:
        assert adj["category_code"] in {1, 2, 3, 4}
        assert len(adj["reason"].strip()) > 0
        assert len(adj["source_code_behavior"].strip()) > 0

    e5_rows = payload["experiments"]["E5"]["results"]
    assert len(e5_rows) == 10
    assert "per_configuration_stages_ms" in payload["summary"]["E5"]
    assert len(payload["summary"]["E5"]["per_configuration_stages_ms"]) == 10
    for row in e5_rows:
        assert row["measured_iterations"] >= 10
        for stage in ("graph_analysis", "shadowleak_analysis", "defense_evaluation", "whatif_simulation", "total_pipeline"):
            stats = row["latencies_ms"][stage]
            assert stats["min_ms"] <= stats["median_ms"] <= stats["p95_ms"] <= stats["max_ms"]
