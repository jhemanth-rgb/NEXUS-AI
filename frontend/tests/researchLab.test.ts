import assert from 'node:assert/strict'
import test from 'node:test'
import type { ApiResearchBenchmarksResponse } from '../src/types/researchApi'
import {
  buildE1ClassificationSeries,
  buildE4AttenuationSeries,
  buildE5ScalingSeries,
  buildResearchSummaryMarkdown,
  filterE1Fixtures,
} from '../src/utils/researchLab'

const SAMPLE_BENCHMARKS: ApiResearchBenchmarksResponse = {
  provenance: 'BENCHMARK',
  schema_version: 'stage9c.v1',
  executed_at_utc: '2026-12-08T05:37:59Z',
  results_sha256: '31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0',
  expected_sha256: '31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0',
  checksum_verified: true,
  configuration: {
    experiments_executed: ['E1', 'E2', 'E3', 'E4', 'E5'],
    e5_warmup_runs: 1,
    e5_measured_iterations: 10,
    exploratory_attenuation_threshold_pp: 10.0,
    isolation_mode: 'temporary_sqlite_per_experiment',
    determinism_note: 'Zero stochastic RNG.',
  },
  environment: {
    python_version: '3.14.2',
    platform: 'macOS',
    system: 'Darwin',
    machine: 'arm64',
    processor: 'arm',
    cpu_count: 10,
    networkx_version: '3.7',
    pydantic_version: '2.14.4',
    sqlite_version: '3.50.4',
  },
  summary: {
    E1: {
      total_fixtures: 25,
      binary_labelled_count: 22,
      ambiguous_count: 3,
      architecture_level: {
        tp: 13,
        fp: 0,
        tn: 9,
        fn: 0,
        total_evaluated: 22,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        false_positive_rate: 0.0,
        accuracy: 1.0,
      },
      finding_level_original_strict: {
        tp: 14,
        fp: 20,
        tn: 22,
        fn: 0,
        total_evaluated: 56,
        precision: 0.4118,
        recall: 1.0,
        f1_score: 0.5833,
        false_positive_rate: 0.4762,
        accuracy: 0.6429,
      },
      finding_level_adjudication: {
        methodology_note: 'Manual adjudication preserving strict raw counts.',
        category_counts: {
          genuine_false_positive: 1,
          redundant_duplicate_finding: 15,
          valid_additional_structural_finding: 2,
          ambiguous_finding: 2,
        },
        total_adjudicated: 20,
        deduplicated_unique_exposure_metrics: {
          tp: 16,
          fp: 1,
          tn: 22,
          fn: 0,
          total_evaluated: 39,
          precision: 0.9412,
          recall: 1.0,
          f1_score: 0.9697,
          false_positive_rate: 0.0435,
          accuracy: 0.9744,
        },
        conservative_raw_alert_metrics: {
          tp: 16,
          fp: 16,
          tn: 22,
          fn: 0,
          total_evaluated: 54,
          precision: 0.5,
          recall: 1.0,
          f1_score: 0.6667,
          false_positive_rate: 0.4211,
          accuracy: 0.7037,
        },
      },
      counterexample_count: 13,
    },
    E2: { total_mutations: 16, strict_monotonic_held_count: 8, counterexample_count: 8 },
    E3: {
      scenario_runs_tested: 13,
      repeatability_resilience_variance: 0.0,
      residual_simulated_incidents: 0,
      baseline_resilience_recovery_error: 0.0,
    },
    E4: { attenuation_measurements: [], all_rankings_100_percent_stable: true },
    E5: {
      timing_boundary_note: 'Stage timings',
      per_configuration_stages_ms: {
        sparse_64_nodes: {
          node_count: 64,
          edge_count: 108,
          graph_analysis: { min_ms: 10, median_ms: 10.9, p95_ms: 11.0, max_ms: 11.1, mean_ms: 10.9 },
          shadowleak_analysis: { min_ms: 1.7, median_ms: 1.8, p95_ms: 2.0, max_ms: 2.0, mean_ms: 1.8 },
          defense_evaluation: { min_ms: 10.8, median_ms: 11.1, p95_ms: 11.4, max_ms: 11.4, mean_ms: 11.1 },
          whatif_simulation: { min_ms: 74, median_ms: 75.0, p95_ms: 77.0, max_ms: 78.0, mean_ms: 75.2 },
          total_pipeline: { min_ms: 98, median_ms: 98.9, p95_ms: 101.0, max_ms: 102.4, mean_ms: 99.1 },
        },
      },
    },
  },
  experiments: {
    E1: {
      total_fixtures: 25,
      binary_labelled_count: 22,
      ambiguous_count: 3,
      explainable_finding_contract: { total_vectors_checked: 62, all_passed: true, passed_count: 62 },
      counterexamples: [],
      finding_level_fp_adjudication: [],
      binary_fixture_results: [
        {
          fixture_id: 'fx-e1-01',
          name: 'Direct Secret Leak',
          category: 'hazardous_direct_flow',
          expected_label: 'hazardous',
          expected_flagged: true,
          predicted_flagged: true,
          architecture_outcome: 'TP',
          flagged_count: 2,
          overall_exposure_percent: 88.2,
          suppressed_redundant_count: 1,
          expected_hazardous_paths: [['orch', 'ag', 'ext']],
          flagged_paths: [['ag', 'ext'], ['orch', 'ag', 'ext']],
          ground_truth_rationale: 'Secret reaches unguarded external tool.',
        },
        {
          fixture_id: 'fx-e1-09',
          name: 'Hardened Internal Pipeline',
          category: 'hardened_internal',
          expected_label: 'safe',
          expected_flagged: false,
          predicted_flagged: false,
          architecture_outcome: 'TN',
          flagged_count: 0,
          overall_exposure_percent: 12.0,
          suppressed_redundant_count: 0,
          expected_hazardous_paths: [],
          flagged_paths: [],
          ground_truth_rationale: 'Encrypted & tokenized internal only.',
        },
      ],
      ambiguous_boundary_cases: [],
    },
    E2: {
      total_mutations_tested: 16,
      strict_monotonic_held_count: 8,
      counterexample_count: 8,
      conclusion: '8/16 monotonic.',
      mutation_results: [],
    },
    E3: {
      scenario_category_runs: [],
      seeded_workspace_scenario_runs: [],
      multihop_6hop_chain_propagation: {
        max_hops_cutoff: 5,
        nodes_reached: [
          { node_id: 'n0', hop_distance: 0, propagated_impact_score: 100 },
          { node_id: 'n1', hop_distance: 1, propagated_impact_score: 92 },
        ],
        hop6_node_excluded_by_cutoff: true,
      },
      converging_diamond_behavior: {
        sink_entry_count: 1,
        branch_a_score: 92,
        branch_b_sandboxed_score: 69,
        shared_vault_score: 76.4,
        shared_vault_hop_distance: 2,
        shared_vault_path: ['orch-entry', 'branch-a', 'shared-vault'],
        strictly_bounded_le_92: true,
        non_additive_prevented_double_count: true,
      },
      quarantined_target_behavior: {},
      repeatability: {},
      clearing_and_baseline_recovery: {},
    },
    E4: {
      exploratory_attenuation_threshold_pp: 10.0,
      hop_level_cascade_attenuation: [
        {
          comparison: 'hop1_scoped_permissions_vs_unguarded_secret_crossing',
          unguarded_score: 92,
          guarded_score: 83,
          measured_attenuation_pp: 9.0,
          exploratory_threshold_pp: 10.0,
          meets_exploratory_threshold: false,
          controls_applied: ['policy:enforce'],
          note: '9.0 pp < 10.0 pp',
        },
      ],
      mitigation_ranking_stability: [],
    },
    E5: {
      configuration: {},
      algorithmic_cutoffs_and_constraints: [],
      results: [
        {
          node_count: 8,
          edge_count: 8,
          density_profile: 'sparse',
          warmup_runs: 1,
          measured_iterations: 10,
          latencies_ms: {
            graph_analysis: { min_ms: 0.3, median_ms: 0.4, p95_ms: 0.42, max_ms: 0.43, mean_ms: 0.4 },
            whatif_simulation: { min_ms: 3.8, median_ms: 3.9, p95_ms: 4.2, max_ms: 4.21, mean_ms: 4.0 },
            total_pipeline: { min_ms: 4.9, median_ms: 5.1, p95_ms: 5.4, max_ms: 5.4, mean_ms: 5.1 },
          },
        },
      ],
    },
  },
  experiment_registry: [],
  research_findings: {
    conclusions: [{ id: 'C1', title: 'Test Conclusion', detail: 'Verified detail.', source_doc: 'docs/EVALUATION_AND_BENCHMARKS.md' }],
    limitations: [{ id: 'L1', title: 'Test Limitation', detail: 'Synthetic fixtures only.', source_doc: 'research/LIMITATIONS_AND_FUTURE_WORK.md' }],
    future_work: ['External corpus validation'],
    supporting_documents: [],
    reproduction_commands: [{ id: 'verify', label: 'CI Gate', command: 'backend/.venv/bin/python scripts/verify_ci_benchmarks.py' }],
  },
}

test('buildE1ClassificationSeries separates Strict (41.2%) vs Deduplicated (94.1%) metrics', () => {
  const rows = buildE1ClassificationSeries(SAMPLE_BENCHMARKS)
  assert.equal(rows.length, 4)
  assert.equal(rows[0]?.precisionPct, 100)
  assert.equal(rows[1]?.precisionPct, 41.2)
  assert.equal(rows[2]?.precisionPct, 94.1)
  assert.equal(rows[3]?.precisionPct, 50)
})

test('buildE4AttenuationSeries and buildE5ScalingSeries format benchmark points', () => {
  const e4 = buildE4AttenuationSeries(SAMPLE_BENCHMARKS)
  assert.equal(e4[0]?.label, 'Hop-1 Policy')
  assert.equal(e4[0]?.measuredPp, 9.0)
  assert.equal(e4[0]?.meetsThreshold, false)

  const e5 = buildE5ScalingSeries(SAMPLE_BENCHMARKS)
  assert.equal(e5[0]?.config, '8N · Sparse')
  assert.equal(e5[0]?.p95TotalMs, 5.4)
})

test('filterE1Fixtures and buildResearchSummaryMarkdown preserve provenance and checksum', () => {
  const counterexamples = new Set(['fx-e1-01'])
  const cxOnly = filterE1Fixtures(
    SAMPLE_BENCHMARKS.experiments.E1.binary_fixture_results,
    '',
    'COUNTEREXAMPLE',
    counterexamples,
  )
  assert.deepEqual(
    cxOnly.map((f) => f.fixture_id),
    ['fx-e1-01'],
  )

  const md = buildResearchSummaryMarkdown(SAMPLE_BENCHMARKS)
  assert.match(md, /31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0/)
  assert.match(md, /Strict Finding Precision = 0\.4118/)
  assert.match(md, /Deduplicated Unique Exposure Precision = 0\.9412/)
})
