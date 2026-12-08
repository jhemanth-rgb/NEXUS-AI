export interface ApiBenchmarkMetricBlock {
  tp: number
  fp: number
  tn: number
  fn: number
  total_evaluated: number
  precision: number
  recall: number
  f1_score: number
  false_positive_rate: number
  accuracy: number
  excluded_redundant_duplicates?: number
  excluded_ambiguous_findings?: number
  scope_note?: string
}

export interface ApiBenchmarkE1FixtureResult {
  fixture_id: string
  name: string
  category: string
  expected_label: string
  expected_flagged: boolean
  predicted_flagged: boolean
  architecture_outcome: 'TP' | 'FP' | 'TN' | 'FN'
  flagged_count: number
  overall_exposure_percent: number
  suppressed_redundant_count: number
  expected_hazardous_paths: string[][]
  flagged_paths: string[][]
  ground_truth_rationale: string
}

export interface ApiBenchmarkE1AmbiguousCase {
  fixture_id: string
  name: string
  category: string
  expected_label: string
  predicted_flagged: boolean
  flagged_count: number
  overall_exposure_percent: number
  suppressed_redundant_count: number
  ground_truth_rationale: string
  interpretation: string
}

export interface ApiBenchmarkE1Counterexample {
  fixture_id: string
  architecture_outcome: string
  original_expected_paths: string[][]
  finding_level_fp: number
  finding_level_fp_reasons?: string[]
  finding_level_fn: number
  overall_exposure_percent: number
  explanation?: string
}

export interface ApiBenchmarkE1AdjudicationItem {
  adjudication_id: string
  fixture_id: string
  actual_flagged_path: string[]
  original_expected_paths: string[][]
  category_code: number
  category: string
  leak_risk_percent: number
  bridge_type: string
  reason: string
  source_code_behavior: string
}

export interface ApiBenchmarkE2MutationResult {
  family: string
  mutation_id: string
  description: string
  hypothesized_monotonic_expectation: string
  hypothesis_held: boolean
  before: Record<string, unknown>
  after: Record<string, unknown>
  deltas: Record<string, number>
  counterexample_explanation?: string | null
}

export interface ApiBenchmarkE3RunResult {
  workspace_id: string
  category: string
  scenario_code: string
  resilience_delta: number
  target_blast_radius_delta: number
  mean_blast_radius_delta: number
  privacy_exposure_delta: number
  cascading_affected_count: number
}

export interface ApiBenchmarkE4AttenuationItem {
  comparison: string
  unguarded_score: number
  guarded_score: number
  measured_attenuation_pp: number
  exploratory_threshold_pp: number
  meets_exploratory_threshold: boolean
  controls_applied: string[]
  note: string
}

export interface ApiBenchmarkStageStats {
  min_ms: number
  median_ms: number
  p95_ms: number
  max_ms: number
  mean_ms: number
}

export interface ApiBenchmarkE5ConfigResult {
  node_count: number
  edge_count: number
  density_profile: 'sparse' | 'denser'
  warmup_runs: number
  measured_iterations: number
  latencies_ms: Record<string, ApiBenchmarkStageStats>
  structural_complexity_and_cutoffs?: Record<string, unknown>
}

export interface ApiExperimentRegistryItem {
  id: 'E1' | 'E2' | 'E3' | 'E4' | 'E5'
  code: string
  hypothesis_id: string
  title: string
  hypothesis: string
  verdict: string
  outcome_status: 'PASSED' | 'PARTIAL' | 'COUNTEREXAMPLES'
  fixture_count: number
  methodology: string
  supporting_docs: string[]
  reproduce_command: string
}

export interface ApiResearchBenchmarksResponse {
  provenance: 'BENCHMARK'
  artifact_path?: string
  schema_version: string
  executed_at_utc: string
  results_sha256: string
  expected_sha256: string
  checksum_verified: boolean
  configuration: {
    experiments_executed: string[]
    e5_warmup_runs: number
    e5_measured_iterations: number
    exploratory_attenuation_threshold_pp: number
    isolation_mode: string
    determinism_note: string
  }
  environment: {
    python_version: string
    platform: string
    system: string
    machine: string
    processor: string
    cpu_count: number
    networkx_version: string
    pydantic_version: string
    sqlite_version: string
  }
  summary: {
    E1: {
      total_fixtures: number
      binary_labelled_count: number
      ambiguous_count: number
      architecture_level: ApiBenchmarkMetricBlock
      finding_level_original_strict: ApiBenchmarkMetricBlock
      finding_level_adjudication: {
        methodology_note: string
        category_counts: Record<string, number>
        total_adjudicated: number
        deduplicated_unique_exposure_metrics: ApiBenchmarkMetricBlock
        conservative_raw_alert_metrics: ApiBenchmarkMetricBlock
      }
      counterexample_count: number
    }
    E2: {
      total_mutations: number
      strict_monotonic_held_count: number
      counterexample_count: number
    }
    E3: {
      scenario_runs_tested: number
      repeatability_resilience_variance: number
      residual_simulated_incidents: number
      baseline_resilience_recovery_error: number
    }
    E4: {
      attenuation_measurements: Array<{
        comparison: string
        measured_attenuation_pp: number
        meets_exploratory_threshold: boolean
      }>
      all_rankings_100_percent_stable: boolean
    }
    E5: {
      timing_boundary_note: string
      per_configuration_stages_ms: Record<
        string,
        {
          node_count: number
          edge_count: number
          graph_analysis: ApiBenchmarkStageStats
          shadowleak_analysis: ApiBenchmarkStageStats
          defense_evaluation: ApiBenchmarkStageStats
          whatif_simulation: ApiBenchmarkStageStats
          total_pipeline: ApiBenchmarkStageStats
        }
      >
    }
  }
  experiments: {
    E1: {
      total_fixtures: number
      binary_labelled_count: number
      ambiguous_count: number
      explainable_finding_contract: {
        total_vectors_checked: number
        all_passed: boolean
        passed_count: number
      }
      counterexamples: ApiBenchmarkE1Counterexample[]
      finding_level_fp_adjudication: ApiBenchmarkE1AdjudicationItem[]
      binary_fixture_results: ApiBenchmarkE1FixtureResult[]
      ambiguous_boundary_cases: ApiBenchmarkE1AmbiguousCase[]
    }
    E2: {
      total_mutations_tested: number
      strict_monotonic_held_count: number
      counterexample_count: number
      conclusion: string
      mutation_results: ApiBenchmarkE2MutationResult[]
    }
    E3: {
      scenario_category_runs: ApiBenchmarkE3RunResult[]
      seeded_workspace_scenario_runs: ApiBenchmarkE3RunResult[]
      multihop_6hop_chain_propagation: {
        max_hops_cutoff: number
        nodes_reached: Array<{
          node_id: string
          hop_distance: number
          propagated_impact_score: number
        }>
        hop6_node_excluded_by_cutoff: boolean
      }
      converging_diamond_behavior: {
        sink_entry_count: number
        branch_a_score: number
        branch_b_sandboxed_score: number
        shared_vault_score: number
        shared_vault_hop_distance: number
        shared_vault_path: string[]
        strictly_bounded_le_92: boolean
        non_additive_prevented_double_count: boolean
      }
      quarantined_target_behavior: Record<string, unknown>
      repeatability: Record<string, unknown>
      clearing_and_baseline_recovery: Record<string, unknown>
    }
    E4: {
      exploratory_attenuation_threshold_pp: number
      hop_level_cascade_attenuation: ApiBenchmarkE4AttenuationItem[]
      mitigation_ranking_stability: Array<{
        workspace_id: string
        scenario_code: string
        repeated_runs: number
        ranking_100_percent_identical: boolean
      }>
    }
    E5: {
      configuration: Record<string, unknown>
      algorithmic_cutoffs_and_constraints: string[]
      results: ApiBenchmarkE5ConfigResult[]
    }
  }
  experiment_registry: ApiExperimentRegistryItem[]
  research_findings: {
    conclusions: Array<{ id: string; title: string; detail: string; source_doc: string }>
    limitations: Array<{ id: string; title: string; detail: string; source_doc: string }>
    future_work: string[]
    supporting_documents: Array<{ path: string; title: string }>
    reproduction_commands: Array<{ id: string; label: string; command: string }>
  }
}
