import type {
  ApiBenchmarkE1FixtureResult,
  ApiResearchBenchmarksResponse,
} from '../types/researchApi'

export interface E1ComparisonChartRow {
  view: string
  precisionPct: number
  recallPct: number
  f1Pct: number
  fprPct: number
}

export interface E4AttenuationChartRow {
  label: string
  measuredPp: number
  thresholdPp: number
  meetsThreshold: boolean
}

export interface E5ScalingChartRow {
  config: string
  nodeCount: number
  density: 'sparse' | 'denser'
  medianTotalMs: number
  p95TotalMs: number
  whatifMedianMs: number
  graphMedianMs: number
}

export function buildE1ClassificationSeries(
  data: ApiResearchBenchmarksResponse,
): E1ComparisonChartRow[] {
  const e1 = data.summary.E1
  const arch = e1.architecture_level
  const strict = e1.finding_level_original_strict
  const dedup = e1.finding_level_adjudication.deduplicated_unique_exposure_metrics
  const conservative = e1.finding_level_adjudication.conservative_raw_alert_metrics

  const toPct = (v: number) => Number((v * 100).toFixed(1))

  return [
    {
      view: 'Architecture (n=22)',
      precisionPct: toPct(arch.precision),
      recallPct: toPct(arch.recall),
      f1Pct: toPct(arch.f1_score),
      fprPct: toPct(arch.false_positive_rate),
    },
    {
      view: 'Strict Finding (raw)',
      precisionPct: toPct(strict.precision),
      recallPct: toPct(strict.recall),
      f1Pct: toPct(strict.f1_score),
      fprPct: toPct(strict.false_positive_rate),
    },
    {
      view: 'Deduplicated Exposure',
      precisionPct: toPct(dedup.precision),
      recallPct: toPct(dedup.recall),
      f1Pct: toPct(dedup.f1_score),
      fprPct: toPct(dedup.false_positive_rate),
    },
    {
      view: 'Conservative Raw Alert',
      precisionPct: toPct(conservative.precision),
      recallPct: toPct(conservative.recall),
      f1Pct: toPct(conservative.f1_score),
      fprPct: toPct(conservative.false_positive_rate),
    },
  ]
}

export function buildE4AttenuationSeries(
  data: ApiResearchBenchmarksResponse,
): E4AttenuationChartRow[] {
  const threshold = data.experiments.E4.exploratory_attenuation_threshold_pp
  const shortLabel: Record<string, string> = {
    hop1_sandbox_vs_unguarded_secret_crossing: 'Hop-1 Sandbox',
    hop1_scoped_permissions_vs_unguarded_secret_crossing: 'Hop-1 Policy',
    hop1_sandbox_plus_scoped_vs_unguarded_secret_crossing: 'Hop-1 Combined',
    hop2_cumulative_guarded_vs_unguarded_pii_chain: 'Hop-2 Cumulative',
  }

  return data.experiments.E4.hop_level_cascade_attenuation.map((item) => ({
    label: shortLabel[item.comparison] ?? item.comparison,
    measuredPp: item.measured_attenuation_pp,
    thresholdPp: threshold,
    meetsThreshold: item.meets_exploratory_threshold,
  }))
}

export function buildE5ScalingSeries(
  data: ApiResearchBenchmarksResponse,
): E5ScalingChartRow[] {
  return data.experiments.E5.results.map((row) => ({
    config: `${row.node_count}N · ${row.density_profile === 'sparse' ? 'Sparse' : 'Denser'}`,
    nodeCount: row.node_count,
    density: row.density_profile,
    medianTotalMs: row.latencies_ms.total_pipeline?.median_ms ?? 0,
    p95TotalMs: row.latencies_ms.total_pipeline?.p95_ms ?? 0,
    whatifMedianMs: row.latencies_ms.whatif_simulation?.median_ms ?? 0,
    graphMedianMs: row.latencies_ms.graph_analysis?.median_ms ?? 0,
  }))
}

export function filterE1Fixtures(
  fixtures: ApiBenchmarkE1FixtureResult[],
  search: string,
  outcome: 'ALL' | 'TP' | 'FP' | 'TN' | 'FN' | 'COUNTEREXAMPLE',
  counterexampleIds: Set<string>,
): ApiBenchmarkE1FixtureResult[] {
  const q = search.trim().toLowerCase()
  return fixtures.filter((fx) => {
    if (outcome === 'COUNTEREXAMPLE') {
      if (!counterexampleIds.has(fx.fixture_id)) return false
    } else if (outcome !== 'ALL' && fx.architecture_outcome !== outcome) {
      return false
    }
    if (!q) return true
    return [fx.fixture_id, fx.name, fx.category, fx.expected_label, fx.ground_truth_rationale]
      .join(' ')
      .toLowerCase()
      .includes(q)
  })
}

export function buildResearchSummaryMarkdown(data: ApiResearchBenchmarksResponse): string {
  const e1 = data.summary.E1
  const e2 = data.summary.E2
  const e3 = data.summary.E3
  const e5 = data.summary.E5.per_configuration_stages_ms

  const lines: string[] = [
    '# NEXUS-AI Empirical Research & Benchmark Summary',
    '',
    `- **Schema Version:** \`${data.schema_version}\``,
    `- **Executed (UTC):** \`${data.executed_at_utc}\``,
    `- **Provenance:** \`${data.provenance}\``,
    `- **SHA-256:** \`${data.results_sha256}\` (${data.checksum_verified ? 'VERIFIED' : 'MISMATCH'})`,
    `- **Environment:** Python ${data.environment.python_version} · NetworkX ${data.environment.networkx_version} · Pydantic ${data.environment.pydantic_version} · ${data.environment.platform}`,
    '',
    '## Experiment Outcomes (E1-E5)',
    '',
    `- **E1 (Classification & Adjudication):** Architecture Precision/Recall = ${e1.architecture_level.precision} / ${e1.architecture_level.recall} (n=${e1.binary_labelled_count} binary, ${e1.ambiguous_count} ambiguous); Strict Finding Precision = ${e1.finding_level_original_strict.precision}; Deduplicated Unique Exposure Precision = ${e1.finding_level_adjudication.deduplicated_unique_exposure_metrics.precision}; Conservative Raw-Alert Precision = ${e1.finding_level_adjudication.conservative_raw_alert_metrics.precision}.`,
    `- **E2 (Monotonicity):** ${e2.strict_monotonic_held_count}/${e2.total_mutations} monotonic; ${e2.counterexample_count} documented counterexamples.`,
    `- **E3 (WhatIf Determinism & Isolation):** ${e3.scenario_runs_tested} runs; variance = ${e3.repeatability_resilience_variance}; residual simulated incidents after clear = ${e3.residual_simulated_incidents}; baseline recovery error = ${e3.baseline_resilience_recovery_error}.`,
    `- **E4 (Attenuation & Ranking Stability):** Rankings 100% stable = ${data.summary.E4.all_rankings_100_percent_stable}; scoped policy alone measured 9.0 pp (< 10.0 pp exploratory threshold) while sandbox, combined, and hop-2 cumulative achieved 11.0 pp, 23.0 pp, and 26.0 pp.`,
    `- **E5 (Scaling Latency):** 64-node sparse median = ${e5.sparse_64_nodes?.total_pipeline.median_ms ?? 'n/a'} ms; 64-node denser median = ${e5.denser_64_nodes?.total_pipeline.median_ms ?? 'n/a'} ms.`,
    '',
    '## Key Conclusions',
    ...data.research_findings.conclusions.map((c) => `- **${c.id} — ${c.title}:** ${c.detail}`),
    '',
    '## Documented Limitations',
    ...data.research_findings.limitations.map((l) => `- **${l.id} — ${l.title}:** ${l.detail}`),
    '',
    '## Reproducibility Commands',
    ...data.research_findings.reproduction_commands.map((r) => `- ${r.label}: \`${r.command}\``),
  ]

  return lines.join('\n')
}
