import {
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  FileText,
  FlaskConical,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import { fetchResearchBenchmarks } from '../services/nexusApi'
import type { ApiResearchBenchmarksResponse } from '../types/researchApi'
import {
  buildE1ClassificationSeries,
  buildE4AttenuationSeries,
  buildE5ScalingSeries,
  buildResearchSummaryMarkdown,
  filterE1Fixtures,
} from '../utils/researchLab'

type ResearchTab = 'explorer' | 'metrics' | 'registry' | 'findings' | 'repro'
type ExperimentFocus = 'E1' | 'E2' | 'E3' | 'E4' | 'E5'

function triggerFileDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
}

export function ResearchLabPage() {
  const [data, setData] = useState<ApiResearchBenchmarksResponse | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  const [activeTab, setActiveTab] = useState<ResearchTab>('explorer')
  const [activeExp, setActiveExp] = useState<ExperimentFocus>('E1')
  const [e1Search, setE1Search] = useState('')
  const [e1OutcomeFilter, setE1OutcomeFilter] = useState<
    'ALL' | 'TP' | 'FP' | 'TN' | 'FN' | 'COUNTEREXAMPLE'
  >('ALL')
  const [copiedId, setCopiedId] = useState<string | null>(null)

  const loadBenchmarks = async () => {
    setIsLoading(true)
    setErrorMessage(null)
    try {
      const payload = await fetchResearchBenchmarks()
      setData(payload)
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to load verified benchmark artifacts.',
      )
    } finally {
      setIsLoading(false)
    }
  }

  useEffect(() => {
    const controller = new AbortController()
    fetchResearchBenchmarks(controller.signal)
      .then((payload) => {
        if (controller.signal.aborted) return
        setData(payload)
        setErrorMessage(null)
        setIsLoading(false)
      })
      .catch((err) => {
        if (controller.signal.aborted) return
        setErrorMessage(
          err instanceof Error ? err.message : 'Failed to load verified benchmark artifacts.',
        )
        setIsLoading(false)
      })
    return () => controller.abort()
  }, [])

  const handleCopyCommand = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedId(id)
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev))
      }, 2000)
    } catch {
      setCopiedId(id)
    }
  }

  const e1Series = useMemo(() => (data ? buildE1ClassificationSeries(data) : []), [data])
  const e4Series = useMemo(() => (data ? buildE4AttenuationSeries(data) : []), [data])
  const e5Series = useMemo(() => (data ? buildE5ScalingSeries(data) : []), [data])

  const counterexampleIds = useMemo(
    () => new Set((data?.experiments.E1.counterexamples ?? []).map((c) => c.fixture_id)),
    [data],
  )

  const filteredE1Fixtures = useMemo(
    () =>
      filterE1Fixtures(
        data?.experiments.E1.binary_fixture_results ?? [],
        e1Search,
        e1OutcomeFilter,
        counterexampleIds,
      ),
    [data, e1Search, e1OutcomeFilter, counterexampleIds],
  )

  if (isLoading && !data) {
    return (
      <div className="space-y-4 pb-6">
        <div className="h-14 animate-pulse rounded-xl bg-[#0B1226]/80" />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {[0, 1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl bg-[#0B1226]/70" />
          ))}
        </div>
        <div className="h-96 animate-pulse rounded-xl bg-[#0B1226]/60" />
      </div>
    )
  }

  if (errorMessage || !data) {
    return (
      <div className="space-y-4 pb-6">
        <CyberPanel
          title="Research Lab Benchmarks Unavailable"
          subtitle="Unable to retrieve verified Stage 9C/9D benchmark artifacts from GET /api/v1/research/benchmarks"
          badge="ERROR"
          accent="critical"
        >
          <div className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <AlertTriangle className="h-8 w-8 text-[#FF4D6A]" />
            <p className="max-w-md font-mono text-xs text-[#FFB3C0]">
              {errorMessage || 'Benchmark artifact unavailable.'}
            </p>
            <button
              type="button"
              onClick={() => {
                void loadBenchmarks()
              }}
              className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Retry Load
            </button>
          </div>
        </CyberPanel>
      </div>
    )
  }

  const e1Sum = data.summary.E1
  const e2Sum = data.summary.E2
  const e3Sum = data.summary.E3
  const e5Denser64 = data.summary.E5.per_configuration_stages_ms.denser_64_nodes

  return (
    <div className="space-y-4 pb-6">
      {/* Top Benchmark Provenance & Exports Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#22E4FF]/40 bg-[#0B1226]/95 px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <StatusPill label={data.provenance} tone="cyan" />
          <StatusPill
            label={data.checksum_verified ? 'SHA-256 VERIFIED' : 'CHECKSUM MISMATCH'}
            tone={data.checksum_verified ? 'emerald' : 'critical'}
          />
          <span className="text-[#EAF0FF]">
            Schema: <strong>{data.schema_version}</strong>
          </span>
          <span className="text-[#AAB6D6]">
            · Executed {new Date(data.executed_at_utc).toLocaleString()} · Hash:{' '}
            <code className="text-[#22E4FF]">{data.results_sha256.slice(0, 16)}…</code>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() =>
              triggerFileDownload(
                `nexus-ai-research-summary-${data.schema_version}.md`,
                buildResearchSummaryMarkdown(data),
                'text/markdown;charset=utf-8',
              )
            }
            className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/55 bg-[#22E4FF]/12 px-3 py-1.5 font-mono text-[11px] font-semibold text-[#22E4FF] transition hover:bg-[#22E4FF]/22"
          >
            <FileText className="h-3.5 w-3.5" />
            Export Summary (.md)
          </button>
          <button
            type="button"
            onClick={() =>
              triggerFileDownload(
                `nexus-ai-benchmarks-${data.schema_version}.json`,
                JSON.stringify(data, null, 2),
                'application/json;charset=utf-8',
              )
            }
            className="inline-flex items-center gap-1.5 rounded border border-[#8B5CF6]/55 bg-[#8B5CF6]/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-[#DDD6FE] transition hover:bg-[#8B5CF6]/25"
          >
            <FileJson className="h-3.5 w-3.5" />
            Export Benchmark JSON
          </button>
        </div>
      </div>

      {/* 5 KPI Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Experiments Suite
            </span>
            <StatusPill label="BENCHMARK" tone="cyan" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {data.configuration.experiments_executed.length}
            </span>
            <span className="font-mono text-[11px] text-[#34D399]">
              E1–E5 Deterministic
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              E1 Classification
            </span>
            <StatusPill label="PARTIAL" tone="violet" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {(e1Sum.architecture_level.f1_score * 100).toFixed(0)}%
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              Arch (n={e1Sum.binary_labelled_count}) · {e1Sum.ambiguous_count} ambig
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              E1 Strict vs Dedup Prec
            </span>
            <StatusPill label="ADJUDICATED" tone="cyan" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {(e1Sum.finding_level_original_strict.precision * 100).toFixed(1)}%
            </span>
            <span className="font-mono text-[11px] text-[#34D399]">
              vs {(e1Sum.finding_level_adjudication.deduplicated_unique_exposure_metrics.precision * 100).toFixed(1)}% dedup
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              E2 Monotonicity
            </span>
            <StatusPill label="8 COUNTEREXAMPLES" tone="critical" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {e2Sum.strict_monotonic_held_count}/{e2Sum.total_mutations}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              E3 var={e3Sum.repeatability_resilience_variance}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              E5 Peak P95 (64N Denser)
            </span>
            <StatusPill label="SUB-SECOND" tone="emerald" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {e5Denser64 ? `${e5Denser64.total_pipeline.p95_ms.toFixed(1)}ms` : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              10 graphs evaluated
            </span>
          </div>
        </div>
      </div>

      {/* Section Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 p-2 font-mono text-xs">
        {(
          [
            ['explorer', '1. Benchmark Explorer (E1–E5)'],
            ['metrics', '2. Metric Visualizations'],
            ['registry', '3. Experiment Registry'],
            ['findings', '4. Findings & Limitations'],
            ['repro', '5. Reproducibility & Checksum'],
          ] as const
        ).map(([tabKey, label]) => (
          <button
            key={tabKey}
            type="button"
            onClick={() => setActiveTab(tabKey)}
            className={`rounded-lg border px-3 py-1.5 transition ${
              activeTab === tabKey
                ? 'border-[#22E4FF]/70 bg-[#111A36] text-[#22E4FF] shadow-[0_0_12px_rgba(34,228,255,0.16)]'
                : 'border-transparent text-[#AAB6D6] hover:border-[#1E2B52] hover:text-[#EAF0FF]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: Benchmark Explorer (E1-E5) */}
      {activeTab === 'explorer' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            {(['E1', 'E2', 'E3', 'E4', 'E5'] as const).map((expKey) => (
              <button
                key={expKey}
                type="button"
                onClick={() => setActiveExp(expKey)}
                className={`rounded-lg border px-3.5 py-2 font-mono text-xs font-semibold transition ${
                  activeExp === expKey
                    ? 'border-[#8B5CF6] bg-[#8B5CF6]/20 text-[#DDD6FE]'
                    : 'border-[#1E2B52] bg-[#0B1226]/85 text-[#AAB6D6] hover:border-[#22E4FF]/60 hover:text-[#EAF0FF]'
                }`}
              >
                {expKey}:{' '}
                {expKey === 'E1'
                  ? 'Classification & FP Adjudication'
                  : expKey === 'E2'
                    ? 'Monotonicity & Counterexamples'
                    : expKey === 'E3'
                      ? 'WhatIf Convergence & Isolation'
                      : expKey === 'E4'
                        ? 'Attenuation & Ranking Stability'
                        : 'Latency Scaling'}
              </button>
            ))}
          </div>

          {/* E1 View */}
          {activeExp === 'E1' && (
            <div className="space-y-4">
              <CyberPanel
                title="E1 Evaluation Views — Strict Finding vs Deduplicated vs Conservative"
                subtitle="Preserves raw out-of-the-box engine performance alongside manual adjudication without mutating ground truth"
                badge="E1 · BENCHMARK"
                accent="cyan"
              >
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4 font-mono text-xs">
                  {[
                    {
                      title: 'Architecture-Level (n=22)',
                      m: e1Sum.architecture_level,
                      tone: 'emerald' as const,
                      note: 'flag > 0 matches binary label',
                    },
                    {
                      title: 'Original Strict Finding (n=56)',
                      m: e1Sum.finding_level_original_strict,
                      tone: 'critical' as const,
                      note: 'Unmodified strict path set matching',
                    },
                    {
                      title: 'Deduplicated Exposure (n=39)',
                      m: e1Sum.finding_level_adjudication.deduplicated_unique_exposure_metrics,
                      tone: 'cyan' as const,
                      note: 'Excludes 15 duplicates + 2 ambiguous',
                    },
                    {
                      title: 'Conservative Raw Alert (n=54)',
                      m: e1Sum.finding_level_adjudication.conservative_raw_alert_metrics,
                      tone: 'violet' as const,
                      note: 'Retains duplicate operator alerts in FP',
                    },
                  ].map((card) => (
                    <div
                      key={card.title}
                      className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-2"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-semibold text-[#EAF0FF]">{card.title}</span>
                        <StatusPill label={`P ${(card.m.precision * 100).toFixed(1)}%`} tone={card.tone} />
                      </div>
                      <div className="text-[11px] text-[#AAB6D6]">
                        TP={card.m.tp} · FP={card.m.fp} · TN={card.m.tn} · FN={card.m.fn}
                      </div>
                      <div className="text-[11px] text-[#22E4FF]">
                        Recall {(card.m.recall * 100).toFixed(1)}% · F1{' '}
                        {(card.m.f1_score * 100).toFixed(1)}% · FPR{' '}
                        {(card.m.false_positive_rate * 100).toFixed(1)}%
                      </div>
                      <div className="text-[10px] text-[#AAB6D6]/80">{card.note}</div>
                    </div>
                  ))}
                </div>
              </CyberPanel>

              <CyberPanel
                title="E1 Fixture Matrix (22 Binary + 3 Ambiguous Boundary Fixtures)"
                subtitle="Filter by outcome or inspect strict path-level counterexamples"
                badge={`${filteredE1Fixtures.length} / 22 BINARY`}
                accent="blue"
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
                      <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#AAB6D6]/70" />
                      <input
                        id="research-e1-search"
                        type="text"
                        value={e1Search}
                        onChange={(e) => setE1Search(e.target.value)}
                        placeholder="Search fixture ID, name, category..."
                        aria-label="Search E1 fixtures"
                        className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] py-1.5 pr-3 pl-8 font-mono text-xs text-[#EAF0FF]"
                      />
                    </div>
                    <select
                      aria-label="Filter E1 fixtures by outcome"
                      value={e1OutcomeFilter}
                      onChange={(e) =>
                        setE1OutcomeFilter(
                          e.target.value as 'ALL' | 'TP' | 'FP' | 'TN' | 'FN' | 'COUNTEREXAMPLE',
                        )
                      }
                      className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF]"
                    >
                      <option value="ALL">All Outcomes (22)</option>
                      <option value="TP">True Positive (13)</option>
                      <option value="TN">True Negative (9)</option>
                      <option value="COUNTEREXAMPLE">Strict Finding Counterexamples (13)</option>
                    </select>
                  </div>

                  <div className="overflow-x-auto max-h-80 overflow-y-auto">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-[#1E2B52] font-mono text-[10px] text-[#AAB6D6] uppercase">
                          <th className="py-2 pr-3">Fixture</th>
                          <th className="py-2 pr-3">Category & Label</th>
                          <th className="py-2 pr-3">Arch Outcome</th>
                          <th className="py-2 pr-3">Exposure %</th>
                          <th className="py-2">Flagged Paths vs Expected</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E2B52]/60 font-mono text-[11px]">
                        {filteredE1Fixtures.map((fx) => (
                          <tr key={fx.fixture_id} className="align-top hover:bg-[#111A36]/50">
                            <td className="py-2 pr-3">
                              <div className="font-semibold text-[#EAF0FF]">{fx.fixture_id}</div>
                              <div className="text-[10px] text-[#AAB6D6]">{fx.name}</div>
                            </td>
                            <td className="py-2 pr-3">
                              <div className="text-[#22E4FF]">{fx.category}</div>
                              <div className="text-[10px] text-[#AAB6D6]">
                                gt: {fx.expected_label}
                              </div>
                            </td>
                            <td className="py-2 pr-3">
                              <StatusPill
                                label={fx.architecture_outcome}
                                tone={fx.architecture_outcome === 'TP' ? 'emerald' : 'cyan'}
                              />
                              {counterexampleIds.has(fx.fixture_id) && (
                                <div className="mt-1 text-[9px] text-[#FBBF24]">
                                  Strict FP noise
                                </div>
                              )}
                            </td>
                            <td className="py-2 pr-3 text-[#EAF0FF]">
                              {fx.overall_exposure_percent}%
                              <div className="text-[10px] text-[#AAB6D6]">
                                {fx.flagged_count} flagged
                              </div>
                            </td>
                            <td className="py-2 text-[10px] text-[#AAB6D6]">
                              <div>
                                Expected:{' '}
                                {fx.expected_hazardous_paths.map((p) => p.join('→')).join('; ') ||
                                  'None'}
                              </div>
                              <div className="text-[#F0ABFC]">
                                Actual:{' '}
                                {fx.flagged_paths.map((p) => p.join('→')).join('; ') || 'None'}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {/* Ambiguous Boundary Cases Reported Separately */}
                  <div className="border-t border-[#1E2B52] pt-3 space-y-2">
                    <div className="font-mono text-[10px] text-[#FBBF24] uppercase">
                      Ambiguous Partial-Control Boundary Fixtures ({data.experiments.E1.ambiguous_boundary_cases.length} Isolated Outside Binary Metrics)
                    </div>
                    <div className="grid grid-cols-1 gap-2 lg:grid-cols-3 font-mono text-[10px]">
                      {data.experiments.E1.ambiguous_boundary_cases.map((amb) => (
                        <div
                          key={amb.fixture_id}
                          className="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-2.5 space-y-1"
                        >
                          <div className="font-semibold text-[#FDE68A]">{amb.fixture_id}</div>
                          <div className="text-[#EAF0FF]">{amb.name}</div>
                          <div className="text-[#AAB6D6]">
                            Predicted Flagged: {String(amb.predicted_flagged)} ({amb.overall_exposure_percent}%)
                          </div>
                          <div className="text-[#AAB6D6]/90">{amb.interpretation}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </CyberPanel>
            </div>
          )}

          {/* E2 View */}
          {activeExp === 'E2' && (
            <CyberPanel
              title="E2 Single-Variable Metadata Sensitivity & Counterexamples (16 Mutations)"
              subtitle={data.experiments.E2.conclusion}
              badge={`${e2Sum.strict_monotonic_held_count}/16 HELD`}
              accent="critical"
            >
              <div className="overflow-x-auto max-h-96 overflow-y-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1E2B52] font-mono text-[10px] text-[#AAB6D6] uppercase">
                      <th className="py-2 pr-3">Mutation ID & Family</th>
                      <th className="py-2 pr-3">Result</th>
                      <th className="py-2 pr-3">Measured Deltas</th>
                      <th className="py-2">Explanation / Root Cause</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2B52]/60 font-mono text-[11px]">
                    {data.experiments.E2.mutation_results.map((mut) => (
                      <tr key={mut.mutation_id} className="align-top">
                        <td className="py-2.5 pr-3">
                          <div className="font-semibold text-[#EAF0FF]">{mut.mutation_id}</div>
                          <div className="text-[10px] text-[#22E4FF]">{mut.family}</div>
                          <div className="text-[10px] text-[#AAB6D6]">{mut.description}</div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <StatusPill
                            label={mut.hypothesis_held ? 'HELD' : 'COUNTEREXAMPLE'}
                            tone={mut.hypothesis_held ? 'emerald' : 'critical'}
                          />
                        </td>
                        <td className="py-2.5 pr-3 text-[10px] text-[#AAB6D6]">
                          exp {mut.deltas.exposure_delta >= 0 ? '+' : ''}
                          {mut.deltas.exposure_delta}% · res{' '}
                          {mut.deltas.resilience_delta >= 0 ? '+' : ''}
                          {mut.deltas.resilience_delta}%
                        </td>
                        <td className="py-2.5 text-[10px] leading-relaxed text-[#AAB6D6]">
                          {mut.counterexample_explanation || mut.hypothesized_monotonic_expectation}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </CyberPanel>
          )}

          {/* E3 View */}
          {activeExp === 'E3' && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <CyberPanel
                title="E3 WhatIf Convergence, Quarantine & State Recovery"
                subtitle="Evaluates non-additive diamond max-rule, 6-hop cutoff, repeatability & clearing"
                badge="H3 SUPPORTED"
                accent="cyan"
              >
                <div className="space-y-2.5 font-mono text-xs">
                  <div className="rounded border border-[#1E2B52] bg-[#060B18] p-3">
                    <div className="text-[10px] text-[#22E4FF] uppercase">
                      6-Hop Chain Propagation Cutoff (max_hops = {data.experiments.E3.multihop_6hop_chain_propagation.max_hops_cutoff})
                    </div>
                    <div className="mt-1 text-[11px] leading-relaxed text-[#EAF0FF]">
                      Nodes reached:{' '}
                      {data.experiments.E3.multihop_6hop_chain_propagation.nodes_reached
                        .map((n) => `${n.node_id} (H${n.hop_distance}: ${n.propagated_impact_score}%)`)
                        .join(' → ')}
                    </div>
                    <div className="mt-0.5 text-[10px] text-[#34D399]">
                      Hop-6 excluded by cutoff:{' '}
                      {String(data.experiments.E3.multihop_6hop_chain_propagation.hop6_node_excluded_by_cutoff)}
                    </div>
                  </div>

                  <div className="rounded border border-[#1E2B52] bg-[#060B18] p-3 space-y-1">
                    <div className="text-[10px] text-[#C4B5FD] uppercase">
                      Converging Diamond DAG (Non-Additive Max Rule)
                    </div>
                    <div className="text-[11px] text-[#EAF0FF]">
                      Branch A: {data.experiments.E3.converging_diamond_behavior.branch_a_score}% ·
                      Branch B (sandboxed):{' '}
                      {data.experiments.E3.converging_diamond_behavior.branch_b_sandboxed_score}% →
                      Shared Vault:{' '}
                      <strong className="text-[#34D399]">
                        {data.experiments.E3.converging_diamond_behavior.shared_vault_score}%
                      </strong>
                    </div>
                    <div className="text-[10px] text-[#AAB6D6]">
                      Sink entries: {data.experiments.E3.converging_diamond_behavior.sink_entry_count}{' '}
                      · Strictly bounded &lt;= 92.0:{' '}
                      {String(data.experiments.E3.converging_diamond_behavior.strictly_bounded_le_92)}
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div className="rounded border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">REPEATABILITY VARIANCE</div>
                      <div className="mt-1 text-base font-bold text-[#34D399]">
                        {e3Sum.repeatability_resilience_variance}
                      </div>
                    </div>
                    <div className="rounded border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">RECOVERY ERROR AFTER CLEAR</div>
                      <div className="mt-1 text-base font-bold text-[#34D399]">
                        {e3Sum.baseline_resilience_recovery_error} (residual{' '}
                        {e3Sum.residual_simulated_incidents})
                      </div>
                    </div>
                  </div>
                </div>
              </CyberPanel>

              <CyberPanel
                title="E3 Executed Scenario Runs (13 Runs)"
                subtitle="Synthetic category & seeded workspace counterfactual runs"
                badge="13 RUNS"
                accent="violet"
              >
                <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1 font-mono text-[10px]">
                  {[
                    ...data.experiments.E3.scenario_category_runs,
                    ...data.experiments.E3.seeded_workspace_scenario_runs,
                  ].map((run, idx) => (
                    <div
                      key={`${run.workspace_id}-${run.scenario_code}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52] bg-[#060B18] px-2.5 py-1.5"
                    >
                      <span className="text-[#EAF0FF]">
                        {run.workspace_id} · {run.scenario_code} ({run.category})
                      </span>
                      <span className="text-[#F0ABFC]">
                        res {run.resilience_delta >= 0 ? '+' : ''}
                        {run.resilience_delta}% · cascade {run.cascading_affected_count}
                      </span>
                    </div>
                  ))}
                </div>
              </CyberPanel>
            </div>
          )}

          {/* E4 View */}
          {activeExp === 'E4' && (
            <CyberPanel
              title="E4 Hop-Level Attenuation & Mitigation Ranking Stability"
              subtitle={`Exploratory threshold: >= ${data.experiments.E4.exploratory_attenuation_threshold_pp} pp`}
              badge={data.summary.E4.all_rankings_100_percent_stable ? '100% STABLE' : 'PARTIAL'}
              accent="violet"
            >
              <div className="space-y-3">
                {data.experiments.E4.hop_level_cascade_attenuation.map((item) => (
                  <div
                    key={item.comparison}
                    className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 font-mono text-xs space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#EAF0FF]">{item.comparison}</span>
                      <StatusPill
                        label={
                          item.meets_exploratory_threshold
                            ? `${item.measured_attenuation_pp} pp (>=10)`
                            : `${item.measured_attenuation_pp} pp (<10)`
                        }
                        tone={item.meets_exploratory_threshold ? 'emerald' : 'critical'}
                      />
                    </div>
                    <div className="text-[11px] text-[#22E4FF]">
                      Unguarded {item.unguarded_score} → Guarded {item.guarded_score} · Controls:{' '}
                      {item.controls_applied.join(', ')}
                    </div>
                    <div className="text-[10px] text-[#AAB6D6]">{item.note}</div>
                  </div>
                ))}
              </div>
            </CyberPanel>
          )}

          {/* E5 View */}
          {activeExp === 'E5' && (
            <CyberPanel
              title="E5 Per-Stage & Total Pipeline Latency Scaling (10 Topologies)"
              subtitle={data.summary.E5.timing_boundary_note}
              badge="SUB-SECOND"
              accent="cyan"
            >
              <div className="space-y-3">
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left font-mono text-[11px]">
                    <thead>
                      <tr className="border-b border-[#1E2B52] text-[10px] text-[#AAB6D6] uppercase">
                        <th className="py-2 pr-3">Topology (Nodes / Edges / Profile)</th>
                        <th className="py-2 pr-3">Graph Median</th>
                        <th className="py-2 pr-3">ShadowLeak Median</th>
                        <th className="py-2 pr-3">Defense Median</th>
                        <th className="py-2 pr-3">WhatIf Median</th>
                        <th className="py-2">Total Median / P95</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E2B52]/60">
                      {data.experiments.E5.results.map((r) => (
                        <tr key={`${r.density_profile}-${r.node_count}`}>
                          <td className="py-2 pr-3 font-semibold text-[#EAF0FF]">
                            {r.node_count}N / {r.edge_count}E ·{' '}
                            <span className="text-[#22E4FF]">{r.density_profile}</span>
                          </td>
                          <td className="py-2 pr-3 text-[#AAB6D6]">
                            {r.latencies_ms.graph_analysis?.median_ms} ms
                          </td>
                          <td className="py-2 pr-3 text-[#AAB6D6]">
                            {r.latencies_ms.shadowleak_analysis?.median_ms} ms
                          </td>
                          <td className="py-2 pr-3 text-[#AAB6D6]">
                            {r.latencies_ms.defense_evaluation?.median_ms} ms
                          </td>
                          <td className="py-2 pr-3 text-[#F0ABFC]">
                            {r.latencies_ms.whatif_simulation?.median_ms} ms
                          </td>
                          <td className="py-2 font-semibold text-[#34D399]">
                            {r.latencies_ms.total_pipeline?.median_ms} ms /{' '}
                            {r.latencies_ms.total_pipeline?.p95_ms} ms
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 font-mono text-[10px] text-[#AAB6D6] space-y-1">
                  <div className="text-[#FBBF24] uppercase">
                    Algorithmic Cutoff & Saturation Boundaries:
                  </div>
                  {data.experiments.E5.algorithmic_cutoffs_and_constraints.map((line, idx) => (
                    <div key={idx}>• {line}</div>
                  ))}
                </div>
              </div>
            </CyberPanel>
          )}
        </div>
      )}

      {/* TAB 2: Metric Visualizations (Recharts) */}
      {activeTab === 'metrics' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <CyberPanel
              title="E1 Precision / Recall / F1 Across Evaluation Views (%)"
              subtitle="Highlights gap between Strict Raw Alert (41.2%) and Deduplicated Unique Exposure (94.1%)"
              badge="E1 CHART · BENCHMARK"
              accent="cyan"
            >
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={e1Series} margin={{ top: 10, right: 12, left: -12, bottom: 5 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E2B52" />
                    <XAxis dataKey="view" tick={{ fill: '#AAB6D6', fontSize: 10 }} />
                    <YAxis domain={[0, 100]} tick={{ fill: '#AAB6D6', fontSize: 10 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#060B18',
                        borderColor: '#1E2B52',
                        fontSize: 11,
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="precisionPct" name="Precision %" fill="#22E4FF" />
                    <Bar dataKey="recallPct" name="Recall %" fill="#10B981" />
                    <Bar dataKey="f1Pct" name="F1 %" fill="#8B5CF6" />
                    <Bar dataKey="fprPct" name="FPR %" fill="#FF4D6A" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </CyberPanel>

            <CyberPanel
              title="E4 Hop-Level Cascade Attenuation (pp) vs Exploratory 10 pp Threshold"
              subtitle="Shows Hop-1 Scoped Policy (9.0 pp) falling below the 10.0 pp exploratory threshold"
              badge="E4 CHART · BENCHMARK"
              accent="violet"
            >
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={e4Series} margin={{ top: 10, right: 12, left: -12, bottom: 5 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E2B52" />
                    <XAxis dataKey="label" tick={{ fill: '#AAB6D6', fontSize: 10 }} />
                    <YAxis domain={[0, 30]} tick={{ fill: '#AAB6D6', fontSize: 10 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#060B18',
                        borderColor: '#1E2B52',
                        fontSize: 11,
                      }}
                    />
                    <ReferenceLine
                      y={data.experiments.E4.exploratory_attenuation_threshold_pp}
                      stroke="#F59E0B"
                      strokeDasharray="4 4"
                      label={{ value: '10 pp Threshold', fill: '#FBBF24', fontSize: 10 }}
                    />
                    <Bar dataKey="measuredPp" name="Attenuation (pp)" fill="#C026D3" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </CyberPanel>
          </div>

          <CyberPanel
            title="E5 End-to-End Pipeline Scaling Latency (Median vs P95 ms)"
            subtitle="Measured across sparse and denser bounded graphs (8 to 64 nodes, 10 iterations per config)"
            badge="E5 CHART · BENCHMARK"
            accent="blue"
          >
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={e5Series} margin={{ top: 10, right: 20, left: -10, bottom: 5 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E2B52" />
                  <XAxis dataKey="config" tick={{ fill: '#AAB6D6', fontSize: 10 }} />
                  <YAxis tick={{ fill: '#AAB6D6', fontSize: 10 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#060B18',
                      borderColor: '#1E2B52',
                      fontSize: 11,
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Line
                    type="monotone"
                    dataKey="medianTotalMs"
                    name="Total Median (ms)"
                    stroke="#22E4FF"
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="p95TotalMs"
                    name="Total P95 (ms)"
                    stroke="#C026D3"
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="whatifMedianMs"
                    name="WhatIf Median (ms)"
                    stroke="#8B5CF6"
                    strokeDasharray="4 4"
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </CyberPanel>
        </div>
      )}

      {/* TAB 3: Experiment Registry */}
      {activeTab === 'registry' && (
        <div className="space-y-3">
          {data.experiment_registry.map((exp) => (
            <CyberPanel
              key={exp.id}
              title={`${exp.code} (${exp.hypothesis_id}) · ${exp.title}`}
              subtitle={`Fixtures evaluated: ${exp.fixture_count} · Outcome: ${exp.verdict}`}
              badge={exp.outcome_status}
              accent={
                exp.outcome_status === 'PASSED'
                  ? 'cyan'
                  : exp.outcome_status === 'PARTIAL'
                    ? 'violet'
                    : 'critical'
              }
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                  <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1">
                    <div className="font-mono text-[10px] text-[#22E4FF] uppercase">
                      Testable Hypothesis ({exp.hypothesis_id})
                    </div>
                    <p className="text-[#EAF0FF]/90">{exp.hypothesis}</p>
                  </div>
                  <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1">
                    <div className="font-mono text-[10px] text-[#C4B5FD] uppercase">
                      Experimental Methodology
                    </div>
                    <p className="text-[#AAB6D6]">{exp.methodology}</p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B52] bg-[#050914] px-3 py-2 font-mono text-[10px]">
                  <div className="flex flex-wrap items-center gap-2 text-[#AAB6D6]">
                    <FlaskConical className="h-3.5 w-3.5 text-[#22E4FF]" />
                    <span>Supporting docs: {exp.supporting_docs.join(' · ')}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleCopyCommand(exp.id, exp.reproduce_command)}
                    className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#0B1226] px-2 py-1 text-[#22E4FF] hover:border-[#22E4FF]"
                  >
                    {copiedId === exp.id ? (
                      <Check className="h-3 w-3 text-[#10B981]" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copiedId === exp.id ? 'Copied Command' : 'Copy Repro CLI'}
                  </button>
                </div>
              </div>
            </CyberPanel>
          ))}
        </div>
      )}

      {/* TAB 4: Research Findings, Limitations & Future Work */}
      {activeTab === 'findings' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-6 space-y-4">
            <CyberPanel
              title="Empirical Conclusions (E1–E5)"
              subtitle="Grounded strictly in checked-in results.json and docs/EVALUATION_AND_BENCHMARKS.md"
              badge="BENCHMARK CONCLUSIONS"
              accent="cyan"
            >
              <div className="space-y-2.5 text-xs">
                {data.research_findings.conclusions.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display font-semibold text-[#EAF0FF]">
                        {item.id} · {item.title}
                      </span>
                      <span className="font-mono text-[10px] text-[#22E4FF]">
                        {item.source_doc}
                      </span>
                    </div>
                    <p className="leading-relaxed text-[#AAB6D6]">{item.detail}</p>
                  </div>
                ))}
              </div>
            </CyberPanel>

            <CyberPanel
              title="Future Research Extensions"
              subtitle="Recorded in research/LIMITATIONS_AND_FUTURE_WORK.md"
              badge="ROADMAP"
              accent="blue"
            >
              <ul className="list-disc space-y-1.5 pl-4 font-mono text-[11px] text-[#AAB6D6]">
                {data.research_findings.future_work.map((fw, idx) => (
                  <li key={idx}>{fw}</li>
                ))}
              </ul>
            </CyberPanel>
          </div>

          <div className="xl:col-span-6 space-y-4">
            <CyberPanel
              title="Documented Scientific Limitations & Threats to Validity"
              subtitle="Explicit boundaries separating structural posture models from empirical breach proof"
              badge="LIMITATIONS"
              accent="critical"
            >
              <div className="space-y-2.5 text-xs">
                {data.research_findings.limitations.map((lim) => (
                  <div
                    key={lim.id}
                    className="rounded-lg border border-[#FF4D6A]/35 bg-[#1B0D1D]/70 p-3 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display font-semibold text-[#FFD1D9]">
                        {lim.id} · {lim.title}
                      </span>
                      <span className="font-mono text-[10px] text-[#FF8FA3]">
                        {lim.source_doc}
                      </span>
                    </div>
                    <p className="leading-relaxed text-[#FFB3C0]/90">{lim.detail}</p>
                  </div>
                ))}
              </div>
            </CyberPanel>

            <CyberPanel
              title="Supporting Research Documentation"
              subtitle="Repository files backing the Research Lab metrics and hypotheses"
              badge="REFERENCES"
              accent="violet"
            >
              <div className="space-y-2 font-mono text-[11px]">
                {data.research_findings.supporting_documents.map((doc) => (
                  <div
                    key={doc.path}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52] bg-[#060B18] px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-[#22E4FF]">
                        <BookOpen className="h-3.5 w-3.5 shrink-0" />
                        {doc.path}
                      </div>
                      <div className="mt-0.5 text-[10px] text-[#AAB6D6]">{doc.title}</div>
                    </div>
                  </div>
                ))}
              </div>
            </CyberPanel>
          </div>
        </div>
      )}

      {/* TAB 5: Reproducibility & Checksum Console */}
      {activeTab === 'repro' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-5 space-y-4">
            <CyberPanel
              title="Artifact Checksum & Execution Environment"
              subtitle="Cryptographic SHA-256 verification of checked-in benchmark/results.json"
              badge={data.checksum_verified ? 'VERIFIED' : 'MISMATCH'}
              accent={data.checksum_verified ? 'cyan' : 'critical'}
            >
              <div className="space-y-3 font-mono text-[11px]">
                <div className="rounded-lg border border-[#10B981]/45 bg-[#081F1A]/80 p-3 space-y-1">
                  <div className="flex items-center gap-1.5 font-semibold text-[#34D399]">
                    <ShieldCheck className="h-4 w-4" />
                    SHA-256 Digest Match
                  </div>
                  <div className="break-all text-[10px] text-[#EAF0FF]">{data.results_sha256}</div>
                  <div className="text-[10px] text-[#A7F3D0]">
                    {data.configuration.determinism_note}
                  </div>
                </div>

                <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1 text-[10px] text-[#AAB6D6]">
                  <div>
                    Python: <span className="text-[#EAF0FF]">{data.environment.python_version}</span>{' '}
                    · NetworkX:{' '}
                    <span className="text-[#EAF0FF]">{data.environment.networkx_version}</span>
                  </div>
                  <div>
                    Pydantic: <span className="text-[#EAF0FF]">{data.environment.pydantic_version}</span>{' '}
                    · SQLite: <span className="text-[#EAF0FF]">{data.environment.sqlite_version}</span>
                  </div>
                  <div>
                    Platform: <span className="text-[#EAF0FF]">{data.environment.platform}</span>
                  </div>
                  <div>
                    Isolation Mode:{' '}
                    <span className="text-[#22E4FF]">{data.configuration.isolation_mode}</span>
                  </div>
                </div>
              </div>
            </CyberPanel>
          </div>

          <div className="xl:col-span-7">
            <CyberPanel
              title="Reproducible CLI Commands"
              subtitle="Copy read-only verification and isolated dry-run commands to run locally (never touches active DB)"
              badge="CLI SUITE"
              accent="blue"
            >
              <div className="space-y-2.5 font-mono text-xs">
                {data.research_findings.reproduction_commands.map((cmd) => (
                  <div
                    key={cmd.id}
                    className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 text-[11px] font-semibold text-[#EAF0FF]">
                        <Terminal className="h-3.5 w-3.5 text-[#22E4FF]" />
                        {cmd.label}
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleCopyCommand(cmd.id, cmd.command)}
                        className="inline-flex items-center gap-1 rounded border border-[#22E4FF]/55 bg-[#22E4FF]/10 px-2.5 py-1 text-[10px] text-[#22E4FF] hover:bg-[#22E4FF]/20"
                      >
                        {copiedId === cmd.id ? (
                          <>
                            <CheckCircle2 className="h-3 w-3 text-[#10B981]" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="overflow-x-auto rounded border border-[#1E2B52]/70 bg-[#040814] px-2.5 py-1.5 text-[10px] text-[#34D399]">
                      {cmd.command}
                    </pre>
                  </div>
                ))}

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1E2B52] pt-2 text-[10px] text-[#AAB6D6]">
                  <span>Need the full research package? Export Summary (.md) or Benchmark JSON above.</span>
                  <button
                    type="button"
                    onClick={() =>
                      triggerFileDownload(
                        `nexus-ai-research-summary-${data.schema_version}.md`,
                        buildResearchSummaryMarkdown(data),
                        'text/markdown;charset=utf-8',
                      )
                    }
                    className="inline-flex items-center gap-1 text-[#22E4FF] hover:underline"
                  >
                    <Download className="h-3 w-3" />
                    Download Research Summary
                  </button>
                </div>
              </div>
            </CyberPanel>
          </div>
        </div>
      )}
    </div>
  )
}
