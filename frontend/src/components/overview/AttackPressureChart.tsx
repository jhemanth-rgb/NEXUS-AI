import { Activity, PlusCircle } from 'lucide-react'
import { useState } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type {
  ApiAttackPressureResponse,
  ApiTelemetryCategory,
  ApiTelemetryEventRequest,
  ApiTimeRange,
} from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'

interface AttackPressureChartProps {
  attackPressure: ApiAttackPressureResponse | null
  timeRange: ApiTimeRange
  isLoading: boolean
  isRecording: boolean
  canWriteWorkspace: boolean
  onRecordTelemetry: (payload: ApiTelemetryEventRequest) => Promise<void>
}

type SeriesKey = 'prompt_injection' | 'tool_hijack' | 'shadow_exfil' | 'memory_poisoning'

const SERIES_META: Array<{
  key: SeriesKey
  label: string
  color: string
  gradientId: string
}> = [
  {
    key: 'prompt_injection',
    label: 'Prompt Injection',
    color: '#22E4FF',
    gradientId: 'gradPrompt',
  },
  {
    key: 'tool_hijack',
    label: 'Tool Hijack',
    color: '#2F6BFF',
    gradientId: 'gradTool',
  },
  {
    key: 'shadow_exfil',
    label: 'Shadow Exfil',
    color: '#C026D3',
    gradientId: 'gradShadow',
  },
  {
    key: 'memory_poisoning',
    label: 'Memory Poison',
    color: '#FF4D6A',
    gradientId: 'gradMemory',
  },
]

export function AttackPressureChart({
  attackPressure,
  timeRange,
  isLoading,
  isRecording,
  canWriteWorkspace,
  onRecordTelemetry,
}: AttackPressureChartProps) {
  const [visibleSeries, setVisibleSeries] = useState<Record<SeriesKey, boolean>>({
    prompt_injection: true,
    tool_hijack: true,
    shadow_exfil: true,
    memory_poisoning: true,
  })
  const [ingestOpen, setIngestOpen] = useState(false)
  const [category, setCategory] = useState<ApiTelemetryCategory>('prompt_injection')
  const [blocked, setBlocked] = useState(true)
  const [containmentMs, setContainmentMs] = useState('185')

  const toggleSeries = (key: SeriesKey) => {
    setVisibleSeries((prev) => {
      const next = { ...prev, [key]: !prev[key] }
      if (Object.values(next).every((v) => !v)) {
        return prev
      }
      return next
    })
  }

  const points = attackPressure?.points ?? []
  const totals = attackPressure?.totals

  return (
    <CyberPanel
      title="Attack Pressure Analytics"
      subtitle={
        totals
          ? `Ingested telemetry (${timeRange}): ${totals.total_events} observed · ${totals.block_rate_percent}% blocked`
          : `Categorized observed telemetry (${timeRange})`
      }
      badge={attackPressure ? 'OBSERVED' : isLoading ? 'LOADING' : 'NOT RUN'}
      accent="cyan"
      delay={0.1}
      headerAction={
        <div className="flex flex-wrap items-center gap-1.5">
          {SERIES_META.map((s) => {
            const active = visibleSeries[s.key]
            return (
              <button
                key={s.key}
                type="button"
                onClick={() => toggleSeries(s.key)}
                className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[9px] transition ${
                  active
                    ? 'border-[#1E2B52] bg-[#111A36] text-[#EAF0FF]'
                    : 'border-[#1E2B52]/50 bg-transparent text-[#AAB6D6]/45'
                }`}
              >
                <span
                  style={{ backgroundColor: active ? s.color : '#475569' }}
                  className="h-1.5 w-1.5 rounded-full"
                />
                {s.label}
              </button>
            )
          })}
          <button
            type="button"
            disabled={!canWriteWorkspace}
            title={
              !canWriteWorkspace
                ? 'Read-only VIEWER role cannot ingest telemetry events'
                : undefined
            }
            onClick={() => {
              if (!canWriteWorkspace) return
              setIngestOpen((prev) => !prev)
            }}
            className="inline-flex items-center gap-1 rounded border border-[#22E4FF]/50 bg-[#22E4FF]/10 px-2 py-0.5 font-mono text-[9px] text-[#22E4FF] hover:bg-[#22E4FF]/20 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <PlusCircle className="h-3 w-3" />
            Ingest Event
          </button>
        </div>
      }
    >
      {ingestOpen && canWriteWorkspace && (
        <div className="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-[#22E4FF]/35 bg-[#060B18] p-2.5 text-xs">
          <select
            aria-label="Telemetry attack category"
            value={category}
            onChange={(e) => setCategory(e.target.value as ApiTelemetryCategory)}
            className="rounded border border-[#1E2B52] bg-[#0A1022] px-2 py-1 font-mono text-[10px] text-[#EAF0FF]"
          >
            <option value="prompt_injection">prompt_injection</option>
            <option value="tool_hijack">tool_hijack</option>
            <option value="shadow_exfil">shadow_exfil</option>
            <option value="memory_poisoning">memory_poisoning</option>
          </select>

          <label className="inline-flex items-center gap-1.5 font-mono text-[10px] text-[#AAB6D6]">
            <input
              type="checkbox"
              checked={blocked}
              onChange={(e) => setBlocked(e.target.checked)}
              className="accent-[#22E4FF]"
            />
            Blocked
          </label>

          <input
            type="number"
            min={0}
            value={containmentMs}
            onChange={(e) => setContainmentMs(e.target.value)}
            aria-label="Containment latency in milliseconds"
            className="w-20 rounded border border-[#1E2B52] bg-[#0A1022] px-2 py-1 font-mono text-[10px] text-[#EAF0FF]"
          />
          <span className="font-mono text-[10px] text-[#AAB6D6]">ms</span>

          <button
            type="button"
            disabled={isRecording}
            onClick={async () => {
              await onRecordTelemetry({
                category,
                blocked,
                containment_ms: Math.max(0, Number(containmentMs) || 0),
              })
            }}
            className="ml-auto rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25 disabled:opacity-50"
          >
            {isRecording ? 'Recording...' : 'Record Observed Event'}
          </button>
        </div>
      )}

      {isLoading && !attackPressure ? (
        <div className="min-h-[260px] flex-1 rounded bg-[#111A36]/50 animate-pulse" />
      ) : !totals || totals.total_events === 0 ? (
        <div className="flex min-h-[260px] flex-1 flex-col items-center justify-center rounded-md border border-dashed border-[#1E2B52] bg-[#060B18]/65 p-6 text-center">
          <Activity className="h-6 w-6 text-[#22E4FF]" />
          <div className="mt-2 font-display text-xs font-semibold tracking-wide text-[#EAF0FF] uppercase">
            No Observed Telemetry in {timeRange} Window
          </div>
          <p className="mt-1 max-w-md text-[11px] text-[#AAB6D6]">
            NEXUS AI does not fabricate attack charts. Ingest real events via{' '}
            <code className="font-mono text-[#22E4FF]">POST /telemetry/events</code> or use{' '}
            <strong>Ingest Event</strong> above to record observed telemetry.
          </p>
        </div>
      ) : (
        <div className="min-h-[260px] flex-1 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={points} margin={{ top: 10, right: 12, left: -4, bottom: 4 }}>
              <defs>
                {SERIES_META.map((s) => (
                  <linearGradient key={s.gradientId} id={s.gradientId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={s.color} stopOpacity={0.38} />
                    <stop offset="95%" stopColor={s.color} stopOpacity={0.02} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid
                stroke="rgba(47, 107, 255, 0.22)"
                strokeDasharray="3 3"
                vertical={false}
              />
              <XAxis
                dataKey="time"
                tick={{ fill: '#C5D0EC', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
                axisLine={{ stroke: '#1E2B52' }}
                tickLine={false}
                dy={6}
              />
              <YAxis
                width={42}
                allowDecimals={false}
                tick={{ fill: '#C5D0EC', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: 'rgba(10, 16, 34, 0.96)',
                  border: '1px solid #22E4FF',
                  borderRadius: '6px',
                  fontFamily: 'IBM Plex Mono, monospace',
                  fontSize: '11px',
                  color: '#EAF0FF',
                  boxShadow: '0 10px 30px rgba(0,0,0,0.65)',
                }}
              />
              {SERIES_META.map((s) =>
                visibleSeries[s.key] ? (
                  <Area
                    key={s.key}
                    type="monotone"
                    dataKey={s.key}
                    name={s.label}
                    stroke={s.color}
                    strokeWidth={2}
                    fillOpacity={1}
                    fill={`url(#${s.gradientId})`}
                  />
                ) : null,
              )}
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </CyberPanel>
  )
}
