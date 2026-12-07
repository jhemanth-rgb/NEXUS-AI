import { AnimatePresence, motion } from 'framer-motion'
import {
  Bell,
  ChevronDown,
  Clock,
  Layers,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react'
import { useState } from 'react'
import { BASE_NOTIFICATIONS, TIME_RANGES, WORKSPACES } from '../../data/demoCommandCenterData'
import type { DemoSimulationState, TimeRangeOption } from '../../types/commandCenter'
import { StatusPill } from '../common/StatusPill'

interface TopNavProps {
  pageTitle: string
  pageSubtitle: string
  workspaceId: string
  onWorkspaceChange: (workspaceId: string) => void
  timeRange: TimeRangeOption
  onTimeRangeChange: (range: TimeRangeOption) => void
  searchQuery: string
  onSearchChange: (query: string) => void
  simulation: DemoSimulationState
  onRunSimulation: () => void
  onResetSimulation: () => void
}

export function TopNav({
  pageTitle,
  pageSubtitle,
  workspaceId,
  onWorkspaceChange,
  timeRange,
  onTimeRangeChange,
  searchQuery,
  onSearchChange,
  simulation,
  onRunSimulation,
  onResetSimulation,
}: TopNavProps) {
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const selectedWorkspace =
    WORKSPACES.find((ws) => ws.id === workspaceId) ?? WORKSPACES[0]

  return (
    <header className="sticky top-0 z-20 flex h-16 shrink-0 items-center justify-between gap-3 border-b border-[#1E2B52]/90 bg-[#060B18]/92 px-4 lg:px-6 backdrop-blur-xl">
      {/* Left: Page Title & Workspace Selector */}
      <div className="flex items-center gap-3 min-w-0">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="font-display text-sm lg:text-base xl:text-lg font-bold tracking-[0.1em] text-[#EAF0FF] uppercase whitespace-nowrap">
              {pageTitle}
            </h1>
            <span className="hidden 2xl:inline-flex items-center rounded border border-[#22E4FF]/35 bg-[#22E4FF]/10 px-1.5 py-0.5 font-mono text-[9px] tracking-[0.1em] text-[#22E4FF]">
              DEMO MODE
            </span>
          </div>
          <p className="hidden xl:block text-[11px] text-[#AAB6D6]/80 truncate max-w-[340px]">
            {pageSubtitle}
          </p>
        </div>

        {/* Workspace Selector */}
        <div className="relative hidden md:flex items-center shrink-0">
          <Layers className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[#22E4FF]" />
          <select
            aria-label="Select workspace"
            value={workspaceId}
            onChange={(e) => onWorkspaceChange(e.target.value)}
            className="appearance-none rounded-md border border-[#1E2B52] bg-[#0A1022] py-1.5 pr-7 pl-8 font-mono text-[11px] text-[#EAF0FF] transition hover:border-[#2F6BFF] focus:border-[#22E4FF] focus:outline-none"
          >
            {WORKSPACES.map((ws) => (
              <option key={ws.id} value={ws.id} className="bg-[#0A1022] text-[#EAF0FF]">
                {ws.name} ({ws.agentCount})
              </option>
            ))}
          </select>
          <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[#AAB6D6]" />
        </div>
      </div>

      {/* Center/Right Controls */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Search */}
        <div className="relative flex items-center">
          <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[#AAB6D6]/75" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search nodes, incidents..."
            aria-label="Search agents, incidents, and defense layers"
            className="w-36 lg:w-48 xl:w-56 2xl:w-64 rounded-md border border-[#1E2B52] bg-[#0A1022]/95 py-1.5 pr-7 pl-8 text-xs text-[#EAF0FF] placeholder-[#AAB6D6]/55 transition focus:border-[#22E4FF]/80 focus:shadow-[0_0_12px_rgba(34,228,255,0.18)] focus:outline-none"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchChange('')}
              aria-label="Clear search"
              className="absolute right-2 text-[#AAB6D6] hover:text-[#22E4FF]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Time Range Selector */}
        <div
          role="group"
          aria-label="Telemetry time range"
          className="hidden sm:flex items-center rounded-md border border-[#1E2B52] bg-[#0A1022] p-0.5"
        >
          <Clock className="mx-1.5 h-3.5 w-3.5 text-[#AAB6D6]/75 hidden xl:block" />
          {TIME_RANGES.map((range) => {
            const active = range === timeRange
            return (
              <button
                key={range}
                type="button"
                onClick={() => onTimeRangeChange(range)}
                className={`rounded px-2 py-1 font-mono text-[10px] font-medium transition ${
                  active
                    ? 'bg-[#2F6BFF]/30 text-[#22E4FF] shadow-[inset_0_0_0_1px_rgba(34,228,255,0.45)]'
                    : 'text-[#AAB6D6] hover:text-[#EAF0FF]'
                }`}
              >
                {range}
              </button>
            )
          })}
        </div>

        {/* System Status */}
        <div className="hidden xl:flex items-center gap-2 rounded-md border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5">
          <span
            className={`h-2 w-2 rounded-full ${
              simulation.isRunning
                ? 'bg-[#C026D3] shadow-[0_0_10px_#C026D3] animate-ping'
                : 'bg-[#22E4FF] shadow-[0_0_8px_#22E4FF]'
            }`}
          />
          <span className="font-mono text-[10px] tracking-[0.08em] text-[#EAF0FF]">
            {simulation.isRunning
              ? 'SIM RUNNING'
              : simulation.runCount > 0
                ? 'SIMULATED'
                : selectedWorkspace.environment}
          </span>
        </div>

        {/* Run Simulation Button */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onRunSimulation}
            disabled={simulation.isRunning}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.1em] uppercase transition ${
              simulation.isRunning
                ? 'cursor-wait border-[#C026D3]/60 bg-[#C026D3]/20 text-[#F0ABFC] shadow-[0_0_18px_rgba(192,38,211,0.3)]'
                : 'border-[#22E4FF]/60 bg-gradient-to-r from-[#2F6BFF]/35 to-[#8B5CF6]/35 text-[#EAF0FF] shadow-[0_0_18px_rgba(34,228,255,0.22)] hover:border-[#22E4FF] hover:shadow-[0_0_24px_rgba(34,228,255,0.38)]'
            }`}
          >
            {simulation.isRunning ? (
              <Sparkles className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 text-[#22E4FF]" />
            )}
            <span>{simulation.isRunning ? `${simulation.progress}%` : 'Run Simulation'}</span>
          </button>

          {simulation.runCount > 0 && !simulation.isRunning && (
            <button
              type="button"
              onClick={onResetSimulation}
              title="Reset local demo simulation"
              aria-label="Reset local demo simulation"
              className="flex h-8 w-8 items-center justify-center rounded-md border border-[#1E2B52] bg-[#0A1022] text-[#AAB6D6] transition hover:border-[#22E4FF]/60 hover:text-[#22E4FF]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Notification Bell */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setNotificationsOpen((prev) => !prev)}
            aria-label="Toggle notifications"
            className="relative flex h-8 w-8 items-center justify-center rounded-md border border-[#1E2B52] bg-[#0A1022] text-[#AAB6D6] transition hover:border-[#22E4FF]/60 hover:text-[#22E4FF]"
          >
            <Bell className="h-4 w-4" />
            <span className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-[#FF4D6A] shadow-[0_0_6px_#FF4D6A]" />
          </button>

          <AnimatePresence>
            {notificationsOpen && (
              <motion.div
                initial={{ opacity: 0, y: 8, scale: 0.97 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: 6, scale: 0.97 }}
                transition={{ duration: 0.16 }}
                className="absolute right-0 mt-2 w-80 rounded-lg border border-[#1E2B52] bg-[#0A1022]/98 p-3 shadow-[0_18px_40px_rgba(0,0,0,0.75)] backdrop-blur-xl"
              >
                <div className="mb-2 flex items-center justify-between border-b border-[#1E2B52] pb-2">
                  <span className="font-display text-xs font-semibold tracking-[0.12em] text-[#EAF0FF] uppercase">
                    Demo Alert Feed
                  </span>
                  <StatusPill label="DEMO DATA" tone="cyan" />
                </div>
                <div className="space-y-2">
                  {BASE_NOTIFICATIONS.map((item) => (
                    <div
                      key={item.id}
                      className="rounded border border-[#1E2B52]/80 bg-[#111A36]/75 p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-1.5 text-xs font-medium text-[#EAF0FF]">
                          <ShieldAlert className="h-3.5 w-3.5 text-[#22E4FF]" />
                          {item.title}
                        </span>
                        <span className="font-mono text-[10px] text-[#AAB6D6]/70">
                          {item.timeAgo}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-[#AAB6D6]">{item.detail}</p>
                    </div>
                  ))}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Operator Avatar */}
        <div className="flex items-center gap-2.5 rounded-md border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1">
          <div className="flex h-7 w-7 items-center justify-center rounded-full border border-[#8B5CF6]/60 bg-gradient-to-br from-[#2F6BFF]/40 to-[#C026D3]/40 font-display text-[11px] font-bold text-[#EAF0FF]">
            A7
          </div>
          <div className="hidden lg:block leading-tight">
            <div className="font-mono text-[11px] font-semibold tracking-[0.06em] text-[#EAF0FF]">
              AURORA-7
            </div>
            <div className="text-[9px] text-[#AAB6D6]/75">SecOps Lead</div>
          </div>
        </div>
      </div>
    </header>
  )
}
