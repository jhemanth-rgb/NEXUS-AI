import { AnimatePresence, motion } from 'framer-motion'
import {
  Bell,
  ChevronDown,
  Clock,
  Cpu,
  Layers,
  LogOut,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react'
import { useState } from 'react'
import { TIME_RANGES } from '../../data/demoCommandCenterData'
import type { BackendConnectionStatus } from '../../hooks/useArchitectureIntelligence'
import type {
  ApiAuthenticatedUser,
  ApiIncidentItemResponse,
  ApiTimeRange,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceSummaryItem,
} from '../../types/architectureApi'
import { StatusPill } from '../common/StatusPill'

interface TopNavProps {
  currentUser: ApiAuthenticatedUser | null
  isDemo?: boolean
  canWriteWorkspace: boolean
  onSignOut: () => void
  pageTitle: string
  pageSubtitle: string
  workspaces: ApiWorkspaceSummaryItem[]
  workspaceId: string
  onWorkspaceChange: (workspaceId: string) => void
  timeRange: ApiTimeRange
  onTimeRangeChange: (range: ApiTimeRange) => void
  searchQuery: string
  onSearchChange: (query: string) => void
  activeSimulation: ApiWhatIfSimulationResponse | null
  isRunningWhatIf: boolean
  onRunSimulation: () => void
  onResetSimulation: () => void
  connectionStatus: BackendConnectionStatus
  isLoadingWorkspace: boolean
  isAnalyzing: boolean
  analysisProgress: number
  recentIncidents: ApiIncidentItemResponse[]
  onRefreshWorkspace: () => void
  onAnalyzeWorkspace: () => void
}

export function TopNav({
  currentUser,
  isDemo = false,
  canWriteWorkspace,
  onSignOut,
  pageTitle,
  pageSubtitle,
  workspaces,
  workspaceId,
  onWorkspaceChange,
  timeRange,
  onTimeRangeChange,
  searchQuery,
  onSearchChange,
  activeSimulation,
  isRunningWhatIf,
  onRunSimulation,
  onResetSimulation,
  connectionStatus,
  isLoadingWorkspace,
  isAnalyzing,
  analysisProgress,
  recentIncidents,
  onRefreshWorkspace,
  onAnalyzeWorkspace,
}: TopNavProps) {
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const criticalUnread = recentIncidents.filter(
    (inc) => inc.severity === 'CRITICAL' && inc.status !== 'MITIGATED',
  ).length

  return (
    <header className="no-print sticky top-0 z-20 flex min-h-16 flex-wrap xl:flex-nowrap xl:h-16 shrink-0 items-center justify-between gap-x-2 gap-y-2 border-b border-[#1E2B52]/90 bg-[#060B18]/92 px-3 py-2 xl:py-0 backdrop-blur-xl">
      {/* Left: Page Title & Workspace Selector */}
      <div className="flex w-full items-center gap-2 min-w-0 flex-wrap sm:flex-nowrap xl:w-auto xl:flex-1 xl:overflow-hidden">
        <div className="min-w-0 max-w-full shrink sm:shrink-0">
          <div className="flex min-w-0 items-center gap-2">
            <h1 className="truncate sm:whitespace-nowrap font-display text-[13px] xl:text-sm font-bold tracking-[0.05em] text-[#EAF0FF] uppercase">
              {pageTitle}
            </h1>
            <span className="hidden 2xl:inline-flex shrink-0 items-center rounded border border-[#10B981]/45 bg-[#10B981]/12 px-1.5 py-0.5 font-mono text-[9px] tracking-[0.1em] text-[#34D399]">
              LIVE BACKEND
            </span>
          </div>
          <p className="hidden 2xl:block text-[11px] text-[#AAB6D6]/80 truncate max-w-[260px]">
            {pageSubtitle}
          </p>
        </div>

        {/* Workspace Selector */}
        <div className="relative flex items-center min-w-0 flex-1 max-w-[290px] xl:max-w-[240px] 2xl:max-w-[330px]">
          <Layers className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 shrink-0 text-[#22E4FF]" />
          <select
            aria-label="Select workspace"
            value={workspaceId}
            disabled={isLoadingWorkspace && workspaces.length === 0}
            onChange={(e) => onWorkspaceChange(e.target.value)}
            className="w-full truncate appearance-none rounded-md border border-[#1E2B52] bg-[#0A1022] py-1.5 pr-6 pl-7 font-sans text-xs font-medium text-[#EAF0FF] transition hover:border-[#2F6BFF] focus:border-[#22E4FF] focus:outline-none disabled:opacity-60"
          >
            {workspaces.length === 0 ? (
              <option value={workspaceId} className="bg-[#0A1022] text-[#EAF0FF]">
                {workspaceId}
              </option>
            ) : (
              workspaces.map((ws) => (
                <option key={ws.id} value={ws.id} className="bg-[#0A1022] text-[#EAF0FF]">
                  {ws.name} ({ws.node_count} nodes)
                </option>
              ))
            )}
          </select>
          <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[#AAB6D6]" />
        </div>
      </div>

      {/* Center/Right Controls */}
      <div className="flex w-full min-w-0 items-center justify-between sm:justify-end flex-wrap gap-1.5 xl:w-auto xl:shrink-0 xl:flex-nowrap">
        {/* Search */}
        <div className="relative flex min-w-0 flex-1 sm:flex-none items-center">
          <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[#AAB6D6]/75" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search..."
            aria-label="Search agents, incidents, and defense layers"
            className="w-full min-w-0 sm:w-24 xl:w-28 2xl:w-48 rounded-md border border-[#1E2B52] bg-[#0A1022]/95 py-1.5 pr-6 pl-7 text-xs text-[#EAF0FF] placeholder-[#AAB6D6]/55 transition focus:border-[#22E4FF]/80 focus:shadow-[0_0_12px_rgba(34,228,255,0.18)] focus:outline-none"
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
          <Clock className="mx-1.5 h-3.5 w-3.5 text-[#AAB6D6]/75 hidden 2xl:block" />
          {TIME_RANGES.map((range) => {
            const active = range === timeRange
            return (
              <button
                key={range}
                type="button"
                onClick={() => onTimeRangeChange(range)}
                className={`rounded px-1.5 py-1 font-mono text-[10px] font-medium transition ${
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

        {/* Backend Connection Status */}
        <button
          type="button"
          onClick={onRefreshWorkspace}
          disabled={isLoadingWorkspace}
          title="Check FastAPI backend connection & refresh workspace data"
          className={`hidden xl:inline-flex items-center gap-1.5 rounded-md border px-2 py-1.5 font-mono text-[10px] tracking-[0.05em] transition ${
            connectionStatus === 'connected'
              ? 'border-[#10B981]/45 bg-[#10B981]/10 text-[#34D399] hover:border-[#10B981]'
              : connectionStatus === 'checking'
                ? 'border-[#22E4FF]/45 bg-[#22E4FF]/10 text-[#22E4FF]'
                : 'border-[#FF4D6A]/60 bg-[#FF4D6A]/15 text-[#FF8FA3] hover:border-[#FF4D6A]'
          }`}
        >
          {connectionStatus === 'disconnected' ? (
            <WifiOff className="h-3 w-3" />
          ) : (
            <Wifi
              className={`h-3 w-3 ${connectionStatus === 'checking' ? 'animate-pulse' : ''}`}
            />
          )}
          <span>
            {connectionStatus === 'connected'
              ? 'API ONLINE'
              : connectionStatus === 'checking'
                ? 'CONNECTING'
                : 'API OFFLINE'}
          </span>
          <RefreshCw
            className={`h-3 w-3 opacity-80 ${isLoadingWorkspace ? 'animate-spin' : ''}`}
          />
        </button>

        {/* Analyze Architecture */}
        <button
          type="button"
          onClick={onAnalyzeWorkspace}
          disabled={isAnalyzing || !canWriteWorkspace}
          title={!canWriteWorkspace ? 'Read-only VIEWER role cannot trigger workspace analysis' : undefined}
          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1.5 font-display text-[11px] font-semibold tracking-[0.07em] uppercase transition disabled:cursor-not-allowed disabled:opacity-45 ${
            isAnalyzing
              ? 'cursor-wait border-[#22E4FF]/70 bg-[#22E4FF]/20 text-[#22E4FF]'
              : 'border-[#22E4FF]/65 bg-[#22E4FF]/12 text-[#22E4FF] shadow-[0_0_14px_rgba(34,228,255,0.18)] hover:bg-[#22E4FF]/22'
          }`}
        >
          <Cpu className={`h-3.5 w-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
          {isAnalyzing ? (
            <span>{analysisProgress}%</span>
          ) : (
            <>
              <span className="hidden 2xl:inline">Analyze Architecture</span>
              <span className="2xl:hidden">Analyze</span>
            </>
          )}
        </button>

        {/* Run WhatIf Simulation / Stateless Demo Preview */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onRunSimulation}
            disabled={isRunningWhatIf || (!canWriteWorkspace && !isDemo)}
            title={
              isDemo
                ? 'Run stateless WhatIf preview on synthetic demo workspace (not persisted)'
                : !canWriteWorkspace
                  ? 'Read-only VIEWER role cannot execute counterfactual simulations'
                  : undefined
            }
            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1.5 font-display text-[11px] font-semibold tracking-[0.07em] uppercase transition disabled:cursor-not-allowed disabled:opacity-45 ${
              isRunningWhatIf
                ? 'cursor-wait border-[#C026D3]/60 bg-[#C026D3]/20 text-[#F0ABFC] shadow-[0_0_18px_rgba(192,38,211,0.3)]'
                : 'border-[#8B5CF6]/60 bg-gradient-to-r from-[#2F6BFF]/30 to-[#8B5CF6]/35 text-[#EAF0FF] shadow-[0_0_14px_rgba(139,92,246,0.22)] hover:border-[#C026D3]'
            }`}
          >
            {isRunningWhatIf ? (
              <Sparkles className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 text-[#C4B5FD]" />
            )}
            {isRunningWhatIf ? (
              <span className="hidden sm:inline">Simulating...</span>
            ) : isDemo ? (
              <>
                <span className="hidden 2xl:inline">Preview WhatIf</span>
                <span className="hidden sm:inline 2xl:hidden">Preview</span>
              </>
            ) : (
              <>
                <span className="hidden 2xl:inline">Run Simulation</span>
                <span className="hidden sm:inline 2xl:hidden">Simulate</span>
              </>
            )}
          </button>

          {activeSimulation && !isRunningWhatIf && (canWriteWorkspace || isDemo) && (
            <button
              type="button"
              onClick={onResetSimulation}
              title={
                isDemo
                  ? 'Clear in-session WhatIf preview'
                  : 'Clear active WhatIf simulation'
              }
              aria-label={
                isDemo
                  ? 'Clear in-session WhatIf preview'
                  : 'Clear active WhatIf simulation'
              }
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
            {criticalUnread > 0 && (
              <span className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-[#FF4D6A] shadow-[0_0_6px_#FF4D6A]" />
            )}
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
                    Active Incident Alerts
                  </span>
                  <StatusPill label="COMPUTED" tone="emerald" />
                </div>
                {recentIncidents.length === 0 ? (
                  <p className="py-3 text-center text-[11px] text-[#AAB6D6]">
                    No active backend incidents for this workspace.
                  </p>
                ) : (
                  <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
                    {recentIncidents.slice(0, 4).map((item) => (
                      <div
                        key={item.id}
                        className="rounded border border-[#1E2B52]/80 bg-[#111A36]/75 p-2.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 truncate text-xs font-medium text-[#EAF0FF]">
                            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#22E4FF]" />
                            <span className="truncate">{item.title}</span>
                          </span>
                          <StatusPill label={item.severity} severity={item.severity} />
                        </div>
                        <p className="mt-1 font-mono text-[10px] text-[#AAB6D6]">
                          {item.affected_component} · {item.status}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Operator Identity & Logout */}
        <div className="flex items-center gap-2 rounded-md border border-[#1E2B52] bg-[#0A1022] px-2 py-1">
          {isDemo && (
            <span className="rounded border border-[#8B5CF6]/65 bg-[#8B5CF6]/20 px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-[0.08em] text-[#DDD6FE] uppercase">
              DEMO MODE
            </span>
          )}
          <div className="flex h-7 w-7 items-center justify-center rounded-full border border-[#8B5CF6]/60 bg-gradient-to-br from-[#2F6BFF]/40 to-[#C026D3]/40 font-display text-[11px] font-bold text-[#EAF0FF] uppercase">
            {(currentUser?.display_name ?? 'OP').slice(0, 2)}
          </div>
          <div className="hidden 2xl:block leading-tight max-w-[130px]">
            <div className="truncate font-mono text-[11px] font-semibold tracking-[0.04em] text-[#EAF0FF]">
              {currentUser?.display_name ?? 'Operator'}
            </div>
            <div className="truncate font-mono text-[9px] text-[#22E4FF]/85 uppercase">
              {currentUser?.role ?? 'AUTH'}
              {!canWriteWorkspace ? ' · READ-ONLY' : ''}
            </div>
          </div>
          <button
            type="button"
            onClick={onSignOut}
            title={isDemo ? 'Exit Demo Session' : 'Sign out'}
            aria-label={isDemo ? 'Exit Demo Session' : 'Sign out'}
            className="flex h-7 w-7 items-center justify-center rounded border border-[#1E2B52] bg-[#060B18] text-[#AAB6D6] transition hover:border-[#FF4D6A]/60 hover:text-[#FF8FA3]"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </header>
  )
}
