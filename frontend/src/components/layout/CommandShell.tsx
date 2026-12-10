import { AnimatePresence, motion } from 'framer-motion'
import { AlertTriangle, CheckCircle2, Info, RefreshCw, X } from 'lucide-react'
import type { ReactNode } from 'react'
import { useState } from 'react'
import type {
  ArchitectureBannerNotification,
  BackendConnectionStatus,
} from '../../hooks/useArchitectureIntelligence'
import type {
  ApiAuthenticatedUser,
  ApiIncidentItemResponse,
  ApiTimeRange,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceSummaryItem,
} from '../../types/architectureApi'
import { Sidebar } from './Sidebar'
import { TopNav } from './TopNav'

interface CommandShellProps {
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
  lastAnalysisTimestamp: string | null
  recentIncidents: ApiIncidentItemResponse[]
  notification: ArchitectureBannerNotification | null
  onRefreshWorkspace: () => void
  onAnalyzeWorkspace: () => void
  onDismissNotification: () => void
  children: ReactNode
}

export function CommandShell({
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
  lastAnalysisTimestamp,
  recentIncidents,
  notification,
  onRefreshWorkspace,
  onAnalyzeWorkspace,
  onDismissNotification,
  children,
}: CommandShellProps) {
  const [sidebarExpanded, setSidebarExpanded] = useState<boolean>(() =>
    typeof window === 'undefined' ? true : window.innerWidth >= 768,
  )

  return (
    <div className="nexus-grid-bg flex min-h-screen w-full overflow-x-hidden text-[#EAF0FF]">
      {sidebarExpanded && (
        <button
          type="button"
          aria-label="Close navigation drawer"
          onClick={() => setSidebarExpanded(false)}
          className="fixed inset-0 z-30 bg-[#02050D]/70 backdrop-blur-[2px] md:hidden"
        />
      )}
      <Sidebar
        expanded={sidebarExpanded}
        onToggleExpand={() => setSidebarExpanded((prev) => !prev)}
        simulationActive={isRunningWhatIf || activeSimulation !== null}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-x-hidden">
        <TopNav
          currentUser={currentUser}
          isDemo={isDemo}
          canWriteWorkspace={canWriteWorkspace}
          onSignOut={onSignOut}
          pageTitle={pageTitle}
          pageSubtitle={pageSubtitle}
          workspaces={workspaces}
          workspaceId={workspaceId}
          onWorkspaceChange={onWorkspaceChange}
          timeRange={timeRange}
          onTimeRangeChange={onTimeRangeChange}
          searchQuery={searchQuery}
          onSearchChange={onSearchChange}
          activeSimulation={activeSimulation}
          isRunningWhatIf={isRunningWhatIf}
          onRunSimulation={onRunSimulation}
          onResetSimulation={onResetSimulation}
          connectionStatus={connectionStatus}
          isLoadingWorkspace={isLoadingWorkspace}
          isAnalyzing={isAnalyzing}
          analysisProgress={analysisProgress}
          recentIncidents={recentIncidents}
          onRefreshWorkspace={onRefreshWorkspace}
          onAnalyzeWorkspace={onAnalyzeWorkspace}
        />

        {/* Provenance & Workspace Telemetry Bar */}
        <div className="no-print flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2B52]/65 bg-[#050914]/88 px-4 py-1.5 lg:px-6">
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#AAB6D6]">
            <span className="rounded border border-[#22E4FF]/50 bg-[#22E4FF]/12 px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-[0.08em] text-[#22E4FF]">
              OBSERVED TELEMETRY
            </span>
            <span className="rounded border border-[#10B981]/50 bg-[#10B981]/12 px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-[0.08em] text-[#34D399]">
              COMPUTED INTELLIGENCE
            </span>
            <span className="rounded border border-[#C026D3]/50 bg-[#C026D3]/12 px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-[0.08em] text-[#F0ABFC]">
              SIMULATED WHATIF
            </span>
            {isLoadingWorkspace && (
              <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[#22E4FF]">
                <RefreshCw className="h-3 w-3 animate-spin" />
                Syncing workspace {workspaceId}...
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 font-mono text-[10px]">
            <span className="text-[#AAB6D6]">
              Saved snapshot:{' '}
              <strong className="text-[#EAF0FF]">
                {lastAnalysisTimestamp ?? 'Live on load'}
              </strong>
            </span>
            {(isRunningWhatIf || activeSimulation) && (
              <span className="flex items-center gap-1.5 text-[#F0ABFC]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#C026D3] animate-pulse" />
                {isRunningWhatIf
                  ? 'Running counterfactual NetworkX simulation...'
                  : `SIMULATED (${activeSimulation?.scenario.code})`}
              </span>
            )}
          </div>
        </div>

        {isDemo && (
          <div
            role="status"
            className="no-print flex flex-wrap items-center justify-between gap-2.5 border-b border-[#8B5CF6]/40 bg-gradient-to-r from-[#130C29]/95 via-[#0B122A]/95 to-[#091827]/95 px-4 py-1.5 text-[11px] sm:flex-nowrap lg:px-6"
          >
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <span className="shrink-0 rounded border border-[#8B5CF6]/70 bg-[#8B5CF6]/20 px-1.5 py-0.5 font-mono text-[9.5px] font-bold tracking-[0.08em] text-[#E9D5FF] uppercase">
                PUBLIC DEMO MODE · READ-ONLY
              </span>
              <span className="text-[#D8E2FA]">
                Exploring isolated synthetic demo workspaces (<code>ws-demo-*</code>). Persistent writes, admin user controls, password rotation, and diagnostics are disabled; WhatIf runs execute as stateless in-session previews.
              </span>
            </div>
            <button
              type="button"
              onClick={onSignOut}
              className="shrink-0 rounded border border-[#8B5CF6]/55 bg-[#8B5CF6]/15 px-2.5 py-0.5 font-mono text-[10px] text-[#E9D5FF] transition hover:bg-[#8B5CF6]/25"
            >
              Exit Demo
            </button>
          </div>
        )}

        {/* Operation Feedback / Error Notification Banner */}
        <AnimatePresence>
          {notification && (
            <motion.div
              key={notification.id}
              initial={{ opacity: 0, y: -8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              className={`mx-4 mt-3 flex flex-wrap items-center justify-between gap-3 rounded-md border px-4 py-2.5 text-xs lg:mx-6 ${
                notification.tone === 'error'
                  ? 'border-[#FF4D6A]/65 bg-[#1B0D1D]/95 text-[#FFD1D9]'
                  : notification.tone === 'info'
                    ? 'border-[#C026D3]/60 bg-[#180E2A]/95 text-[#F5D0FE]'
                    : 'border-[#10B981]/55 bg-[#081F1A]/95 text-[#A7F3D0]'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                {notification.tone === 'error' ? (
                  <AlertTriangle className="h-4 w-4 shrink-0 text-[#FF4D6A]" />
                ) : notification.tone === 'info' ? (
                  <Info className="h-4 w-4 shrink-0 text-[#C026D3]" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-[#34D399]" />
                )}
                <div className="min-w-0">
                  <span className="font-display font-semibold uppercase tracking-wide">
                    {notification.title}:{' '}
                  </span>
                  <span>{notification.message}</span>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {notification.isConnectionError && (
                  <button
                    type="button"
                    onClick={onRefreshWorkspace}
                    className="inline-flex items-center gap-1 rounded border border-[#FF4D6A]/60 bg-[#FF4D6A]/15 px-2.5 py-1 font-mono text-[10px] text-[#FFD1D9] hover:bg-[#FF4D6A]/25"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Retry
                  </button>
                )}
                <button
                  type="button"
                  onClick={onDismissNotification}
                  aria-label="Dismiss notification"
                  className="rounded p-1 opacity-75 hover:opacity-100"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        <main className="min-w-0 flex-1 px-3 py-3 sm:px-4 sm:py-4 lg:px-6 lg:py-5">{children}</main>
      </div>
    </div>
  )
}
