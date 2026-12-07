import type { ReactNode } from 'react'
import { useState } from 'react'
import type { DemoSimulationState, TimeRangeOption } from '../../types/commandCenter'
import { Sidebar } from './Sidebar'
import { TopNav } from './TopNav'

interface CommandShellProps {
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
  children: ReactNode
}

export function CommandShell({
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
  children,
}: CommandShellProps) {
  const [sidebarExpanded, setSidebarExpanded] = useState(true)

  return (
    <div className="nexus-grid-bg flex min-h-screen w-full overflow-x-hidden text-[#EAF0FF]">
      <Sidebar
        expanded={sidebarExpanded}
        onToggleExpand={() => setSidebarExpanded((prev) => !prev)}
        simulationActive={simulation.isRunning || simulation.runCount > 0}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopNav
          pageTitle={pageTitle}
          pageSubtitle={pageSubtitle}
          workspaceId={workspaceId}
          onWorkspaceChange={onWorkspaceChange}
          timeRange={timeRange}
          onTimeRangeChange={onTimeRangeChange}
          searchQuery={searchQuery}
          onSearchChange={onSearchChange}
          simulation={simulation}
          onRunSimulation={onRunSimulation}
          onResetSimulation={onResetSimulation}
        />

        {/* Demo Disclaimer & Active Simulation Telemetry Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2B52]/65 bg-[#050914]/85 px-4 py-1.5 lg:px-6">
          <div className="flex items-center gap-2 text-[11px] text-[#AAB6D6]">
            <span className="rounded border border-[#2F6BFF]/45 bg-[#2F6BFF]/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-[0.08em] text-[#22E4FF]">
              ILLUSTRATIVE DEMO DATA
            </span>
            <span>
              Metrics &amp; graph telemetry below represent local sandbox simulation data—not a live production scan.
            </span>
          </div>

          {(simulation.isRunning || simulation.runCount > 0) && (
            <div className="flex items-center gap-2 font-mono text-[10px] text-[#F0ABFC]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#C026D3] animate-pulse" />
              <span>
                {simulation.isRunning
                  ? `DEMO SIMULATION RUNNING (${simulation.progress}%): ${simulation.stepLabel}`
                  : `DEMO SIMULATION COMPLETE · ${simulation.stepLabel}`}
              </span>
            </div>
          )}
        </div>

        <main className="flex-1 px-4 py-4 lg:px-6 lg:py-5">{children}</main>
      </div>
    </div>
  )
}
