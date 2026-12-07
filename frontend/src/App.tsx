import { useEffect, useRef, useState } from 'react'
import { BrowserRouter, Route, Routes, useLocation } from 'react-router-dom'
import { CommandShell } from './components/layout/CommandShell'
import { NAV_ITEMS, SIMULATION_SCENARIOS, WORKSPACES } from './data/demoCommandCenterData'
import { ModulePlaceholderPage } from './pages/ModulePlaceholderPage'
import { OverviewCommandCenter } from './pages/OverviewCommandCenter'
import type { DemoSimulationState, TimeRangeOption } from './types/commandCenter'

function NexusAppContent() {
  const location = useLocation()
  const [workspaceId, setWorkspaceId] = useState(WORKSPACES[0].id)
  const [timeRange, setTimeRange] = useState<TimeRangeOption>('24H')
  const [searchQuery, setSearchQuery] = useState('')
  const [simulation, setSimulation] = useState<DemoSimulationState>({
    isRunning: false,
    scenarioId: SIMULATION_SCENARIOS[0].id,
    progress: 0,
    stepLabel: 'Standby',
    runCount: 0,
  })

  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearInterval(timerRef.current)
      }
    }
  }, [])

  const runDemoSimulation = () => {
    if (simulation.isRunning) return
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current)
    }

    const activeScenario =
      SIMULATION_SCENARIOS.find((s) => s.id === simulation.scenarioId) ??
      SIMULATION_SCENARIOS[0]

    setSimulation((prev) => ({
      ...prev,
      isRunning: true,
      progress: 15,
      stepLabel: `Injecting ${activeScenario.code}`,
    }))

    let tick = 0
    timerRef.current = window.setInterval(() => {
      tick += 1
      if (tick === 1) {
        setSimulation((prev) => ({
          ...prev,
          progress: 55,
          stepLabel: `Evaluating blast radius on ${activeScenario.targetNodeLabel}`,
        }))
      } else if (tick === 2) {
        setSimulation((prev) => ({
          ...prev,
          progress: 85,
          stepLabel: 'Verifying containment & ShadowLeak DLP rules',
        }))
      } else {
        if (timerRef.current !== null) {
          window.clearInterval(timerRef.current)
          timerRef.current = null
        }
        setSimulation((prev) => ({
          ...prev,
          isRunning: false,
          progress: 100,
          stepLabel: `${activeScenario.code} posture delta applied`,
          runCount: prev.runCount + 1,
        }))
      }
    }, 550)
  }

  const resetDemoSimulation = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current)
      timerRef.current = null
    }
    setSimulation((prev) => ({
      ...prev,
      isRunning: false,
      progress: 0,
      stepLabel: 'Standby',
      runCount: 0,
    }))
  }

  const activeNav =
    NAV_ITEMS.find((item) => item.path === location.pathname) ?? NAV_ITEMS[0]

  const pageTitle =
    activeNav.id === 'overview'
      ? 'NEXUS AI Command Center'
      : activeNav.label

  return (
    <CommandShell
      pageTitle={pageTitle}
      pageSubtitle={activeNav.description}
      workspaceId={workspaceId}
      onWorkspaceChange={setWorkspaceId}
      timeRange={timeRange}
      onTimeRangeChange={setTimeRange}
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      simulation={simulation}
      onRunSimulation={runDemoSimulation}
      onResetSimulation={resetDemoSimulation}
    >
      <Routes>
        <Route
          path="/"
          element={
            <OverviewCommandCenter
              workspaceId={workspaceId}
              timeRange={timeRange}
              searchQuery={searchQuery}
              simulation={simulation}
              onSelectScenario={(scenarioId) =>
                setSimulation((prev) => ({ ...prev, scenarioId }))
              }
              onRunSimulation={runDemoSimulation}
            />
          }
        />
        {NAV_ITEMS.filter((item) => item.id !== 'overview').map((item) => (
          <Route
            key={item.id}
            path={item.path}
            element={<ModulePlaceholderPage navItem={item} />}
          />
        ))}
      </Routes>
    </CommandShell>
  )
}

export function App() {
  return (
    <BrowserRouter>
      <NexusAppContent />
    </BrowserRouter>
  )
}

export default App
