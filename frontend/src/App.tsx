import { Suspense, lazy, useState } from 'react'
import { BrowserRouter, Route, Routes, useLocation } from 'react-router-dom'
import { LoginScreen } from './components/auth/LoginScreen'
import { CommandShell } from './components/layout/CommandShell'
import { NAV_ITEMS } from './data/demoCommandCenterData'
import { useArchitectureIntelligence } from './hooks/useArchitectureIntelligence'

const OverviewCommandCenter = lazy(() =>
  import('./pages/OverviewCommandCenter').then((m) => ({
    default: m.OverviewCommandCenter,
  })),
)
const ReportsPage = lazy(() =>
  import('./pages/ReportsPage').then((m) => ({
    default: m.ReportsPage,
  })),
)
const ShadowLeakPanel = lazy(() =>
  import('./components/overview/ShadowLeakPanel').then((m) => ({
    default: m.ShadowLeakPanel,
  })),
)
const WhatIfPanel = lazy(() =>
  import('./components/overview/WhatIfPanel').then((m) => ({
    default: m.WhatIfPanel,
  })),
)
const ModulePlaceholderPage = lazy(() =>
  import('./pages/ModulePlaceholderPage').then((m) => ({
    default: m.ModulePlaceholderPage,
  })),
)

function NexusAppContent() {
  const location = useLocation()
  const [searchQuery, setSearchQuery] = useState('')

  const {
    authStatus,
    currentUser,
    authError,
    isAuthenticating,
    canWriteWorkspace,
    signIn,
    signOut,
    connectionStatus,
    workspaces,
    workspaceId,
    timeRange,
    architecture,
    overview,
    savedAnalysis,
    scenarios,
    selectedScenarioId,
    setSelectedScenarioId,
    isLoadingWorkspace,
    isAnalyzing,
    analysisProgress,
    analysisStepLabel,
    lastAnalysisTimestamp,
    mutatingNodeId,
    updatingLayerId,
    updatingIncidentId,
    isScanningShadowLeak,
    isRunningWhatIf,
    isRecordingTelemetry,
    notification,
    selectWorkspace,
    selectTimeRange,
    refreshWorkspace,
    runAnalyzeWorkspace,
    toggleNodeQuarantine,
    saveDefensePolicy,
    transitionIncidentStatus,
    triggerShadowLeakScan,
    executeWhatIf,
    resetWhatIf,
    submitTelemetryEvent,
    dismissNotification,
  } = useArchitectureIntelligence('ws-enterprise-mesh')

  const activeNav =
    NAV_ITEMS.find((item) => item.path === location.pathname) ?? NAV_ITEMS[0]

  const pageTitle =
    activeNav.id === 'overview'
      ? 'NEXUS AI Command Center'
      : activeNav.label

  const errorMessage =
    notification?.tone === 'error' ? notification.message : null

  if (authStatus === 'checking') {
    return (
      <div className="nexus-grid-bg flex min-h-screen items-center justify-center font-mono text-xs text-[#AAB6D6]">
        Verifying session credentials...
      </div>
    )
  }

  if (authStatus !== 'authenticated') {
    return (
      <LoginScreen
        isAuthenticating={isAuthenticating}
        errorMessage={authError}
        onLogin={signIn}
      />
    )
  }

  return (
    <CommandShell
      currentUser={currentUser}
      canWriteWorkspace={canWriteWorkspace}
      onSignOut={() => {
        void signOut()
      }}
      pageTitle={pageTitle}
      pageSubtitle={activeNav.description}
      workspaces={workspaces}
      workspaceId={workspaceId}
      onWorkspaceChange={(nextId) => {
        void selectWorkspace(nextId)
      }}
      timeRange={timeRange}
      onTimeRangeChange={(nextRange) => {
        void selectTimeRange(nextRange)
      }}
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      activeSimulation={overview?.active_simulation ?? null}
      isRunningWhatIf={isRunningWhatIf}
      onRunSimulation={() => {
        void executeWhatIf()
      }}
      onResetSimulation={() => {
        void resetWhatIf()
      }}
      connectionStatus={connectionStatus}
      isLoadingWorkspace={isLoadingWorkspace}
      isAnalyzing={isAnalyzing}
      analysisProgress={analysisProgress}
      lastAnalysisTimestamp={lastAnalysisTimestamp}
      recentIncidents={overview?.incidents.incidents ?? []}
      notification={notification}
      onRefreshWorkspace={() => {
        void refreshWorkspace()
      }}
      onAnalyzeWorkspace={() => {
        void runAnalyzeWorkspace()
      }}
      onDismissNotification={dismissNotification}
    >
      <Suspense
        fallback={
          <div className="flex min-h-[260px] items-center justify-center rounded-xl border border-[#1E2B52] bg-[#0B1226]/70 font-mono text-xs text-[#AAB6D6]">
            Loading command workspace...
          </div>
        }
      >
        <Routes>
          <Route
            path="/"
            element={
              <OverviewCommandCenter
                workspaceId={workspaceId}
                timeRange={timeRange}
                canWriteWorkspace={canWriteWorkspace}
                searchQuery={searchQuery}
                connectionStatus={connectionStatus}
                architecture={architecture}
                overview={overview}
                savedAnalysis={savedAnalysis}
                scenarios={scenarios}
                selectedScenarioId={selectedScenarioId}
                isLoadingWorkspace={isLoadingWorkspace}
                isAnalyzing={isAnalyzing}
                analysisProgress={analysisProgress}
                analysisStepLabel={analysisStepLabel}
                lastAnalysisTimestamp={lastAnalysisTimestamp}
                mutatingNodeId={mutatingNodeId}
                updatingLayerId={updatingLayerId}
                updatingIncidentId={updatingIncidentId}
                isScanningShadowLeak={isScanningShadowLeak}
                isRunningWhatIf={isRunningWhatIf}
                isRecordingTelemetry={isRecordingTelemetry}
                errorMessage={errorMessage}
                onRefreshWorkspace={refreshWorkspace}
                onAnalyzeWorkspace={runAnalyzeWorkspace}
                onToggleQuarantine={toggleNodeQuarantine}
                onSaveDefensePolicy={saveDefensePolicy}
                onUpdateIncidentStatus={transitionIncidentStatus}
                onRunShadowLeakScan={triggerShadowLeakScan}
                onSelectScenario={setSelectedScenarioId}
                onRunSimulation={executeWhatIf}
                onClearSimulation={resetWhatIf}
                onRecordTelemetry={submitTelemetryEvent}
              />
            }
          />
        {NAV_ITEMS.filter(
            (item) =>
              item.id !== 'overview' &&
              item.id !== 'shadowleak' &&
              item.id !== 'whatif' &&
              item.id !== 'reports',
          ).map((item) => (
            <Route
              key={item.id}
              path={item.path}
              element={<ModulePlaceholderPage navItem={item} />}
            />
          ))}
          <Route
            path="/shadowleak"
            element={
              <ShadowLeakPanel
                shadowleak={overview?.shadowleak ?? null}
                nodes={architecture?.nodes ?? []}
                isLoading={isLoadingWorkspace}
                isScanningShadowLeak={isScanningShadowLeak}
                canWriteWorkspace={canWriteWorkspace}
                onRunShadowLeakScan={triggerShadowLeakScan}
                fullPage
              />
            }
          />
          <Route
            path="/whatif"
            element={
              <WhatIfPanel
                scenarios={scenarios}
                selectedScenarioId={selectedScenarioId}
                activeSimulation={overview?.active_simulation ?? null}
                isLoading={isLoadingWorkspace}
                isRunningWhatIf={isRunningWhatIf}
                canWriteWorkspace={canWriteWorkspace}
                onSelectScenario={setSelectedScenarioId}
                onRunSimulation={executeWhatIf}
                onClearSimulation={resetWhatIf}
                fullPage
              />
            }
          />
          <Route
            path="/reports"
            element={
              <ReportsPage
                workspaceId={workspaceId}
                timeRange={timeRange}
                connectionStatus={connectionStatus}
                architecture={architecture}
                overview={overview}
                scenarios={scenarios}
                isLoading={isLoadingWorkspace}
                onRefreshWorkspace={refreshWorkspace}
              />
            }
          />
        </Routes>
      </Suspense>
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
