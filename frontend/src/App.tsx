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
const TopologyPage = lazy(() =>
  import('./pages/TopologyPage').then((m) => ({
    default: m.TopologyPage,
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
const WhatIfPage = lazy(() =>
  import('./pages/WhatIfPage').then((m) => ({
    default: m.WhatIfPage,
  })),
)
const RiskIntelligencePage = lazy(() =>
  import('./pages/RiskIntelligencePage').then((m) => ({
    default: m.RiskIntelligencePage,
  })),
)
const AdversarialTestingPage = lazy(() =>
  import('./pages/AdversarialTestingPage').then((m) => ({
    default: m.AdversarialTestingPage,
  })),
)
const ResearchLabPage = lazy(() =>
  import('./pages/ResearchLabPage').then((m) => ({
    default: m.ResearchLabPage,
  })),
)
const SettingsPage = lazy(() =>
  import('./pages/SettingsPage').then((m) => ({
    default: m.SettingsPage,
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
    isDemoSession,
    demoStatus,
    authError,
    authNotice,
    isAuthenticating,
    canWriteWorkspace,
    signIn,
    signInDemo,
    signOut,
    refreshCurrentUser,
    connectionStatus,
    health,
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
        noticeMessage={authNotice}
        demoStatus={demoStatus}
        onLogin={signIn}
        onExploreDemo={signInDemo}
      />
    )
  }

  return (
    <CommandShell
      currentUser={currentUser}
      isDemo={isDemoSession}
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
                isDemo={isDemoSession}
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
                onToggleQuarantine={async (nodeId, isolated) => {
                  await toggleNodeQuarantine(nodeId, isolated)
                }}
                onSaveDefensePolicy={async (layerId, policyNote) => {
                  await saveDefensePolicy(layerId, policyNote)
                }}
                onUpdateIncidentStatus={async (incidentId, status) => {
                  await transitionIncidentStatus(incidentId, status)
                }}
                onRunShadowLeakScan={async () => {
                  await triggerShadowLeakScan()
                }}
                onSelectScenario={setSelectedScenarioId}
                onRunSimulation={async () => {
                  await executeWhatIf()
                }}
                onClearSimulation={resetWhatIf}
                onRecordTelemetry={async (payload) => {
                  await submitTelemetryEvent(payload)
                }}
              />
            }
          />
          <Route
            path="/topology"
            element={
              <TopologyPage
                workspaceId={workspaceId}
                workspaces={workspaces}
                canWriteWorkspace={canWriteWorkspace}
                searchQuery={searchQuery}
                connectionStatus={connectionStatus}
                architecture={architecture}
                overview={overview}
                savedAnalysis={savedAnalysis}
                isLoadingWorkspace={isLoadingWorkspace}
                isAnalyzing={isAnalyzing}
                mutatingNodeId={mutatingNodeId}
                errorMessage={errorMessage}
                onRefreshWorkspace={refreshWorkspace}
                onAnalyzeWorkspace={runAnalyzeWorkspace}
                onToggleQuarantine={async (nodeId, isolated) => {
                  await toggleNodeQuarantine(nodeId, isolated)
                }}
              />
            }
          />
          <Route
            path="/risk-intelligence"
            element={
              <RiskIntelligencePage
                workspaceId={workspaceId}
                workspaces={workspaces}
                canWriteWorkspace={canWriteWorkspace}
                searchQuery={searchQuery}
                connectionStatus={connectionStatus}
                architecture={architecture}
                overview={overview}
                savedAnalysis={savedAnalysis}
                isLoadingWorkspace={isLoadingWorkspace}
                isRunningWhatIf={isRunningWhatIf}
                mutatingNodeId={mutatingNodeId}
                updatingLayerId={updatingLayerId}
                updatingIncidentId={updatingIncidentId}
                errorMessage={errorMessage}
                onRefreshWorkspace={refreshWorkspace}
                onToggleQuarantine={toggleNodeQuarantine}
                onSaveDefensePolicy={saveDefensePolicy}
                onUpdateIncidentStatus={transitionIncidentStatus}
              />
            }
          />
          <Route
            path="/adversarial"
            element={
              <AdversarialTestingPage
                workspaceId={workspaceId}
                workspaces={workspaces}
                timeRange={timeRange}
                canWriteWorkspace={canWriteWorkspace}
                isDemo={isDemoSession}
                connectionStatus={connectionStatus}
                architecture={architecture}
                overview={overview}
                savedAnalysis={savedAnalysis}
                scenarios={scenarios}
                isLoadingWorkspace={isLoadingWorkspace}
                isScanningShadowLeak={isScanningShadowLeak}
                isRunningWhatIf={isRunningWhatIf}
                isRecordingTelemetry={isRecordingTelemetry}
                errorMessage={errorMessage}
                onRefreshWorkspace={refreshWorkspace}
                onRunShadowLeakScan={triggerShadowLeakScan}
                onRunSimulation={executeWhatIf}
                onClearSimulation={resetWhatIf}
                onRecordTelemetry={submitTelemetryEvent}
              />
            }
          />
          <Route path="/research-lab" element={<ResearchLabPage />} />
          {NAV_ITEMS.filter(
            (item) =>
              item.id !== 'overview' &&
              item.id !== 'topology' &&
              item.id !== 'shadowleak' &&
              item.id !== 'whatif' &&
              item.id !== 'risk-intelligence' &&
              item.id !== 'adversarial' &&
              item.id !== 'research-lab' &&
              item.id !== 'reports' &&
              item.id !== 'settings',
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
                onRunShadowLeakScan={async () => {
                  await triggerShadowLeakScan()
                }}
                fullPage
              />
            }
          />
          <Route
            path="/whatif"
            element={
              <WhatIfPage
                workspaceId={workspaceId}
                workspaces={workspaces}
                canWriteWorkspace={canWriteWorkspace}
                isDemo={isDemoSession}
                connectionStatus={connectionStatus}
                architecture={architecture}
                overview={overview}
                savedAnalysis={savedAnalysis}
                scenarios={scenarios}
                selectedScenarioId={selectedScenarioId}
                isLoadingWorkspace={isLoadingWorkspace}
                isRunningWhatIf={isRunningWhatIf}
                mutatingNodeId={mutatingNodeId}
                errorMessage={errorMessage}
                onSelectScenario={setSelectedScenarioId}
                onRunSimulation={executeWhatIf}
                onClearSimulation={resetWhatIf}
                onToggleQuarantine={toggleNodeQuarantine}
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
          <Route
            path="/settings"
            element={
              <SettingsPage
                currentUser={currentUser}
                workspaceId={workspaceId}
                workspaces={workspaces}
                overview={overview}
                health={health}
                connectionStatus={connectionStatus}
                lastAnalysisTimestamp={lastAnalysisTimestamp}
                onRefreshWorkspace={refreshWorkspace}
                onRefreshCurrentUser={refreshCurrentUser}
                onSignOut={signOut}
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
