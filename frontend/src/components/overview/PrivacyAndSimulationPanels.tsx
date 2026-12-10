import type {
  ApiArchitectureNode,
  ApiShadowLeakScanResponse,
  ApiSimulationScenarioSpec,
  ApiWhatIfSimulationResponse,
} from '../../types/architectureApi'
import { ShadowLeakPanel } from './ShadowLeakPanel'
import { WhatIfPanel } from './WhatIfPanel'

interface PrivacyAndSimulationPanelsProps {
  shadowleak: ApiShadowLeakScanResponse | null
  nodes: ApiArchitectureNode[]
  scenarios: ApiSimulationScenarioSpec[]
  selectedScenarioId: string | null
  activeSimulation: ApiWhatIfSimulationResponse | null
  isLoading: boolean
  isScanningShadowLeak: boolean
  isRunningWhatIf: boolean
  canWriteWorkspace: boolean
  isDemo?: boolean
  onRunShadowLeakScan: () => Promise<void>
  onSelectScenario: (scenarioId: string) => void
  onRunSimulation: () => Promise<void>
  onClearSimulation: () => Promise<void>
  onFocusNode?: (nodeId: string) => void
}

export function PrivacyAndSimulationPanels({
  shadowleak,
  nodes,
  scenarios,
  selectedScenarioId,
  activeSimulation,
  isLoading,
  isScanningShadowLeak,
  isRunningWhatIf,
  canWriteWorkspace,
  isDemo = false,
  onRunShadowLeakScan,
  onSelectScenario,
  onRunSimulation,
  onClearSimulation,
  onFocusNode,
}: PrivacyAndSimulationPanelsProps) {
  return (
    <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-2">
      {/* ShadowLeak Privacy Exposure Panel (Stage 8B) */}
      <ShadowLeakPanel
        shadowleak={shadowleak}
        nodes={nodes}
        isLoading={isLoading}
        isScanningShadowLeak={isScanningShadowLeak}
        canWriteWorkspace={canWriteWorkspace}
        onRunShadowLeakScan={onRunShadowLeakScan}
        onFocusNode={onFocusNode}
      />

      {/* WhatIf Counterfactual Simulation Panel (Stage 8C) */}
      <WhatIfPanel
        scenarios={scenarios}
        selectedScenarioId={selectedScenarioId}
        activeSimulation={activeSimulation}
        isLoading={isLoading}
        isRunningWhatIf={isRunningWhatIf}
        canWriteWorkspace={canWriteWorkspace}
        isDemo={isDemo}
        onSelectScenario={onSelectScenario}
        onRunSimulation={onRunSimulation}
        onClearSimulation={onClearSimulation}
        onFocusNode={onFocusNode}
      />
    </div>
  )
}
