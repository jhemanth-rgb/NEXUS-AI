import type { SeverityLevel } from '../styles/tokens'
import type {
  ApiCriticalityIndicator,
  ApiDataClassification,
  ApiNodeType,
  ApiTrustLevel,
  DataProvenance,
} from './architectureApi'

export type NavRouteId =
  | 'overview'
  | 'topology'
  | 'whatif'
  | 'shadowleak'
  | 'adversarial'
  | 'risk-intelligence'
  | 'research-lab'
  | 'reports'
  | 'settings'

export interface NavItem {
  id: NavRouteId
  label: string
  path: string
  badge?: string
  description: string
}

export type TimeRangeOption = '1H' | '24H' | '7D' | '30D'

export interface WorkspaceOption {
  id: string
  name: string
  environment: string
  agentCount: number
}

export interface KpiMetric {
  id: string
  label: string
  value: string
  delta: string
  deltaTone: 'positive' | 'negative' | 'neutral'
  unit?: string
  accent: 'cyan' | 'blue' | 'violet' | 'critical' | 'purple'
  sublabel: string
  provenance?: DataProvenance
}

export interface ResilienceMetrics {
  overallScore: number
  containmentSuccess: number
  recoverySuccess: number
  postureLabel: 'RESILIENT' | 'ELEVATED GUARD' | 'CONTAINMENT ACTIVE'
  blastRadiusReduction: number
}

export interface DefenseLayer {
  id: string
  name: string
  code: string
  effectiveness: number
  inspectedCount: string
  blockedCount: number
  status: 'ENFORCING' | 'HARDENED' | 'STRESSED'
  policyNote: string
}

export type AgentNodeKind =
  | 'orchestrator'
  | 'agent'
  | 'llm'
  | 'gateway'
  | 'database'
  | 'vector'
  | 'tools'
  | 'memory'

export type TrustBoundaryId = 'control-plane' | 'agent-mesh' | 'data-egress'

export type SimulationNodeRole =
  | 'preview-target'
  | 'target'
  | 'cascade'
  | 'contained'
  | 'unaffected'

export interface TopologyNodeData extends Record<string, unknown> {
  id: string
  label: string
  codeName: string
  kind: AgentNodeKind
  rawType?: ApiNodeType
  trustLevel: ApiTrustLevel
  trustBoundary: TrustBoundaryId
  trustBoundaryLabel: string
  status: 'NOMINAL' | 'ELEVATED' | 'SUSPICIOUS' | 'QUARANTINED'
  provenance: DataProvenance
  blastRadiusScore: number | null
  downstreamCount: number | null
  criticalityIndicator: ApiCriticalityIndicator | null
  isSinglePointOfFailure: boolean
  directDependencies: string[]
  upstreamDependencies: string[]
  downstreamDependencies: string[]
  reachableSensitiveDestinations: string[]
  permissions: string[]
  metadata: Record<string, unknown>
  isSelected?: boolean
  isQuarantined?: boolean
  simulationRole?: SimulationNodeRole
  simulationScore?: number | null
  simulationHop?: number | null
  simulationConsequence?: string | null
}

export interface TrustBoundaryData extends Record<string, unknown> {
  label: string
  zoneCode: string
  accent: 'cyan' | 'blue' | 'violet'
}

export interface TopologyEdgeSpec {
  id: string
  source: string
  target: string
  channelLabel: string
  relationship: string
  dataClassification: ApiDataClassification
  trustBoundaryCrossing: boolean
  pathType: 'normal' | 'suspicious'
  isSimulatedPropagation?: boolean
  isSimulatedChannel?: boolean
  isDimmed?: boolean
}

export interface IncidentItem {
  id: string
  severity: SeverityLevel
  title: string
  affectedComponent: string
  affectedNodeId: string
  status: 'CONTAINED' | 'MITIGATED' | 'INVESTIGATING' | 'SIMULATED'
  timestamp: string
  vector: string
  isDemoSimulation?: boolean
}

export interface AttackPressurePoint {
  time: string
  promptInjection: number
  toolHijack: number
  shadowExfil: number
  memoryPoisoning: number
}

export interface RiskMatrixEntry {
  id: string
  title: string
  component: string
  severity: SeverityLevel
  status: string
}

export interface RiskCell {
  likelihood: number // 1 (Rare) .. 5 (Almost Certain)
  impact: number // 1 (Minimal) .. 5 (Catastrophic)
  count: number
  score: number
  entries: RiskMatrixEntry[]
}

export interface PrivacyExposureVector {
  id: string
  channel: string
  sourceAgent: string
  leakRiskPercent: number
  piiClasses: string[]
  status: 'MASKED' | 'FLAGGED' | 'GUARDED'
}

export interface SimulationScenario {
  id: string
  name: string
  code: string
  targetNodeId: string
  targetNodeLabel: string
  summary: string
  expectedImpact: string
  resilienceDelta: number
  containmentDelta: number
  recoveryDelta: number
  privacyRiskDelta: number
  affectedLayerId: string
}

export interface DemoSimulationState {
  isRunning: boolean
  scenarioId: string
  progress: number
  stepLabel: string
  runCount: number
}

export interface NotificationItem {
  id: string
  title: string
  detail: string
  severity: SeverityLevel
  timeAgo: string
  throughputRpm?: number
}
