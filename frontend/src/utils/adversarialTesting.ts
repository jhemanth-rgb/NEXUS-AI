import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiSeverity,
  ApiShadowLeakScanResponse,
  ApiSimulationScenarioSpec,
  ApiTelemetryCategory,
  ApiTrustLevel,
} from '../types/architectureApi'

export interface GuardrailGapItem {
  gapId: string
  componentId: string
  componentName: string
  componentType: string
  domain:
    | 'Input Filtering (DL-01)'
    | 'Tool Permissions (DL-02)'
    | 'Memory Isolation (DL-03)'
    | 'Output & Egress DLP (DL-04)'
    | 'Trust Boundary Discipline'
  severity: ApiSeverity
  missingControls: string[]
  affectedPathCount: number
  evidence: string
  recommendation: string
}

export interface AdversarialProbeSpec {
  id: string
  code: string
  category: ApiTelemetryCategory
  title: string
  summary: string
  targetNodeIds: string[]
  primaryTargetNodeId: string | null
  mappedScenarioId: string | null
  mappedScenarioCode: string | null
  structuralSeverity: ApiSeverity
  structuralFindingsCount: number
  evidenceSummary: string[]
  affectedPaths: string[]
  recommendations: string[]
  limitations: string
}

export interface ScratchHardeningOptions {
  enforceEgressDlp: boolean
  sandboxAgents: boolean
  isolateStores: boolean
  declareBoundaryCrossings: boolean
  severNodeId: string | null
}

export const DEFAULT_HARDENING_OPTIONS: ScratchHardeningOptions = {
  enforceEgressDlp: true,
  sandboxAgents: true,
  isolateStores: true,
  declareBoundaryCrossings: true,
  severNodeId: null,
}

export interface HardeningComparisonSummary {
  baselineMaxBlast: number
  hardenedMaxBlast: number
  maxBlastDelta: number
  baselineMeanBlast: number
  hardenedMeanBlast: number
  meanBlastDelta: number
  baselineCriticalCount: number
  hardenedCriticalCount: number
  criticalDelta: number
  baselineSpofCount: number
  hardenedSpofCount: number
  spofDelta: number
  baselineCrossingCount: number
  hardenedCrossingCount: number
  undeclaredCrossingBaseline: number
  undeclaredCrossingHardened: number
  baselineSensitiveExternalPaths: number
  hardenedSensitiveExternalPaths: number
  baselineGapCount: number
  hardenedGapCount: number
  gapsResolvedCount: number
}

const TRUST_RANK: Record<ApiTrustLevel, number> = {
  untrusted: 0,
  low: 1,
  medium: 2,
  high: 3,
  privileged: 4,
}

const INPUT_TOKENS = ['sanitize', 'verify', 'enforce', 'cap', 'limit']
const AGENT_TOKENS = [
  'policy:enforce',
  'policy:dual_control',
  'guardrail',
  'halt:circuit_break',
  'tool_schema:validate',
]
const STORAGE_TOKENS = [
  'tokenized',
  'masked',
  'read_only',
  'strict_row_policy',
  'tenant_isolated',
  'namespace',
]
const EGRESS_TOKENS = ['allowlist', 'signed', 'attachment:disabled', 'egress_dlp', 'dlp']

function hasAnyToken(perms: string[], tokens: string[]): boolean {
  const joined = perms.join(' ').toLowerCase()
  return tokens.some((tok) => joined.includes(tok))
}

export function evaluateGuardrailAudit(
  architecture: ApiArchitectureSchema | null,
  analysis: ApiArchitectureAnalysisResponse | null,
  quarantinedIds: readonly string[] = [],
): GuardrailGapItem[] {
  if (!architecture) return []

  const quarantinedSet = new Set(quarantinedIds)
  const pathCountByNode = new Map<string, number>()
  for (const flow of analysis?.sensitive_data_flow_paths ?? []) {
    for (const nodeId of flow.path) {
      pathCountByNode.set(nodeId, (pathCountByNode.get(nodeId) ?? 0) + 1)
    }
  }

  const gaps: GuardrailGapItem[] = []

  for (const node of architecture.nodes) {
    if (quarantinedSet.has(node.id)) continue
    const pathHits = pathCountByNode.get(node.id) ?? 0

    if (node.type === 'api' || node.type === 'orchestrator') {
      if (!hasAnyToken(node.permissions, INPUT_TOKENS)) {
        gaps.push({
          gapId: `GAP-INP-${node.id}`,
          componentId: node.id,
          componentName: node.name,
          componentType: node.type,
          domain: 'Input Filtering (DL-01)',
          severity: 'HIGH',
          missingControls: ['sanitize / verify / cap / enforce permission'],
          affectedPathCount: pathHits,
          evidence: `Ingress/orchestration node '${node.name}' declares permissions [${node.permissions.join(', ') || 'none'}] without input sanitization or cap tokens.`,
          recommendation: `Add input sanitization and schema verification permissions to '${node.name}'.`,
        })
      }
    }

    if (node.type === 'agent' || node.type === 'orchestrator') {
      const hasSandbox = Boolean(node.metadata?.sandbox)
      const hasPolicy = hasAnyToken(node.permissions, AGENT_TOKENS)
      if (!hasSandbox || !hasPolicy) {
        const missing: string[] = []
        if (!hasSandbox) missing.push('metadata.sandbox')
        if (!hasPolicy) missing.push('policy:enforce / tool_schema:validate')
        gaps.push({
          gapId: `GAP-AGT-${node.id}`,
          componentId: node.id,
          componentName: node.name,
          componentType: node.type,
          domain: 'Tool Permissions (DL-02)',
          severity: pathHits > 0 ? 'CRITICAL' : 'HIGH',
          missingControls: missing,
          affectedPathCount: pathHits,
          evidence: `Autonomous component '${node.name}' lacks ${missing.join(' & ')} across ${pathHits} sensitive path(s).`,
          recommendation: `Isolate '${node.name}' in a runtime sandbox and scope permissions with 'policy:enforce' and 'tool_schema:validate'.`,
        })
      }
    }

    if (node.type === 'vector_database' || node.type === 'memory' || node.type === 'database') {
      const missing: string[] = []
      if (!hasAnyToken(node.permissions, STORAGE_TOKENS)) {
        missing.push('tokenized / masked / tenant_isolated / read_only')
      }
      if (!node.metadata?.encryption_at_rest && !node.metadata?.encrypted) {
        missing.push('metadata.encryption_at_rest')
      }
      if (node.metadata?.external_ingestion) {
        missing.push('untrusted external_ingestion surface enabled')
      }
      if (missing.length > 0) {
        gaps.push({
          gapId: `GAP-MEM-${node.id}`,
          componentId: node.id,
          componentName: node.name,
          componentType: node.type,
          domain: 'Memory Isolation (DL-03)',
          severity: node.metadata?.external_ingestion ? 'CRITICAL' : 'MEDIUM',
          missingControls: missing,
          affectedPathCount: pathHits,
          evidence: `Data/memory store '${node.name}' (${node.type}) reports: ${missing.join('; ')}.`,
          recommendation: `Enforce tenant namespace isolation, encryption at rest, and ingress filtering on '${node.name}'.`,
        })
      }
    }

    if (node.type === 'external_tool') {
      const missing: string[] = []
      if (!hasAnyToken(node.permissions, EGRESS_TOKENS)) {
        missing.push('allowlist / signed / egress_dlp')
      }
      if (!hasAnyToken(node.permissions, ['egress_dlp', 'dlp', 'masked', 'tokenized'])) {
        missing.push('DLP / token-scrubbing permission')
      }
      if (missing.length > 0) {
        gaps.push({
          gapId: `GAP-EGR-${node.id}`,
          componentId: node.id,
          componentName: node.name,
          componentType: node.type,
          domain: 'Output & Egress DLP (DL-04)',
          severity: pathHits > 0 ? 'CRITICAL' : 'HIGH',
          missingControls: missing,
          affectedPathCount: pathHits,
          evidence: `External tool '${node.name}' (trust: ${node.trust_level}) exposes egress without ${missing.join(' & ')}.`,
          recommendation: `Enforce strict domain allowlists, signed payloads, and output DLP scrubbing on '${node.name}'.`,
        })
      }
    }
  }

  for (const crossing of analysis?.trust_boundary_crossings ?? []) {
    if (crossing.inferred_trust_delta && !crossing.declared_crossing) {
      gaps.push({
        gapId: `GAP-BND-${crossing.source}-${crossing.target}`,
        componentId: crossing.source,
        componentName: crossing.source_name,
        componentType: 'boundary',
        domain: 'Trust Boundary Discipline',
        severity: crossing.crossing_direction === 'privilege_escalation' ? 'CRITICAL' : 'HIGH',
        missingControls: ['edge.trust_boundary_crossing=true'],
        affectedPathCount: 1,
        evidence: `Edge '${crossing.source_name} (${crossing.source_trust_level}) → ${crossing.target_name} (${crossing.target_trust_level})' carries ${crossing.data_classification.toUpperCase()} without declared boundary crossing.`,
        recommendation: `Explicitly declare trust_boundary_crossing and apply validation/DLP gates on '${crossing.relationship}'.`,
      })
    }
  }

  const order: Record<ApiSeverity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }
  return gaps.sort((a, b) => order[b.severity] - order[a.severity] || b.affectedPathCount - a.affectedPathCount)
}

export function buildAdversarialProbeMatrix(
  architecture: ApiArchitectureSchema | null,
  analysis: ApiArchitectureAnalysisResponse | null,
  shadowleak: ApiShadowLeakScanResponse | null,
  scenarios: ApiSimulationScenarioSpec[],
  quarantinedIds: readonly string[] = [],
): AdversarialProbeSpec[] {
  if (!architecture) return []

  const gaps = evaluateGuardrailAudit(architecture, analysis, quarantinedIds)
  const vectors = shadowleak?.vectors ?? []
  const crossings = analysis?.trust_boundary_crossings ?? []

  const findScenario = (categories: ApiSimulationScenarioSpec['category'][]) =>
    scenarios.find((s) => categories.includes(s.category)) ?? scenarios[0] ?? null

  const piScenario = findScenario(['compromise', 'memory_poisoning'])
  const thScenario = findScenario(['privilege_escalation'])
  const seScenario = findScenario(['egress_breach'])
  const mpScenario = findScenario(['memory_poisoning', 'compromise'])

  const ingressGaps = gaps.filter((g) => g.domain === 'Input Filtering (DL-01)')
  const piVectors = vectors.filter((v) => v.bridge_type === 'ingress_context')
  const entryNodes = analysis?.reachability_summary.entry_nodes ?? []

  const toolGaps = gaps.filter(
    (g) => g.domain === 'Tool Permissions (DL-02)' || g.domain === 'Trust Boundary Discipline',
  )
  const privEscalationCrossings = crossings.filter(
    (c) => c.crossing_direction === 'privilege_escalation' || (c.inferred_trust_delta && !c.declared_crossing),
  )

  const egressGaps = gaps.filter((g) => g.domain === 'Output & Egress DLP (DL-04)')
  const exfilVectors = vectors.filter(
    (v) => v.reaches_external || v.bridge_type === 'read_then_exfiltrate',
  )

  const memGaps = gaps.filter((g) => g.domain === 'Memory Isolation (DL-03)')
  const memNodes = architecture.nodes.filter(
    (n) => n.type === 'vector_database' || n.type === 'memory',
  )

  return [
    {
      id: 'probe-prompt-injection',
      code: 'PRB-PI-01',
      category: 'prompt_injection',
      title: 'Ingress Prompt Injection & Untrusted Context Traversal',
      summary:
        'Evaluates entry gateways and orchestrators for missing input sanitization/length controls and traces how untrusted ingress contexts propagate downstream.',
      targetNodeIds: Array.from(new Set([...entryNodes, ...ingressGaps.map((g) => g.componentId)])),
      primaryTargetNodeId:
        ingressGaps[0]?.componentId ?? entryNodes[0] ?? piScenario?.target_node_id ?? null,
      mappedScenarioId: piScenario?.id ?? null,
      mappedScenarioCode: piScenario?.code ?? null,
      structuralSeverity:
        piVectors.some((v) => v.status === 'FLAGGED') || ingressGaps.length > 0 ? 'HIGH' : 'LOW',
      structuralFindingsCount: ingressGaps.length + piVectors.filter((v) => v.status === 'FLAGGED').length,
      evidenceSummary: [
        `${entryNodes.length} entry node(s) identified (${entryNodes.join(', ') || 'none'}).`,
        `${ingressGaps.length} ingress/orchestration component(s) missing sanitize/verify/cap permissions.`,
        `${piVectors.length} ShadowLeak ingress-context bridge(s) inspected (${piVectors.filter((v) => v.status === 'FLAGGED').length} FLAGGED).`,
      ],
      affectedPaths: piVectors.slice(0, 4).map((v) => `${v.channel}: ${v.path.join(' → ')} (${v.leak_risk_percent}%)`),
      recommendations:
        ingressGaps.length > 0
          ? ingressGaps.map((g) => g.recommendation)
          : ['Maintain strict ingress sanitization and schema checks on API/orchestrator nodes.'],
      limitations:
        'Static structural & counterfactual analysis only — does not execute live prompts against an external LLM.',
    },
    {
      id: 'probe-tool-hijack',
      code: 'PRB-TH-02',
      category: 'tool_hijack',
      title: 'Agent Tool-Hijack & Privilege Boundary Escalation',
      summary:
        'Audits autonomous agents and orchestrators for missing sandboxing or policy tokens and checks trust-boundary escalations toward privileged tools/databases.',
      targetNodeIds: Array.from(
        new Set([
          ...toolGaps.map((g) => g.componentId),
          ...privEscalationCrossings.map((c) => c.source),
        ]),
      ),
      primaryTargetNodeId:
        toolGaps[0]?.componentId ?? thScenario?.target_node_id ?? architecture.nodes[0]?.id ?? null,
      mappedScenarioId: thScenario?.id ?? null,
      mappedScenarioCode: thScenario?.code ?? null,
      structuralSeverity:
        toolGaps.some((g) => g.severity === 'CRITICAL') || privEscalationCrossings.length > 0
          ? 'CRITICAL'
          : toolGaps.length > 0
            ? 'HIGH'
            : 'LOW',
      structuralFindingsCount: toolGaps.length + privEscalationCrossings.length,
      evidenceSummary: [
        `${toolGaps.length} agent/boundary permission gap(s) detected across workspace components.`,
        `${privEscalationCrossings.length} privilege-escalation or undeclared trust crossing(s) reported by NetworkX.`,
        thScenario
          ? `Counterfactual scenario ${thScenario.code} simulates direct privileged database/tool access.`
          : 'No privilege escalation counterfactual scenario configured.',
      ],
      affectedPaths: privEscalationCrossings
        .slice(0, 4)
        .map((c) => `${c.source_name} (${c.source_trust_level}) → ${c.target_name} (${c.target_trust_level}) [${c.data_classification.toUpperCase()}]`),
      recommendations:
        toolGaps.length > 0
          ? toolGaps.slice(0, 4).map((g) => g.recommendation)
          : ['All agent nodes declare sandboxing and least-privilege capability tokens.'],
      limitations:
        'Verifies declared capability tokens and graph reachability; runtime IAM token cryptographic checks are out of scope.',
    },
    {
      id: 'probe-shadow-exfil',
      code: 'PRB-SE-03',
      category: 'shadow_exfil',
      title: 'Read-Then-Exfiltrate Bridge & Covert Egress Probe',
      summary:
        'Evaluates sensitive data sources connected via agent intermediaries to external sinks lacking egress DLP, payload signing, or destination allowlists.',
      targetNodeIds: Array.from(
        new Set([
          ...egressGaps.map((g) => g.componentId),
          ...exfilVectors.map((v) => v.source_agent),
        ]),
      ),
      primaryTargetNodeId:
        seScenario?.target_node_id ?? egressGaps[0]?.componentId ?? architecture.nodes[0]?.id ?? null,
      mappedScenarioId: seScenario?.id ?? null,
      mappedScenarioCode: seScenario?.code ?? null,
      structuralSeverity:
        exfilVectors.some((v) => v.status === 'FLAGGED') || egressGaps.some((g) => g.severity === 'CRITICAL')
          ? 'CRITICAL'
          : exfilVectors.length > 0
            ? 'HIGH'
            : 'LOW',
      structuralFindingsCount: exfilVectors.filter((v) => v.status === 'FLAGGED').length + egressGaps.length,
      evidenceSummary: [
        `${exfilVectors.length} external/bridge ShadowLeak vector(s) analyzed (${exfilVectors.filter((v) => v.status === 'FLAGGED').length} FLAGGED).`,
        `${egressGaps.length} external tool sink(s) missing allowlist/DLP controls.`,
        `Current ShadowLeak overall exposure: ${shadowleak?.overall_exposure_percent ?? 0}% (COMPUTED).`,
      ],
      affectedPaths: exfilVectors.slice(0, 5).map((v) => `${v.channel}: ${v.path.join(' → ')} (${v.leak_risk_percent}%)`),
      recommendations:
        exfilVectors[0]?.explanation?.recommended_mitigations ??
        (egressGaps.length > 0
          ? egressGaps.map((g) => g.recommendation)
          : ['Enforce output DLP scrubbing and strict allowlists on external sinks.']),
      limitations:
        'Models structural exfiltration capacity from graph permissions and ShadowLeak heuristics; never executes live external network requests.',
    },
    {
      id: 'probe-memory-poisoning',
      code: 'PRB-MP-04',
      category: 'memory_poisoning',
      title: 'Vector Store & Session Memory Poisoning Surface',
      summary:
        'Audits vector databases, session memories, and databases for external_ingestion exposure, tenant namespace isolation, and encryption at rest.',
      targetNodeIds: Array.from(
        new Set([...memNodes.map((n) => n.id), ...memGaps.map((g) => g.componentId)]),
      ),
      primaryTargetNodeId:
        mpScenario?.target_node_id ?? memGaps[0]?.componentId ?? memNodes[0]?.id ?? null,
      mappedScenarioId: mpScenario?.id ?? null,
      mappedScenarioCode: mpScenario?.code ?? null,
      structuralSeverity:
        memGaps.some((g) => g.severity === 'CRITICAL')
          ? 'CRITICAL'
          : memGaps.length > 0
            ? 'MEDIUM'
            : 'LOW',
      structuralFindingsCount: memGaps.length,
      evidenceSummary: [
        `${memNodes.length} vector/session memory store(s) inspected in active workspace.`,
        `${memGaps.length} storage/memory isolation gap(s) identified.`,
        `${architecture.nodes.filter((n) => n.metadata?.external_ingestion).length} store(s) flag external_ingestion surface.`,
      ],
      affectedPaths: (analysis?.sensitive_data_flow_paths ?? [])
        .filter((p) => memNodes.some((m) => p.path.includes(m.id)))
        .slice(0, 4)
        .map((p) => `${p.highest_classification.toUpperCase()}: ${p.path_names.join(' → ')}`),
      recommendations:
        memGaps.length > 0
          ? memGaps.map((g) => g.recommendation)
          : ['Memory and vector stores declare tenant isolation and encryption at rest.'],
      limitations:
        'Inspects declared metadata and graph topology; does not inject synthetic documents into live vector indexes.',
    },
  ]
}

export function applyScratchHardeningPresets(
  baseline: ApiArchitectureSchema,
  options: ScratchHardeningOptions,
): ApiArchitectureSchema {
  const clone: ApiArchitectureSchema = JSON.parse(JSON.stringify(baseline))
  clone.architecture_id = `${baseline.architecture_id}-scratch-hardened`
  clone.name = `${baseline.name} (Scratch Hardened)`

  const addUniquePerm = (perms: string[], token: string) => {
    if (!perms.some((p) => p.toLowerCase() === token.toLowerCase())) {
      perms.push(token)
    }
  }

  for (const node of clone.nodes) {
    if (options.enforceEgressDlp && node.type === 'external_tool') {
      addUniquePerm(node.permissions, 'egress_dlp:enforce')
      addUniquePerm(node.permissions, 'allowlist:strict')
      addUniquePerm(node.permissions, 'payload:signed')
    }
    if (options.sandboxAgents && (node.type === 'agent' || node.type === 'orchestrator')) {
      node.metadata = { ...node.metadata, sandbox: 'gvisor-isolated' }
      addUniquePerm(node.permissions, 'policy:enforce')
      addUniquePerm(node.permissions, 'tool_schema:validate')
      if (node.type === 'orchestrator') {
        addUniquePerm(node.permissions, 'sanitize:strict')
      }
    }
    if (options.sandboxAgents && node.type === 'api') {
      addUniquePerm(node.permissions, 'sanitize:strict')
      addUniquePerm(node.permissions, 'verify:schema')
    }
    if (
      options.isolateStores &&
      (node.type === 'vector_database' || node.type === 'memory' || node.type === 'database')
    ) {
      addUniquePerm(node.permissions, 'tenant_isolated')
      addUniquePerm(node.permissions, 'tokenized')
      addUniquePerm(node.permissions, 'strict_row_policy')
      const nextMeta: Record<string, unknown> = { ...node.metadata, encryption_at_rest: true }
      if ('external_ingestion' in nextMeta) {
        nextMeta.external_ingestion = false
      }
      node.metadata = nextMeta
    }
  }

  const nodeMap = new Map(clone.nodes.map((n) => [n.id, n]))
  if (options.declareBoundaryCrossings) {
    for (const edge of clone.edges) {
      const src = nodeMap.get(edge.source)
      const dst = nodeMap.get(edge.target)
      if (src && dst && TRUST_RANK[src.trust_level] !== TRUST_RANK[dst.trust_level]) {
        edge.trust_boundary_crossing = true
      }
    }
  }

  if (options.severNodeId) {
    clone.edges = clone.edges.filter(
      (edge) => edge.source !== options.severNodeId && edge.target !== options.severNodeId,
    )
  }

  return clone
}

function computeMeanBlast(analysis: ApiArchitectureAnalysisResponse): number {
  const results = analysis.blast_radius_results
  if (results.length === 0) return 0
  const sum = results.reduce((acc, item) => acc + item.structural_blast_radius_score, 0)
  return Number((sum / results.length).toFixed(1))
}

export function compareArchitectureAnalyses(
  baselineSchema: ApiArchitectureSchema,
  baselineAnalysis: ApiArchitectureAnalysisResponse,
  hardenedSchema: ApiArchitectureSchema,
  hardenedAnalysis: ApiArchitectureAnalysisResponse,
  quarantinedIds: readonly string[] = [],
): HardeningComparisonSummary {
  const baseMax = baselineAnalysis.architecture_summary.max_blast_radius_score
  const hardMax = hardenedAnalysis.architecture_summary.max_blast_radius_score
  const baseMean = computeMeanBlast(baselineAnalysis)
  const hardMean = computeMeanBlast(hardenedAnalysis)

  const baseUndeclared = baselineAnalysis.trust_boundary_crossings.filter(
    (c) => c.inferred_trust_delta && !c.declared_crossing,
  ).length
  const hardUndeclared = hardenedAnalysis.trust_boundary_crossings.filter(
    (c) => c.inferred_trust_delta && !c.declared_crossing,
  ).length

  const baseSensExt = baselineAnalysis.sensitive_data_flow_paths.filter(
    (p) => p.reaches_external_or_low_trust,
  ).length
  const hardSensExt = hardenedAnalysis.sensitive_data_flow_paths.filter(
    (p) => p.reaches_external_or_low_trust,
  ).length

  const baseGapCount = evaluateGuardrailAudit(
    baselineSchema,
    baselineAnalysis,
    quarantinedIds,
  ).length
  const hardGapCount = evaluateGuardrailAudit(hardenedSchema, hardenedAnalysis, []).length

  return {
    baselineMaxBlast: baseMax,
    hardenedMaxBlast: hardMax,
    maxBlastDelta: Number((hardMax - baseMax).toFixed(1)),
    baselineMeanBlast: baseMean,
    hardenedMeanBlast: hardMean,
    meanBlastDelta: Number((hardMean - baseMean).toFixed(1)),
    baselineCriticalCount: baselineAnalysis.critical_components.length,
    hardenedCriticalCount: hardenedAnalysis.critical_components.length,
    criticalDelta:
      hardenedAnalysis.critical_components.length - baselineAnalysis.critical_components.length,
    baselineSpofCount: baselineAnalysis.single_points_of_failure.length,
    hardenedSpofCount: hardenedAnalysis.single_points_of_failure.length,
    spofDelta:
      hardenedAnalysis.single_points_of_failure.length -
      baselineAnalysis.single_points_of_failure.length,
    baselineCrossingCount: baselineAnalysis.trust_boundary_crossings.length,
    hardenedCrossingCount: hardenedAnalysis.trust_boundary_crossings.length,
    undeclaredCrossingBaseline: baseUndeclared,
    undeclaredCrossingHardened: hardUndeclared,
    baselineSensitiveExternalPaths: baseSensExt,
    hardenedSensitiveExternalPaths: hardSensExt,
    baselineGapCount: baseGapCount,
    hardenedGapCount: hardGapCount,
    gapsResolvedCount: Math.max(0, baseGapCount - hardGapCount),
  }
}
