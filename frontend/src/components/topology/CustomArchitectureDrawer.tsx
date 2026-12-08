import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  FlaskConical,
  Loader2,
  Play,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react'
import { useState } from 'react'
import {
  analyzeArchitecture,
  fetchSampleArchitecture,
  validateArchitecture,
} from '../../services/nexusApi'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiValidationResponse,
} from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

export interface CustomSandboxResult {
  architecture: ApiArchitectureSchema
  analysis: ApiArchitectureAnalysisResponse
}

interface CustomArchitectureDrawerProps {
  open: boolean
  activeWorkspaceArchitecture: ApiArchitectureSchema | null
  isSandboxActive: boolean
  onApplySandbox: (result: CustomSandboxResult) => void
  onExitSandbox: () => void
  onClose: () => void
}

function parseArchitectureJson(rawJson: string): {
  parsed: ApiArchitectureSchema | null
  error: string | null
} {
  if (!rawJson.trim()) {
    return {
      parsed: null,
      error: 'Architecture JSON payload is empty. Load the active workspace or reference sample first.',
    }
  }

  let parsedUnknown: unknown
  try {
    parsedUnknown = JSON.parse(rawJson)
  } catch (err) {
    return {
      parsed: null,
      error: err instanceof Error ? `Invalid JSON syntax: ${err.message}` : 'Invalid JSON syntax.',
    }
  }

  if (typeof parsedUnknown !== 'object' || parsedUnknown === null || Array.isArray(parsedUnknown)) {
    return {
      parsed: null,
      error: 'Architecture payload must be a JSON object with architecture_id, name, nodes, and edges.',
    }
  }

  const candidate = parsedUnknown as Partial<ApiArchitectureSchema>
  if (!Array.isArray(candidate.nodes) || !Array.isArray(candidate.edges)) {
    return {
      parsed: null,
      error: 'Schema pre-check failed: payload must contain "nodes" and "edges" arrays.',
    }
  }

  return { parsed: candidate as ApiArchitectureSchema, error: null }
}

export function CustomArchitectureDrawer({
  open,
  activeWorkspaceArchitecture,
  isSandboxActive,
  onApplySandbox,
  onExitSandbox,
  onClose,
}: CustomArchitectureDrawerProps) {
  const [customJsonInput, setCustomJsonInput] = useState<string | null>(null)
  const [validationResult, setValidationResult] = useState<ApiValidationResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [isLoadingSample, setIsLoadingSample] = useState(false)
  const [isValidating, setIsValidating] = useState(false)
  const [isAnalyzing, setIsAnalyzing] = useState(false)

  if (!open) return null

  const jsonInput =
    customJsonInput !== null
      ? customJsonInput
      : activeWorkspaceArchitecture
        ? JSON.stringify(activeWorkspaceArchitecture, null, 2)
        : ''

  const handleLoadWorkspace = () => {
    if (!activeWorkspaceArchitecture) {
      setErrorMessage('No active workspace architecture loaded yet.')
      return
    }
    setCustomJsonInput(JSON.stringify(activeWorkspaceArchitecture, null, 2))
    setValidationResult(null)
    setErrorMessage(null)
  }

  const handleLoadSample = async () => {
    setIsLoadingSample(true)
    setErrorMessage(null)
    setValidationResult(null)
    try {
      const sample = await fetchSampleArchitecture()
      setCustomJsonInput(JSON.stringify(sample, null, 2))
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to load reference sample architecture.',
      )
    } finally {
      setIsLoadingSample(false)
    }
  }

  const handleValidate = async (): Promise<ApiArchitectureSchema | null> => {
    const { parsed, error } = parseArchitectureJson(jsonInput)
    if (!parsed || error) {
      setValidationResult(null)
      setErrorMessage(error)
      return null
    }

    setIsValidating(true)
    setErrorMessage(null)
    try {
      const validation = await validateArchitecture(parsed)
      setValidationResult(validation)
      return parsed
    } catch (err) {
      setValidationResult(null)
      setErrorMessage(err instanceof Error ? err.message : 'Schema validation failed.')
      return null
    } finally {
      setIsValidating(false)
    }
  }

  const handleAnalyze = async () => {
    const { parsed, error } = parseArchitectureJson(jsonInput)
    if (!parsed || error) {
      setValidationResult(null)
      setErrorMessage(error)
      return
    }

    setIsAnalyzing(true)
    setErrorMessage(null)
    try {
      // Always validate against backend Pydantic + NetworkX schema checks before analysis
      const validation = await validateArchitecture(parsed)
      setValidationResult(validation)
      if (!validation.valid) {
        setErrorMessage(validation.message || 'Architecture schema validation failed.')
        return
      }
      const analysis = await analyzeArchitecture(parsed)
      onApplySandbox({ architecture: parsed, analysis })
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Custom topology analysis failed.')
    } finally {
      setIsAnalyzing(false)
    }
  }

  const busy = isLoadingSample || isValidating || isAnalyzing

  return (
    <CyberPanel
      title="Custom Architecture Sandbox"
      subtitle="Validate & analyze custom JSON topologies via /api/v1/architectures/validate & /analyze (ephemeral · never overwrites workspace DB)"
      badge={isSandboxActive ? 'SANDBOX ACTIVE' : 'COMPUTED SANDBOX'}
      accent="violet"
      headerAction={
        <div className="flex items-center gap-2">
          {isSandboxActive && (
            <button
              type="button"
              onClick={onExitSandbox}
              className="inline-flex items-center gap-1 rounded border border-[#10B981]/50 bg-[#10B981]/10 px-2.5 py-1 font-mono text-[10px] font-semibold text-[#10B981] uppercase transition hover:bg-[#10B981]/20"
            >
              <RotateCcw className="h-3 w-3" />
              Return to Workspace
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Custom Architecture Sandbox"
            className="rounded border border-[#1E2B52] bg-[#0A1022] p-1 text-[#AAB6D6] transition hover:border-[#22E4FF] hover:text-[#22E4FF]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy || !activeWorkspaceArchitecture}
              onClick={handleLoadWorkspace}
              className="inline-flex items-center gap-1.5 rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 font-mono text-[11px] text-[#EAF0FF] transition hover:border-[#22E4FF]/60 hover:text-[#22E4FF] disabled:opacity-50"
            >
              <Code2 className="h-3.5 w-3.5 text-[#22E4FF]" />
              Load Active Workspace
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                void handleLoadSample()
              }}
              className="inline-flex items-center gap-1.5 rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 font-mono text-[11px] text-[#EAF0FF] transition hover:border-[#22E4FF]/60 hover:text-[#22E4FF] disabled:opacity-50"
            >
              {isLoadingSample ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#22E4FF]" />
              ) : (
                <Download className="h-3.5 w-3.5 text-[#22E4FF]" />
              )}
              Load Reference Sample
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                void handleValidate()
              }}
              className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/55 bg-[#22E4FF]/10 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.06em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/20 disabled:opacity-50"
            >
              {isValidating ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              Validate Schema
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                void handleAnalyze()
              }}
              className="inline-flex items-center gap-1.5 rounded border border-[#8B5CF6]/65 bg-[#8B5CF6]/20 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.06em] text-[#DDD6FE] uppercase transition hover:bg-[#8B5CF6]/30 disabled:opacity-50"
            >
              {isAnalyzing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              Analyze Custom Topology
            </button>
          </div>
        </div>

        <label className="block">
          <span className="sr-only">Architecture JSON Payload</span>
          <textarea
            value={jsonInput}
            onChange={(e) => {
              setCustomJsonInput(e.target.value)
              if (validationResult) setValidationResult(null)
              if (errorMessage) setErrorMessage(null)
            }}
            spellCheck={false}
            rows={12}
            placeholder="Paste a valid NEXUS-AI ArchitectureSchema JSON document..."
            className="w-full rounded-lg border border-[#1E2B52] bg-[#040814] p-3 font-mono text-[11px] leading-relaxed text-[#EAF0FF] outline-none transition focus:border-[#8B5CF6]"
          />
        </label>

        {errorMessage && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-[#FF4D6A]/50 bg-[#FF4D6A]/10 px-3 py-2 text-xs text-[#FFB3C0]"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#FF4D6A]" />
            <div>
              <div className="font-mono text-[10px] font-bold tracking-[0.08em] text-[#FF4D6A] uppercase">
                Validation / Analysis Error
              </div>
              <p className="mt-0.5 break-words font-mono text-[11px]">{errorMessage}</p>
            </div>
          </div>
        )}

        {validationResult && !errorMessage && (
          <div className="space-y-2 rounded-lg border border-[#10B981]/45 bg-[#10B981]/10 px-3 py-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[#10B981]">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span className="font-mono text-[11px] font-semibold">
                  {validationResult.message}
                </span>
              </div>
              <div className="flex items-center gap-1.5 font-mono text-[10px] text-[#EAF0FF]">
                <StatusPill label={`${validationResult.node_count} NODES`} tone="cyan" />
                <StatusPill label={`${validationResult.edge_count} EDGES`} tone="blue" />
              </div>
            </div>
            <div className="font-mono text-[10px] text-[#AAB6D6]">
              Schema ID: <span className="text-[#EAF0FF]">{validationResult.architecture_id}</span> ·
              Name: <span className="text-[#EAF0FF]">{validationResult.architecture_name}</span>
            </div>
            {validationResult.warnings.length > 0 && (
              <div className="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2.5 py-1.5">
                <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-[#FBBF24] uppercase">
                  <FlaskConical className="h-3 w-3" />
                  Structural Pre-Check Warnings ({validationResult.warnings.length})
                </div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono text-[10px] text-[#FDE68A]">
                  {validationResult.warnings.map((warning, idx) => (
                    <li key={`${idx}-${warning.slice(0, 24)}`}>{warning}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </CyberPanel>
  )
}
