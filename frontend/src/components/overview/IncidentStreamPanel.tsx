import { AlertTriangle, ArrowUpRight, ShieldCheck } from 'lucide-react'
import type {
  ApiIncidentStatusUpdateRequest,
  ApiIncidentsResponse,
} from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface IncidentStreamPanelProps {
  incidentsResponse: ApiIncidentsResponse | null
  searchQuery: string
  isLoading: boolean
  canWriteWorkspace: boolean
  updatingIncidentId: string | null
  onSelectComponentNode: (nodeId: string) => void
  onUpdateIncidentStatus: (
    incidentId: string,
    status: ApiIncidentStatusUpdateRequest['status'],
  ) => Promise<void>
}

export function IncidentStreamPanel({
  incidentsResponse,
  searchQuery,
  isLoading,
  canWriteWorkspace,
  updatingIncidentId,
  onSelectComponentNode,
  onUpdateIncidentStatus,
}: IncidentStreamPanelProps) {
  const incidents = incidentsResponse?.incidents ?? []
  const normalized = searchQuery.trim().toLowerCase()
  const filtered = normalized
    ? incidents.filter(
        (inc) =>
          inc.title.toLowerCase().includes(normalized) ||
          inc.affected_component.toLowerCase().includes(normalized) ||
          inc.severity.toLowerCase().includes(normalized) ||
          inc.vector.toLowerCase().includes(normalized) ||
          inc.id.toLowerCase().includes(normalized),
      )
    : incidents

  return (
    <CyberPanel
      title="Incident Stream"
      subtitle="Computed structural, ShadowLeak & WhatIf incident feed"
      badge={incidentsResponse ? 'COMPUTED' : isLoading ? 'LOADING' : 'NOT RUN'}
      accent="critical"
      delay={0.12}
      headerAction={
        <span className="font-mono text-[10px] text-[#AAB6D6]">
          {filtered.length} events
        </span>
      }
    >
      <div className="space-y-2 max-h-[340px] flex-1 overflow-y-auto pr-1">
        {isLoading && !incidentsResponse ? (
          <div className="space-y-2">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-20 rounded-md bg-[#111A36]/60 animate-pulse" />
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded border border-dashed border-[#1E2B52] py-8 text-center">
            <ShieldCheck className="h-5 w-5 text-[#22E4FF]" />
            <p className="mt-2 text-xs text-[#AAB6D6]">
              {searchQuery
                ? `No incidents match "${searchQuery}".`
                : 'No incidents recorded for this workspace.'}
            </p>
          </div>
        ) : (
          filtered.map((incident) => {
            const statusTone =
              incident.status === 'SIMULATED'
                ? 'violet'
                : incident.status === 'INVESTIGATING'
                  ? 'critical'
                  : 'cyan'

            const sourceTag =
              incident.source_type === 'whatif'
                ? 'SIMULATED'
                : incident.source_type === 'telemetry'
                  ? 'OBSERVED'
                  : 'COMPUTED'

            const isUpdating = updatingIncidentId === incident.id

            return (
              <div
                key={incident.id}
                className="group rounded-md border border-[#1E2B52]/90 bg-[#0A1022]/85 p-2.5 transition hover:border-[#22E4FF]/55 hover:bg-[#111A36]/85"
              >
                <div className="flex items-start justify-between gap-2.5">
                  <button
                    type="button"
                    onClick={() => onSelectComponentNode(incident.affected_node_id)}
                    className="min-w-0 flex-1 text-left"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusPill
                        label={incident.severity}
                        severity={incident.severity}
                        pulse={incident.severity === 'CRITICAL'}
                      />
                      <span className="rounded border border-[#1E2B52] bg-[#111A36] px-1 py-0.5 font-mono text-[8px] text-[#AAB6D6]">
                        {sourceTag}
                      </span>
                    </div>

                    <div className="mt-1.5 flex items-center gap-1.5 text-xs font-medium text-[#EAF0FF] group-hover:text-[#22E4FF]">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#FF4D6A]" />
                      <span className="truncate">{incident.title}</span>
                    </div>

                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] text-[#AAB6D6]/80">
                      <span className="text-[#22E4FF]">{incident.affected_component}</span>
                      <span>·</span>
                      <span>{incident.vector}</span>
                    </div>
                  </button>

                  <div className="flex shrink-0 flex-col items-end gap-1.5">
                    <StatusPill label={incident.status} tone={statusTone} />
                    <button
                      type="button"
                      onClick={() => onSelectComponentNode(incident.affected_node_id)}
                      className="inline-flex items-center gap-0.5 font-mono text-[9px] text-[#AAB6D6]/70 hover:text-[#22E4FF]"
                    >
                      Focus
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  </div>
                </div>

                {/* Status Transition Controls */}
                <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5 border-t border-[#1E2B52]/65 pt-1.5">
                  <span className="font-mono text-[9px] text-[#AAB6D6]/65">
                    {incident.id}
                  </span>
                  {incident.source_type === 'whatif' ? (
                    <span className="font-mono text-[9px] text-[#F0ABFC]/85">
                      Counterfactual marker · clear WhatIf to remove
                    </span>
                  ) : (
                    <div className="flex items-center gap-1">
                      {incident.status !== 'CONTAINED' && (
                        <button
                          type="button"
                          disabled={isUpdating || !canWriteWorkspace}
                          title={
                            !canWriteWorkspace
                              ? 'Read-only VIEWER role cannot update incident statuses'
                              : undefined
                          }
                          onClick={() => void onUpdateIncidentStatus(incident.id, 'CONTAINED')}
                          className="rounded border border-[#22E4FF]/45 bg-[#22E4FF]/10 px-1.5 py-0.5 font-mono text-[9px] text-[#22E4FF] hover:bg-[#22E4FF]/20 disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          Contain
                        </button>
                      )}
                      {incident.status !== 'MITIGATED' && (
                        <button
                          type="button"
                          disabled={isUpdating || !canWriteWorkspace}
                          title={
                            !canWriteWorkspace
                              ? 'Read-only VIEWER role cannot update incident statuses'
                              : undefined
                          }
                          onClick={() => void onUpdateIncidentStatus(incident.id, 'MITIGATED')}
                          className="rounded border border-[#10B981]/45 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[9px] text-[#34D399] hover:bg-[#10B981]/20 disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          Mitigate
                        </button>
                      )}
                      {incident.status !== 'INVESTIGATING' && (
                        <button
                          type="button"
                          disabled={isUpdating || !canWriteWorkspace}
                          title={
                            !canWriteWorkspace
                              ? 'Read-only VIEWER role cannot update incident statuses'
                              : undefined
                          }
                          onClick={() =>
                            void onUpdateIncidentStatus(incident.id, 'INVESTIGATING')
                          }
                          className="rounded border border-[#1E2B52] bg-[#111A36] px-1.5 py-0.5 font-mono text-[9px] text-[#AAB6D6] hover:text-[#EAF0FF] disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          Reopen
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )
          })
        )}
      </div>
    </CyberPanel>
  )
}
