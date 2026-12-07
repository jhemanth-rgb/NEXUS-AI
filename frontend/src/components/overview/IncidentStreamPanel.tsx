import { AlertTriangle, ArrowUpRight, ShieldCheck } from 'lucide-react'
import type { IncidentItem } from '../../types/commandCenter'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface IncidentStreamPanelProps {
  incidents: IncidentItem[]
  searchQuery: string
  onSelectComponentNode: (nodeId: string) => void
}

export function IncidentStreamPanel({
  incidents,
  searchQuery,
  onSelectComponentNode,
}: IncidentStreamPanelProps) {
  const normalized = searchQuery.trim().toLowerCase()
  const filtered = normalized
    ? incidents.filter(
        (inc) =>
          inc.title.toLowerCase().includes(normalized) ||
          inc.affectedComponent.toLowerCase().includes(normalized) ||
          inc.severity.toLowerCase().includes(normalized) ||
          inc.vector.toLowerCase().includes(normalized) ||
          inc.id.toLowerCase().includes(normalized),
      )
    : incidents

  return (
    <CyberPanel
      title="Incident Stream"
      subtitle="Live demo threat & anomaly telemetry across agent components"
      accent="critical"
      delay={0.12}
      headerAction={
        <span className="font-mono text-[10px] text-[#AAB6D6]">
          {filtered.length} events
        </span>
      }
    >
      <div className="space-y-2 max-h-[340px] flex-1 overflow-y-auto pr-1">
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded border border-dashed border-[#1E2B52] py-8 text-center">
            <ShieldCheck className="h-5 w-5 text-[#22E4FF]" />
            <p className="mt-2 text-xs text-[#AAB6D6]">
              No demo incidents match "{searchQuery}".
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

            return (
              <button
                key={incident.id}
                type="button"
                onClick={() => onSelectComponentNode(incident.affectedNodeId)}
                className="group flex w-full items-start justify-between gap-2.5 rounded-md border border-[#1E2B52]/90 bg-[#0A1022]/85 p-2.5 text-left transition hover:border-[#22E4FF]/55 hover:bg-[#111A36]/85"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <StatusPill
                      label={incident.severity}
                      severity={incident.severity}
                      pulse={incident.severity === 'CRITICAL'}
                    />
                    <span className="font-mono text-[10px] text-[#AAB6D6]/80">
                      {incident.id}
                    </span>
                    {incident.isDemoSimulation && (
                      <span className="rounded border border-[#C026D3]/50 bg-[#C026D3]/15 px-1.5 py-0.5 font-mono text-[8px] text-[#F0ABFC]">
                        WHATIF SIM
                      </span>
                    )}
                  </div>

                  <div className="mt-1.5 flex items-center gap-1.5 text-xs font-medium text-[#EAF0FF] group-hover:text-[#22E4FF]">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#FF4D6A]" />
                    <span className="truncate">{incident.title}</span>
                  </div>

                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] text-[#AAB6D6]/80">
                    <span className="text-[#22E4FF]">{incident.affectedComponent}</span>
                    <span>·</span>
                    <span>{incident.vector}</span>
                  </div>
                </div>

                <div className="flex shrink-0 flex-col items-end gap-1.5">
                  <StatusPill label={incident.status} tone={statusTone} />
                  <span className="inline-flex items-center gap-0.5 font-mono text-[9px] text-[#AAB6D6]/70 group-hover:text-[#22E4FF]">
                    {incident.timestamp}
                    <ArrowUpRight className="h-3 w-3" />
                  </span>
                </div>
              </button>
            )
          })
        )}
      </div>
    </CyberPanel>
  )
}
