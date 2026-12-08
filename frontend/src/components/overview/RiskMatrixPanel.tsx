import type { ApiRiskCellResponse, ApiRiskMatrixResponse } from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface RiskMatrixPanelProps {
  riskMatrix: ApiRiskMatrixResponse | null
  selectedCell: ApiRiskCellResponse | null
  isLoading: boolean
  onSelectCell: (cell: ApiRiskCellResponse) => void
  onSelectNode: (nodeId: string) => void
}

function getCellColor(score: number, count: number) {
  if (count === 0) {
    return 'border-[#1E2B52]/70 bg-[#070C1B] text-[#AAB6D6]/35'
  }
  if (score >= 15) {
    return 'border-[#FF4D6A]/70 bg-[#FF4D6A]/22 text-[#FF8FA3] shadow-[inset_0_0_12px_rgba(255,77,106,0.22)]'
  }
  if (score >= 10) {
    return 'border-[#C026D3]/65 bg-[#C026D3]/20 text-[#F0ABFC]'
  }
  if (score >= 6) {
    return 'border-[#8B5CF6]/60 bg-[#8B5CF6]/20 text-[#C4B5FD]'
  }
  return 'border-[#22E4FF]/50 bg-[#22E4FF]/14 text-[#22E4FF]'
}

export function RiskMatrixPanel({
  riskMatrix,
  selectedCell,
  isLoading,
  onSelectCell,
  onSelectNode,
}: RiskMatrixPanelProps) {
  const impacts = [5, 4, 3, 2, 1]
  const likelihoods = [1, 2, 3, 4, 5]
  const cells = riskMatrix?.cells ?? []

  return (
    <CyberPanel
      title="5×5 Risk Matrix"
      subtitle={
        riskMatrix
          ? `${riskMatrix.total_risks} graph & incident risks mapped dynamically`
          : 'Click any matrix cell to inspect computed structural risk'
      }
      badge={riskMatrix ? riskMatrix.provenance : isLoading ? 'LOADING' : 'NOT RUN'}
      accent="violet"
      delay={0.14}
    >
      {isLoading && cells.length === 0 ? (
        <div className="flex flex-1 flex-col gap-3">
          <div className="h-48 rounded bg-[#111A36]/60 animate-pulse" />
          <div className="h-24 rounded bg-[#111A36]/40 animate-pulse" />
        </div>
      ) : cells.length === 0 ? (
        <div className="flex flex-1 items-center justify-center rounded border border-dashed border-[#1E2B52] p-6 text-center text-xs text-[#AAB6D6]">
          Risk matrix unavailable while backend is disconnected.
        </div>
      ) : (
        <div className="flex flex-1 flex-col justify-between gap-3">
          <div className="flex gap-2">
            <div className="flex items-center justify-center">
              <span className="-rotate-90 font-mono text-[9px] tracking-[0.16em] text-[#AAB6D6]/70 uppercase whitespace-nowrap">
                IMPACT →
              </span>
            </div>

            <div className="flex-1">
              <div className="grid grid-cols-5 gap-1.5">
                {impacts.map((impact) =>
                  likelihoods.map((likelihood) => {
                    const cell = cells.find(
                      (c) => c.impact === impact && c.likelihood === likelihood,
                    ) ?? {
                      impact,
                      likelihood,
                      count: 0,
                      score: impact * likelihood,
                      entries: [],
                    }
                    const isSelected =
                      selectedCell?.impact === impact &&
                      selectedCell?.likelihood === likelihood

                    return (
                      <button
                        key={`${impact}-${likelihood}`}
                        type="button"
                        onClick={() => onSelectCell(cell)}
                        aria-label={`Impact ${impact}, Likelihood ${likelihood}, ${cell.count} risks`}
                        className={`flex h-9 items-center justify-center rounded border font-display text-xs font-bold transition ${getCellColor(
                          cell.score,
                          cell.count,
                        )} ${
                          isSelected
                            ? 'ring-2 ring-[#22E4FF] ring-offset-1 ring-offset-[#02040A] scale-[1.03]'
                            : 'hover:border-[#22E4FF]/80'
                        }`}
                      >
                        {cell.count > 0 ? cell.count : '·'}
                      </button>
                    )
                  }),
                )}
              </div>
              <div className="mt-1.5 flex items-center justify-between font-mono text-[9px] text-[#AAB6D6]/70">
                <span>L1 Rare</span>
                <span className="tracking-[0.14em] uppercase">LIKELIHOOD →</span>
                <span>L5 Certain</span>
              </div>
            </div>
          </div>

          <div className="mt-3 max-h-[175px] overflow-y-auto rounded-md border border-[#1E2B52] bg-[#060B18]/90 p-2.5">
            {selectedCell ? (
              <>
                <div className="flex items-center justify-between gap-2 border-b border-[#1E2B52]/70 pb-1.5">
                  <span className="font-mono text-[10px] font-semibold text-[#22E4FF]">
                    CELL I{selectedCell.impact} × L{selectedCell.likelihood} (SCORE{' '}
                    {selectedCell.score})
                  </span>
                  <span className="font-mono text-[9px] text-[#AAB6D6]">
                    {selectedCell.count} item{selectedCell.count === 1 ? '' : 's'}
                  </span>
                </div>
                {selectedCell.entries.length === 0 ? (
                  <p className="mt-2 text-[11px] text-[#AAB6D6]/75">
                    No computed risks at this Impact × Likelihood coordinate.
                  </p>
                ) : (
                  <div className="mt-2 space-y-1.5">
                    {selectedCell.entries.map((entry) => (
                      <button
                        key={entry.id}
                        type="button"
                        onClick={() => onSelectNode(entry.component_id)}
                        className="flex w-full items-center justify-between gap-2 rounded px-1 py-0.5 text-left text-[11px] transition hover:bg-[#111A36]"
                      >
                        <div className="min-w-0">
                          <span className="font-medium text-[#EAF0FF]">{entry.title}</span>
                          <span className="ml-1.5 font-mono text-[9px] text-[#AAB6D6]">
                            ({entry.component})
                          </span>
                        </div>
                        <StatusPill label={entry.severity} severity={entry.severity} />
                      </button>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <p className="text-[11px] text-[#AAB6D6]/80">
                Select a cell above to inspect computed risk items.
              </p>
            )}
          </div>
        </div>
      )}
    </CyberPanel>
  )
}
