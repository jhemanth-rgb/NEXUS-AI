import { ArrowLeft, Compass } from 'lucide-react'
import { Link } from 'react-router-dom'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import type { NavItem } from '../types/commandCenter'

interface ModulePlaceholderPageProps {
  navItem: NavItem
}

export function ModulePlaceholderPage({ navItem }: ModulePlaceholderPageProps) {
  return (
    <div className="mx-auto max-w-3xl py-8">
      <CyberPanel
        title={navItem.label}
        subtitle="Module route registered in NEXUS AI Command Shell"
        badge="NEXT PHASE"
        accent="violet"
        headerAction={<StatusPill label="ROUTE READY" tone="violet" />}
      >
        <div className="flex flex-col items-start gap-4 py-4">
          <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-[#8B5CF6]/50 bg-[#8B5CF6]/15 text-[#C4B5FD]">
            <Compass className="h-5 w-5" />
          </div>
          <div>
            <h3 className="font-display text-lg font-bold text-[#EAF0FF]">
              {navItem.label} Workspace Pending Implementation
            </h3>
            <p className="mt-1 text-sm text-[#AAB6D6]">{navItem.description}</p>
            <p className="mt-2 font-mono text-xs text-[#AAB6D6]/75">
              Scope notice: Only the Overview Command Center is implemented in Phase 1.
            </p>
          </div>
          <Link
            to="/"
            className="inline-flex items-center gap-2 rounded-md border border-[#22E4FF]/55 bg-[#22E4FF]/12 px-3.5 py-2 font-display text-xs font-semibold tracking-[0.1em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/22"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Return to Overview Command Center
          </Link>
        </div>
      </CyberPanel>
    </div>
  )
}
