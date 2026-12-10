import { motion } from 'framer-motion'
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  EyeOff,
  FileBarChart2,
  FlaskConical,
  GitBranch,
  LayoutDashboard,
  Network,
  Radar,
  Settings,
  ShieldCheck,
  Swords,
} from 'lucide-react'
import { NavLink } from 'react-router-dom'
import { NAV_ITEMS } from '../../data/demoCommandCenterData'
import type { NavRouteId } from '../../types/commandCenter'

interface SidebarProps {
  expanded: boolean
  onToggleExpand: () => void
  simulationActive: boolean
}

const ROUTE_ICONS: Record<NavRouteId, typeof LayoutDashboard> = {
  overview: LayoutDashboard,
  topology: Network,
  whatif: GitBranch,
  shadowleak: EyeOff,
  adversarial: Swords,
  'risk-intelligence': Radar,
  'research-lab': FlaskConical,
  reports: FileBarChart2,
  settings: Settings,
}

export function Sidebar({
  expanded,
  onToggleExpand,
  simulationActive,
}: SidebarProps) {
  return (
    <motion.aside
      initial={false}
      animate={{ width: expanded ? 248 : 76 }}
      transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
      className={`top-0 flex h-screen shrink-0 flex-col border-r border-[#1E2B52]/90 bg-[#050914]/95 backdrop-blur-xl select-none ${
        expanded
          ? 'fixed inset-y-0 left-0 z-40 shadow-[0_0_40px_rgba(0,0,0,0.85)] md:sticky md:shadow-none'
          : 'sticky z-30'
      }`}
    >
      {/* Subtle right edge neon trace */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-0 right-0 bottom-0 w-px bg-gradient-to-b from-[#22E4FF]/40 via-[#2F6BFF]/25 to-[#8B5CF6]/40"
      />

      {/* NEXUS Logo Header */}
      <div className="flex h-16 items-center justify-between border-b border-[#1E2B52]/80 px-4">
        <div className="flex items-center gap-3 overflow-hidden">
          <div className="relative flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-[#22E4FF]/50 bg-gradient-to-br from-[#2F6BFF]/30 via-[#111A36] to-[#8B5CF6]/30 shadow-[0_0_18px_rgba(34,228,255,0.22)]">
            <ShieldCheck className="h-5 w-5 text-[#22E4FF]" />
            <span className="absolute -top-0.5 -right-0.5 h-2 w-2 rounded-full bg-[#22E4FF] shadow-[0_0_8px_#22E4FF]" />
          </div>
          {expanded && (
            <motion.div
              initial={{ opacity: 0, x: -6 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0 }}
              className="min-w-0"
            >
              <div className="font-display text-base font-bold tracking-[0.2em] text-[#EAF0FF]">
                NEXUS <span className="text-[#22E4FF]">AI</span>
              </div>
              <div className="font-mono text-[9px] tracking-[0.16em] text-[#AAB6D6]/75 uppercase">
                RESILIENCE COMMAND
              </div>
            </motion.div>
          )}
        </div>

        <button
          type="button"
          onClick={onToggleExpand}
          aria-label={expanded ? 'Collapse navigation sidebar' : 'Expand navigation sidebar'}
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[#1E2B52] bg-[#0A1022] text-[#AAB6D6] transition hover:border-[#22E4FF]/60 hover:text-[#22E4FF]"
        >
          {expanded ? <ChevronLeft className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 py-4" aria-label="Primary Navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = ROUTE_ICONS[item.id]
          return (
            <NavLink
              key={item.id}
              to={item.path}
              end={item.path === '/'}
              title={!expanded ? item.label : undefined}
              className={({ isActive }) =>
                `group relative flex items-center gap-3 rounded-md px-3 py-2.5 text-[13px] font-medium transition-all ${
                  isActive
                    ? 'border border-[#22E4FF]/45 bg-gradient-to-r from-[#2F6BFF]/22 via-[#111A36] to-[#8B5CF6]/15 text-[#EAF0FF] shadow-[0_0_20px_rgba(47,107,255,0.2)]'
                    : 'border border-transparent text-[#AAB6D6] hover:border-[#1E2B52] hover:bg-[#0A1022]/85 hover:text-[#EAF0FF]'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  {isActive && (
                    <span
                      aria-hidden="true"
                      className="absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-r bg-[#22E4FF] shadow-[0_0_10px_#22E4FF]"
                    />
                  )}
                  <Icon
                    className={`h-[18px] w-[18px] shrink-0 transition-colors ${
                      isActive
                        ? 'text-[#22E4FF]'
                        : 'text-[#AAB6D6]/80 group-hover:text-[#22E4FF]'
                    }`}
                  />
                  {expanded && (
                    <span className="flex-1 truncate tracking-wide">{item.label}</span>
                  )}
                  {expanded && item.badge && (
                    <span className="rounded border border-[#22E4FF]/35 bg-[#22E4FF]/10 px-1.5 py-0.5 font-mono text-[9px] tracking-[0.08em] text-[#22E4FF]">
                      {item.badge}
                    </span>
                  )}
                </>
              )}
            </NavLink>
          )
        })}
      </nav>

      {/* Bottom Telemetry Mode Card */}
      <div className="border-t border-[#1E2B52]/80 p-3">
        <div className="rounded-md border border-[#1E2B52] bg-[#0A1022]/90 p-2.5">
          <div className="flex items-center gap-2">
            <Activity
              className={`h-4 w-4 shrink-0 ${
                simulationActive ? 'text-[#C026D3] animate-pulse' : 'text-[#22E4FF]'
              }`}
            />
            {expanded && (
              <div className="min-w-0">
                <div className="font-mono text-[10px] font-semibold tracking-[0.1em] text-[#EAF0FF]">
                  {simulationActive ? 'SIMULATION ACTIVE' : 'BACKEND ENGINE'}
                </div>
                <div className="truncate text-[10px] text-[#AAB6D6]/80">
                  {simulationActive
                    ? 'WhatIf counterfactual delta'
                    : 'NetworkX + SQLite live'}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </motion.aside>
  )
}
