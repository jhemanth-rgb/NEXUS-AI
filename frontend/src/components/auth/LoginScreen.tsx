import { AlertTriangle, CheckCircle2, Lock, ShieldCheck } from 'lucide-react'
import type { FormEvent } from 'react'
import { useState } from 'react'

interface LoginScreenProps {
  isAuthenticating: boolean
  errorMessage: string | null
  noticeMessage?: string | null
  onLogin: (email: string, password: string) => Promise<void>
}

export function LoginScreen({
  isAuthenticating,
  errorMessage,
  noticeMessage = null,
  onLogin,
}: LoginScreenProps) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')

  const handleSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!email.trim() || !password) return
    void onLogin(email.trim(), password)
  }

  return (
    <div className="nexus-grid-bg flex min-h-screen items-center justify-center px-4 py-8 text-[#EAF0FF]">
      <div className="w-full max-w-md rounded-xl border border-[#1E2B52] bg-[#060B18]/95 p-7 shadow-[0_24px_60px_rgba(0,0,0,0.75)] backdrop-blur-xl">
        <div className="mb-6 flex items-center gap-3.5">
          <div className="relative flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-[#22E4FF]/55 bg-gradient-to-br from-[#2F6BFF]/35 via-[#111A36] to-[#8B5CF6]/30 shadow-[0_0_20px_rgba(34,228,255,0.22)]">
            <ShieldCheck className="h-5 w-5 text-[#22E4FF]" />
          </div>
          <div>
            <div className="font-display text-lg font-bold tracking-[0.2em] text-[#EAF0FF]">
              NEXUS <span className="text-[#22E4FF]">AI</span>
            </div>
            <p className="font-mono text-[10px] tracking-[0.14em] text-[#AAB6D6]/80 uppercase">
              WORKSPACE RBAC COMMAND CENTER
            </p>
          </div>
        </div>

        <h1 className="font-display text-base font-semibold tracking-[0.06em] text-[#EAF0FF] uppercase">
          Operator Sign In
        </h1>
        <p className="mt-1 text-xs text-[#AAB6D6]">
          Authenticate with provisioned credentials to access workspace structural security and WhatIf intelligence.
        </p>

        {noticeMessage && !errorMessage && (
          <div
            role="status"
            className="mt-4 flex items-start gap-2.5 rounded-md border border-[#10B981]/50 bg-[#081F1A]/90 px-3.5 py-2.5 text-xs text-[#A7F3D0]"
          >
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#34D399]" />
            <span>{noticeMessage}</span>
          </div>
        )}

        {errorMessage && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-md border border-[#FF4D6A]/65 bg-[#1B0D1D]/90 px-3.5 py-2.5 text-xs text-[#FFD1D9]"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#FF4D6A]" />
            <span>{errorMessage}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="nexus-login-email"
              className="mb-1.5 block font-mono text-[11px] tracking-[0.08em] text-[#AAB6D6] uppercase"
            >
              Operator Email
            </label>
            <input
              id="nexus-login-email"
              type="email"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@organization.domain"
              className="w-full rounded-md border border-[#1E2B52] bg-[#0A1022] px-3 py-2 text-sm text-[#EAF0FF] placeholder-[#AAB6D6]/40 transition focus:border-[#22E4FF] focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="nexus-login-password"
              className="mb-1.5 block font-mono text-[11px] tracking-[0.08em] text-[#AAB6D6] uppercase"
            >
              Password
            </label>
            <input
              id="nexus-login-password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              className="w-full rounded-md border border-[#1E2B52] bg-[#0A1022] px-3 py-2 text-sm text-[#EAF0FF] placeholder-[#AAB6D6]/40 transition focus:border-[#22E4FF] focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isAuthenticating || !email.trim() || !password}
            className="flex w-full items-center justify-center gap-2 rounded-md border border-[#22E4FF]/65 bg-[#22E4FF]/15 px-4 py-2.5 font-display text-xs font-semibold tracking-[0.12em] text-[#22E4FF] uppercase shadow-[0_0_16px_rgba(34,228,255,0.18)] transition hover:bg-[#22E4FF]/25 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Lock className="h-3.5 w-3.5" />
            {isAuthenticating ? 'Verifying Credentials...' : 'Sign In to Workspace'}
          </button>
        </form>

        <div className="mt-6 border-t border-[#1E2B52]/80 pt-3 font-mono text-[10px] leading-relaxed text-[#AAB6D6]/75">
          Self-registration is disabled. Contact an administrator or run the bootstrap utility to provision operator accounts.
        </div>
      </div>
    </div>
  )
}
