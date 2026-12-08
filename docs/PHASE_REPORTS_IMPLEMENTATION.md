# NEXUS-AI Frontend Completion — Phase 7: Reports Polish (`/reports`)

**Status:** Implemented & Verified (Not Committed / Not Pushed)  
**Reference Specification:** [FRONTEND_COMPLETION_AUDIT.md](FRONTEND_COMPLETION_AUDIT.md) · **Prior Phase:** [PHASE_RESEARCH_LAB_IMPLEMENTATION.md](PHASE_RESEARCH_LAB_IMPLEMENTATION.md)

---

## 1. Existing Reports Audit Summary

1. **Previously Missing Domains & Provenance Granularity:** [ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx) previously covered 6 sections (Posture, Defense Layers + Telemetry combined, ShadowLeak, Risk Matrix limited to 4 score >= 10 cells, WhatIf, and Methodology), lacked **Adversarial Testing** guardrail/probe findings, combined SQLite `OBSERVED` telemetry into the same panel as `COMPUTED` defense layers, and omitted active quarantine details and Risk Intelligence structural incidents from the visual layout.
2. **Export Gaps:** Only JSON download and browser `window.print()` PDF export existed; `.md` dossier export, clipboard Markdown copy, quick-jump section navigation, and provenance view filters (`ALL`, `COMPUTED`, `OBSERVED`, `SIMULATED`) were absent.
3. **Preserved Backend Behavior:** All backend endpoints (`GET /api/v1/workspaces/{id}/overview`, `GET /whatif/scenarios`, and optional `GET /api/v1/research/benchmarks`) remain unmodified and strictly read-only here. No server-side PDF generator was added or needed; client-side `@media print` CSS handles formatted PDF output.

---

## 2. Summary of Changes

### Created Files
- [reportsDossier.ts](../frontend/src/utils/reportsDossier.ts) — Pure dossier assembler (`assembleSecurityDossierPayload`), deterministic report ID builder (`buildReportId`), and Markdown generator (`buildSecurityDossierMarkdown`):
  - Isolates `OBSERVED` (`attack_pressure` + `source_type === 'telemetry'` incidents), `COMPUTED` (posture, quarantined component inventory, defense layers, full Risk Intelligence severity breakdown/matrix/structural incidents, ShadowLeak vectors/hop paths, and reused `evaluateGuardrailAudit` + `buildAdversarialProbeMatrix`), `SIMULATED` (active WhatIf counterfactual deltas, cascade counts, ranked mitigations, and `source_type === 'whatif'` incidents — or honest `NOT RUN` state), and optional `BENCHMARK` SHA-256 verification metadata.
- [reportsDossier.test.ts](../frontend/tests/reportsDossier.test.ts) — Unit tests verifying strict provenance isolation across `OBSERVED`, `COMPUTED`, and `SIMULATED`, Adversarial + Quarantine assembly, honest `NOT RUN` simulation handling, and `ALL` / `OBSERVED` / `SIMULATED` Markdown filtering.

### Modified Files
- [ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx) — Upgraded `/reports` into an 8-section provenance-segregated **Research & Security Dossier**:
  - **Identity & Timestamp Band:** Displays `Report ID`, `Workspace Name & ID`, `Environment`, `Architecture id@version`, `Window`, `Generated At (UTC)`, `Last Analysis / Scan`, and optional verified Stage 9C/9D `SHA-256` checksum badge (or `"Optional benchmark feed not loaded"` if unavailable — zero fabricated data).
  - **Interactive Filter & Navigation Controls:** Live-count Provenance View pills (`All Evidence`, `Computed`, `Observed`, `Simulated`) and quick-jump section anchor links (`1. Posture` through `8. Methodology`).
  - **Exports:** Added `Refresh`, `Copy MD`, `Export MD` (`nexus-security-report-<workspaceId>.md`), preserved `Export JSON`, and enhanced `Export PDF` to apply the dossier `report_id` as temporary print `document.title` for clean Save-as-PDF filenames.
  - **Dynamic Section 1 & 2 Labels:** Dynamically reflect `'Simulated'` vs `'Computed'` provenance timestamps when a counterfactual WhatIf simulation is active.
- [CyberPanel.tsx](../frontend/src/components/common/CyberPanel.tsx) — Added `max-w-full` on the `headerAction` container so multi-button toolbars wrap cleanly on narrower desktop/tablet viewports (`817px`) without horizontal overflow.
- [index.css](../frontend/src/index.css) — Refined `@media print` rules for nested responsive grids (`> div > .grid`) and heading page-break prevention (`break-after: avoid`).

---

## 3. Verification & Known Limitations

- **Frontend Lint (`cd frontend && npm run lint`):** Passed (`eslint .`, 0 errors).
- **Frontend Production Build (`cd frontend && npm run build`):** Passed (`tsc -b && vite build`, emitting `ReportsPage-Do9tXrdM.js 46.96 kB`).
- **Frontend Unit Tests (`frontend/tests/*.test.ts`):** Compiled with `tsc --strict` and passed `18/18` tests via `node --test` (including both new tests in [reportsDossier.test.ts](../frontend/tests/reportsDossier.test.ts)).
- **Backend Full Regression Suite (`backend/.venv/bin/pytest backend/tests -q`):** `141 passed, 5 skipped` (5 PostgreSQL tests skipped without `NEXUS_TEST_POSTGRES_URL`).
- **Browser E2E QA & Full Route Regression (ephemeral local test stack cleaned up afterward):**
  - Verified `/reports` across initial `NOT RUN` WhatIf state and active `WHATIF-SL-01` `SIMULATED` state, `ALL`/`COMPUTED`/`OBSERVED`/`SIMULATED` provenance filtering, quick-jump section links, `Copy MD`, `Export MD` (`.md`), `Export JSON` (`.json`), `@media print` CSS inspection, dynamic `Simulated` Section 1 & 2 subtitles, and narrow-viewport (`817x835`) responsive button wrapping (`Export PDF` wrapped cleanly inside `panel.right` with `0` overflow).
  - Verified full SPA regression across `/`, `/topology`, `/whatif`, `/shadowleak`, `/adversarial`, `/risk-intelligence`, `/research-lab`, and `/reports` with `0` error banners, `0` HTTP `>= 400` responses, and `0` console errors.
- **Benchmark & Database Integrity:**
  - `backend/.venv/bin/python scripts/verify_ci_benchmarks.py` → `status: ok`, `verified_experiments: ["E1", "E2", "E3", "E4"]`, `nexus_db_preserved: true`.
  - `shasum -a 256 benchmark/results.json` → `31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`.
  - `sqlite3 backend/data/nexus.db "PRAGMA user_version;"` → `0`.
- **Limitations Documented:**
  - PDF export relies on the browser print engine (`window.print()` + `@media print`) rather than server-side PDF rendering; in automated headless browser contexts, invoking `window.print()` opens a synchronous print modal until dismissed (verified clean CSS rules and handler execution in live interactive browsers via `"Save as PDF"`).
  - Benchmark provenance attribution inside `/reports` depends on `GET /api/v1/research/benchmarks`; if the local backend process has not been restarted since Phase 6, that optional badge displays `"Optional benchmark feed not loaded"` gracefully without failing report generation.
