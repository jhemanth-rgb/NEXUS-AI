# NEXUS-AI Frontend Completion — Phase 6: Research Lab (`/research-lab`)

**Status:** Implemented & Verified (Not Committed / Not Pushed)  
**Reference Specification:** [FRONTEND_COMPLETION_AUDIT.md](FRONTEND_COMPLETION_AUDIT.md) · **Research Sources:** [EVALUATION_AND_BENCHMARKS.md](EVALUATION_AND_BENCHMARKS.md) · [RESEARCH_METHODOLOGY.md](../research/RESEARCH_METHODOLOGY.md) · [LIMITATIONS_AND_FUTURE_WORK.md](../research/LIMITATIONS_AND_FUTURE_WORK.md) · **Canonical Data:** [results.json](../benchmark/results.json)

---

## 1. Evidence & Backend Capability Audit

### Canonical Benchmark Sources Used (Unmodified & Preserved)
- [results.json](../benchmark/results.json) — Locked Stage 9C/9D benchmark artifact (`SHA-256: 31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`), untouched on disk.
- [fixtures.py](../benchmark/fixtures.py) & [run_benchmarks.py](../benchmark/run_benchmarks.py) — Deterministic E1–E5 benchmark fixtures and isolated temporary-SQLite runner.
- [RESEARCH_METHODOLOGY.md](../research/RESEARCH_METHODOLOGY.md), [LIMITATIONS_AND_FUTURE_WORK.md](../research/LIMITATIONS_AND_FUTURE_WORK.md), and [EVALUATION_AND_BENCHMARKS.md](EVALUATION_AND_BENCHMARKS.md) — Formal RQ1–RQ5, hypotheses H1–H5, metric definitions, counterexamples, and scope boundaries.

### Unsupported / Intentionally Bounded Capabilities Documented Honestly
1. **No In-Request Benchmark Re-Execution Endpoint:** `GET /api/v1/research/benchmarks` strictly reads checked-in [results.json](../benchmark/results.json) with live SHA-256 integrity checking rather than invoking E5 scaling loops inside HTTP worker threads. Interactive regeneration remains CLI-driven (`benchmark/run_benchmarks.py --no-write`) and all CLI commands are exposed with one-click copy in the **Reproducibility** tab.
2. **Diagnostic Error When Artifact Missing (Zero Fabrication):** If `NEXUS_BENCHMARK_RESULTS_PATH` points to a nonexistent path or no fallback artifact exists, `GET /api/v1/research/benchmarks` returns HTTP `404` naming the configured/searched paths (`NEXUS_BENCHMARK_RESULTS_PATH`) and `ResearchLabPage` renders an explicit error panel with retry rather than falling back to demo or fabricated metrics.
3. **E1 Payload Trimming:** To keep API JSON payloads compact, [load_verified_research_benchmarks](../backend/app/services/research_service.py) removes redundant per-vector finding expansions (`vectors`) from `E1.binary_fixture_results` and `E1.ambiguous_boundary_cases` while preserving fixture counts, `flagged_count`, `overall_exposure_percent`, `suppressed_redundant_count`, `expected_hazardous_paths`, `flagged_paths`, and `ground_truth_rationale`.

---

## 2. Benchmark API 404 Root-Cause Diagnosis & Packaging Fix

1. **Stale Local Backend Process vs New Route Registration:** Investigation of `127.0.0.1:8000` showed local `uvicorn` (`--host 127.0.0.1 --port 8000`, running from `backend/` without `--reload`) had started prior to Phase 6 route creation, returning FastAPI's generic `404 {"detail":"Not Found","error_code":"HTTP_404"}` for `/api/v1/research/benchmarks`. Restarting local `uvicorn` (ideally with `--reload` in dev) loads `research_router` without requiring manual file copies.
2. **Configurable Read-Only Artifact Discovery ([config.py](../backend/app/core/config.py) & [research_service.py](../backend/app/services/research_service.py)):** Added `DEFAULT_BENCHMARK_RESULTS_PATH` and `Settings.benchmark_results_path` (`NEXUS_BENCHMARK_RESULTS_PATH`, rejecting empty strings at startup) plus `resolve_benchmark_results_path()`, which honors an explicit configured path strictly or falls back cleanly across `[DEFAULT_BENCHMARK_RESULTS_PATH, <cwd>/benchmark/results.json, <cwd>/../benchmark/results.json, /app/benchmark/results.json, /data/benchmark/results.json]`. Missing files raise `BenchmarkArtifactNotFoundError` (`404`) and invalid JSON raises `BenchmarkArtifactInvalidError` (`500`), preserving canonical `SHA-256` verification (`31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`).
3. **Production Image & Compose Read-Only Packaging:** Updated [.dockerignore](../.dockerignore) (`benchmark/*` + `!benchmark/results.json`), [Dockerfile](../backend/Dockerfile) (`COPY --chown=0:0 --chmod=0444 benchmark/results.json /app/benchmark/results.json` inside `0555`-locked `/app/benchmark` so non-root UID `10001` has strictly read-only access), [docker-compose.yml](../docker-compose.yml), [docker-compose.postgres.yml](../docker-compose.postgres.yml) (`NEXUS_BENCHMARK_RESULTS_PATH` + `./benchmark/results.json:/app/benchmark/results.json:ro`), [.env.compose.example](../.env.compose.example), and [.env.postgres.example](../.env.postgres.example).

---

## 3. Backend & Frontend Changes

### Created Files
- [research_service.py](../backend/app/services/research_service.py) — Implements `load_verified_research_benchmarks()`, `CANONICAL_RESULTS_SHA256`, `EXPERIMENT_REGISTRY` (`E1`–`E5` linked to `H1`–`H5` and docs), and `RESEARCH_FINDINGS_METADATA` (`C1`–`C4`, `L1`–`L4`, `future_work`, `supporting_documents`, `reproduction_commands`).
- [research.py](../backend/app/api/v1/research.py) — Registers authenticated `GET /api/v1/research/benchmarks` (`Depends(get_current_user)`) returning `provenance: "BENCHMARK"`, `checksum_verified`, `summary`, `experiments`, `experiment_registry`, and `research_findings`.
- [test_research_benchmarks_api.py](../backend/tests/test_research_benchmarks_api.py) — Verifies `401` on unauthenticated calls, `200` for both `ADMIN` and `VIEWER`, SHA-256 checksum preservation, and E1–E5 parity with [results.json](../benchmark/results.json).
- [researchApi.ts](../frontend/src/types/researchApi.ts) — TypeScript types for `ApiResearchBenchmarksResponse`, `E1`–`E5` records (including structured `nodes_reached` hops and `converging_diamond_behavior`), registry rows, and findings metadata.
- [researchLab.ts](../frontend/src/utils/researchLab.ts) — Pure helper functions `buildE1ClassificationSeries`, `buildE4AttenuationSeries`, `buildE5ScalingSeries`, `filterE1Fixtures`, and `buildResearchSummaryMarkdown`.
- [ResearchLabPage.tsx](../frontend/src/pages/ResearchLabPage.tsx) — Full 5-tab `/research-lab` workspace:
  - **Provenance Banner & Summary Cards:** Displays canonical `BENCHMARK` provenance, `SHA-256` verification badge (`31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`), and `.md` / `.json` export actions.
  - **Tab 1 — Benchmark Explorer (`E1`–`E5`):** Experiment selector pills with outcome badges (`PARTIAL`, `COUNTEREXAMPLES`, `PASSED`), search and outcome filters (`ALL`, `TP`, `FP`, `TN`, `FN`, `COUNTEREXAMPLE`) across 22 E1 binary fixtures + 3 ambiguous boundary cases, all 16 E2 mutations (`8/16` counterexamples), E3 convergence (`diamond_dag`, `deep_chain_6hop`, per-hop `nodes_reached` formatting, repeatability & reset error), E4 hop attenuation & deterministic mitigation rankings, and E5 8–64 node scaling measurements.
  - **Tab 2 — Metric Analysis:** Three Recharts visualizations contrasting Strict Raw (`41.2%`) vs Deduplicated Unique-Exposure (`94.1%`) vs Architecture-Level (`100.0%`) precision/recall/FPR, E4 hop attenuation vs the `10.0 pp` exploratory threshold, and E5 sparse/denser median & p95 latency scaling across pipeline stages.
  - **Tab 3 — Experiment Registry:** Structured table of `E1`–`E5` paired with hypotheses `H1`–`H5`, fixture counts, verdicts, methodology notes, supporting doc references, and copyable reproduction commands.
  - **Tab 4 — Findings & Limits:** Verified conclusions (`C1`–`C4`), explicit limitations (`L1`–`L4`), future research roadmap, and supporting project documentation references.
  - **Tab 5 — Reproducibility:** Environment details, configuration parameters, canonical SHA-256 check, and copy-to-clipboard CLI commands.
- [researchLab.test.ts](../frontend/tests/researchLab.test.ts) — Unit tests verifying E1/E4/E5 series builders, E1 fixture search/outcome filtering, and Markdown summary generation.

### Modified Files
- [config.py](../backend/app/core/config.py) — Added `DEFAULT_BENCHMARK_RESULTS_PATH` and `Settings.benchmark_results_path` (`NEXUS_BENCHMARK_RESULTS_PATH`) evaluated in `validate_runtime_configuration()`.
- [main.py](../backend/app/main.py) — Included `research_router` under `settings.api_v1_prefix`.
- [Dockerfile](../backend/Dockerfile) & [.dockerignore](../.dockerignore) — Baked read-only `/app/benchmark/results.json` (`0444` inside `0555` directory) into production backend images while keeping benchmark scripts/caches excluded.
- [docker-compose.yml](../docker-compose.yml), [docker-compose.postgres.yml](../docker-compose.postgres.yml), [.env.compose.example](../.env.compose.example), & [.env.postgres.example](../.env.postgres.example) — Added `NEXUS_BENCHMARK_RESULTS_PATH` and read-only `:ro` bind mount for `benchmark/results.json`.
- [nexusApi.ts](../frontend/src/services/nexusApi.ts) — Added `fetchResearchBenchmarks(signal?: AbortSignal)`.
- [researchApi.ts](../frontend/src/types/researchApi.ts) — Typed `ApiResearchBenchmarksResponse` (including optional `artifact_path`).
- [App.tsx](../frontend/src/App.tsx) — Lazy-loaded `ResearchLabPage` on `/research-lab` and excluded `'research-lab'` from `ModulePlaceholderPage`.
- [demoCommandCenterData.ts](../frontend/src/data/demoCommandCenterData.ts) — Changed `'research-lab'` sidebar badge to `'LIVE'`.
- [test_stage10_consolidated_security.py](../backend/tests/test_stage10_consolidated_security.py) — Updated `/api/v1` route count assertion from `34` to `35` while keeping the strict 3-route `unauthenticated_routes` security invariant intact.
- [test_stage4_hardening.py](../backend/tests/test_stage4_hardening.py) — Added `/api/v1/research/benchmarks` to `EXPECTED_27_ROUTES`.

---

## 4. Verification Summary

- **Backend Full Regression Suite (`backend/.venv/bin/pytest backend/tests -q`):** `141 passed, 5 skipped` (PostgreSQL tests skipped when `NEXUS_TEST_POSTGRES_URL` is unset), including 5 tests in [test_research_benchmarks_api.py](../backend/tests/test_research_benchmarks_api.py) covering auth, `ADMIN`/`VIEWER` access, `backend/` CWD execution, explicit/missing/empty `NEXUS_BENCHMARK_RESULTS_PATH`, and Docker/Compose packaging assertions.
- **Docker Image & Compose Verification:**
  - `docker compose --env-file .env.compose.example -f docker-compose.yml config -q` and `docker-compose.postgres.yml` passed (`COMPOSE_CONFIG_VALID`).
  - Built `backend/Dockerfile` (`nexus-ai-backend:qa-verify`, subsequently removed) and confirmed non-root UID `10001` (`nexus`) loads `/app/benchmark/results.json` (`checksum_verified == True`, `E1`–`E5`) under `dr-xr-xr-x` / `-r--r--r--` strictly read-only permissions (`touch` inside `/app/benchmark` failed as expected).
- **Frontend Lint & Build (`cd frontend && npm run lint && npm run build`):** Passed (`eslint .`, 0 errors; `tsc -b && vite build`, `ResearchLabPage-Cnp0_9ln.js 40.88 kB`).
- **Frontend Unit Tests (`frontend/tests/*.test.ts`):** Compiled with `--strict` via `tsc` and passed `16/16` tests via `node --test`.
- **Browser End-to-End Verification (Fresh Local Instance on `backend/` CWD Without Override):**
  - Confirmed `GET /api/v1/research/benchmarks` returned HTTP `200` for both `ADMIN` and `VIEWER`, zero `>= 400` responses, zero console errors, all `E1`–`E5` explorer datasets, `SHA-256 VERIFIED`, Recharts SVGs, and full regression across `/`, `/topology`, `/whatif`, `/shadowleak`, `/adversarial`, `/risk-intelligence`, and `/reports`.
- **CI Benchmark & Database Integrity Checks:**
  - `backend/.venv/bin/python scripts/verify_ci_benchmarks.py` → `status: ok`, `verified_experiments: ["E1", "E2", "E3", "E4"]`, `nexus_db_preserved: true`.
  - `shasum -a 256 benchmark/results.json` → `31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`.
  - `sqlite3 backend/data/nexus.db "PRAGMA user_version;"` → `0`.
