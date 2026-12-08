"""CI verification gate for Stage 9C benchmarks (E1-E4 parity) and immutable artifacts.

Verifies without mutating checked-in artifacts or backend/data/nexus.db:
1. SHA-256 of benchmark/results.json matches the locked canonical checksum.
2. Deterministic E1-E4 experiments match benchmark/results.json summary values.
3. backend/data/nexus.db SHA-256 and PRAGMA user_version (0) remain untouched.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from benchmark.run_benchmarks import run_all_benchmarks

EXPECTED_RESULTS_SHA256 = "31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    results_path = PROJECT_ROOT / "benchmark" / "results.json"
    if not results_path.is_file():
        raise RuntimeError(f"Missing checked-in benchmark results file: {results_path}")

    actual_sha = _sha256_file(results_path)
    if actual_sha != EXPECTED_RESULTS_SHA256:
        raise RuntimeError(
            f"benchmark/results.json SHA-256 mismatch: expected {EXPECTED_RESULTS_SHA256}, got {actual_sha}"
        )

    db_path = PROJECT_ROOT / "backend" / "data" / "nexus.db"
    db_sha_before = _sha256_file(db_path) if db_path.is_file() else None
    if db_path.is_file():
        ro_conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
        try:
            ver = int(ro_conn.execute("PRAGMA user_version;").fetchone()[0])
            if ver != 0:
                raise RuntimeError(f"Expected active dev nexus.db PRAGMA user_version == 0, got {ver}")
        finally:
            ro_conn.close()

    checked_in = json.loads(results_path.read_text(encoding="utf-8"))
    live = run_all_benchmarks(experiments={"E1", "E2", "E3", "E4"}, warmup=1, iterations=1)

    for exp_key in ("E1", "E2", "E3", "E4"):
        expected_summary = checked_in["summary"][exp_key]
        actual_summary = live["summary"][exp_key]
        if actual_summary != expected_summary:
            raise RuntimeError(
                f"Benchmark {exp_key} parity mismatch!\nExpected: {expected_summary}\nActual:   {actual_summary}"
            )

    if db_path.is_file() and _sha256_file(db_path) != db_sha_before:
        raise RuntimeError("backend/data/nexus.db was modified during CI benchmark verification!")

    print(
        json.dumps(
            {
                "status": "ok",
                "results_sha256": actual_sha,
                "verified_experiments": ["E1", "E2", "E3", "E4"],
                "nexus_db_preserved": True,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
