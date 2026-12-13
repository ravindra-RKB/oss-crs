# SPDX-License-Identifier: MIT
"""Dynamic non-crash security oracle runner for crs-resource-oracle.

Detects vulnerabilities that do not trigger ASan/UBSan memory crashes:
1. Algorithmic complexity / wall-time DoS (timeout exceeded)
2. Path traversal / directory escape (canary file touched or created outside sandbox)
3. Unexpected non-zero crash exit codes
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class OracleVerdict:
    """Structured outcome of executing a candidate input under security oracles."""

    violated: bool
    oracle_kind: str  # "clean" | "timeout_dos" | "path_traversal" | "crash"
    elapsed_sec: float
    exit_code: int | None
    detail: str


def run_with_oracles(
    cmd: list[str],
    *,
    sandbox_dir: Path,
    canary_path: Path | None = None,
    timeout_sec: float = 2.0,
) -> OracleVerdict:
    """Execute ``cmd`` in ``sandbox_dir`` and evaluate non-crash security oracles."""
    canary_existed_before = canary_path.exists() if canary_path is not None else False
    canary_mtime_before = (
        canary_path.stat().st_mtime_ns
        if canary_existed_before and canary_path
        else None
    )

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=sandbox_dir,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        elapsed = time.monotonic() - start
        return OracleVerdict(
            violated=True,
            oracle_kind="timeout_dos",
            elapsed_sec=elapsed,
            exit_code=None,
            detail=f"Execution exceeded {timeout_sec:.2f}s timeout (potential DoS)",
        )

    elapsed = time.monotonic() - start

    if canary_path is not None and canary_path.exists():
        mtime_after = canary_path.stat().st_mtime_ns
        if not canary_existed_before or mtime_after != canary_mtime_before:
            return OracleVerdict(
                violated=True,
                oracle_kind="path_traversal",
                elapsed_sec=elapsed,
                exit_code=proc.returncode,
                detail=f"Canary file outside sandbox modified/created: {canary_path}",
            )

    if proc.returncode != 0:
        return OracleVerdict(
            violated=True,
            oracle_kind="crash",
            elapsed_sec=elapsed,
            exit_code=proc.returncode,
            detail=f"Non-zero exit code {proc.returncode}: {proc.stderr.strip()[:200]}",
        )

    return OracleVerdict(
        violated=False,
        oracle_kind="clean",
        elapsed_sec=elapsed,
        exit_code=0,
        detail="All resource and invariant oracles passed",
    )
