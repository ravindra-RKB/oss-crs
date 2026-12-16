# SPDX-License-Identifier: MIT
"""Command-line demo runner for the crs-resource-oracle PoC."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from libCRS.sarif import validate_sarif
from oss_crs.src.config.crs import CRSConfig

POC_ROOT = Path(__file__).resolve().parents[1]
if str(POC_ROOT) not in sys.path:
    sys.path.insert(0, str(POC_ROOT))

from src.oracle_harness import OracleVerdict, run_with_oracles  # noqa: E402
from src.static_sink_scanner import (  # noqa: E402
    scan_directory,
    to_sarif_dict,
)


def cmd_validate(crs_yaml: Path) -> int:
    """Validate crs.yaml against the oss_crs CRSConfig schema."""
    cfg = CRSConfig.from_yaml_file(crs_yaml)
    types = ", ".join(t.value for t in cfg.type)
    modules = ", ".join(cfg.crs_run_phase.modules.keys())
    print(f"[crs.yaml] Valid CRSConfig: name={cfg.name} version={cfg.version}")
    print(f"           types=[{types}] modules=[{modules}]")
    return 0


def cmd_scan(target_dir: Path, sarif_out: Path | None) -> int:
    """Scan C/C++ source files and emit validated SARIF 2.1.0 findings."""
    if not target_dir.is_dir():
        print(f"Error: target directory not found: {target_dir}", file=sys.stderr)
        return 1

    findings = scan_directory(target_dir)
    doc = to_sarif_dict(findings)
    errors = validate_sarif(doc)

    print(f"[scan] Target: {target_dir}")
    print(
        f"[scan] Findings: {len(findings)} | SARIF 2.1.0 validation errors: {len(errors)}"
    )
    for finding in findings:
        print(
            f"  - [{finding.rule_id}] {finding.uri}:{finding.start_line} "
            f"({finding.message})"
        )

    if sarif_out is not None:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        print(f"[scan] Wrote SARIF report: {sarif_out}")

    return 1 if errors else 0


def _run_scenario(name: str, sandbox: Path, canary: Path) -> OracleVerdict:
    """Execute one deterministic oracle demonstration scenario."""
    if name == "clean":
        return run_with_oracles(
            [sys.executable, "-c", "print('parsed ok')"],
            sandbox_dir=sandbox,
            canary_path=canary,
            timeout_sec=1.0,
        )
    if name == "timeout":
        return run_with_oracles(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            sandbox_dir=sandbox,
            canary_path=canary,
            timeout_sec=0.3,
        )
    return run_with_oracles(
        [
            sys.executable,
            "-c",
            "import sys; open(sys.argv[1], 'w').write('pwned')",
            str(canary),
        ],
        sandbox_dir=sandbox,
        canary_path=canary,
        timeout_sec=1.0,
    )


def cmd_oracle(scenario: str) -> int:
    """Run dynamic resource and path-traversal oracle checks."""
    scenarios = ["clean", "timeout", "traversal"] if scenario == "all" else [scenario]
    with tempfile.TemporaryDirectory(prefix="crs_oracle_demo_") as tmp:
        tmp_path = Path(tmp)
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)

        for name in scenarios:
            canary = tmp_path / f"canary_{name}.txt"
            verdict = _run_scenario(name, sandbox, canary)
            status = "VIOLATION" if verdict.violated else "CLEAN"
            print(
                f"[oracle:{name}] status={status} kind={verdict.oracle_kind} "
                f"elapsed={verdict.elapsed_sec:.3f}s detail={verdict.detail}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="crs-resource-oracle",
        description="PoC CLI for crs-resource-oracle static sink scanning and dynamic oracles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate oss-crs/crs.yaml schema")
    p_val.add_argument(
        "--config",
        type=Path,
        default=POC_ROOT / "oss-crs" / "crs.yaml",
        help="Path to crs.yaml",
    )

    p_scan = sub.add_parser("scan", help="Scan C/C++ directory and validate SARIF")
    p_scan.add_argument(
        "target_dir",
        type=Path,
        nargs="?",
        default=POC_ROOT / "examples",
        help="Directory containing C/C++ source files",
    )
    p_scan.add_argument(
        "--sarif-out",
        type=Path,
        default=None,
        help="Optional output path for SARIF 2.1.0 JSON",
    )

    p_oracle = sub.add_parser("oracle", help="Run dynamic oracle harness checks")
    p_oracle.add_argument(
        "--scenario",
        choices=["all", "clean", "timeout", "traversal"],
        default="all",
        help="Scenario to run",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = build_parser().parse_args(argv)
    if args.command == "validate":
        return cmd_validate(args.config)
    if args.command == "scan":
        return cmd_scan(args.target_dir, args.sarif_out)
    if args.command == "oracle":
        return cmd_oracle(args.scenario)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
