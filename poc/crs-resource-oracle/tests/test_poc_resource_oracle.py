# SPDX-License-Identifier: MIT
"""Verification tests for the crs-resource-oracle POC."""

from __future__ import annotations

import sys
from pathlib import Path

from libCRS.sarif import parse_sarif_dir, validate_sarif
from oss_crs.src.config.crs import CRSConfig, CRSType

POC_ROOT = Path(__file__).resolve().parents[1]
if str(POC_ROOT) not in sys.path:
    sys.path.insert(0, str(POC_ROOT))

from src.cli import main as cli_main  # noqa: E402
from src.oracle_harness import run_with_oracles  # noqa: E402
from src.static_sink_scanner import (  # noqa: E402
    scan_directory,
    to_sarif_dict,
    write_sarif_report,
)


def test_poc_crs_yaml_validates_against_oss_crs_schema() -> None:
    """The POC crs.yaml must parse cleanly with oss_crs.src.config.crs.CRSConfig."""
    config = CRSConfig.from_yaml_file(POC_ROOT / "oss-crs" / "crs.yaml")
    assert config.name == "crs-resource-oracle"
    assert CRSType.BUG_FINDING in config.type
    assert CRSType.AUDITING in config.type
    assert config.target_build_phase is not None
    assert len(config.target_build_phase.builds) == 1
    assert "oracle-runner" in config.crs_run_phase.modules


def test_static_sink_scanner_detects_unbounded_alloc_and_path_traversal(
    tmp_path: Path,
) -> None:
    """Scanner flags unbounded malloc and unvalidated path formatting, skipping bounded code."""
    src_dir = tmp_path / "target_src"
    src_dir.mkdir()

    (src_dir / "archive_reader.c").write_text(
        """
#include <stdlib.h>
#include <stdio.h>

void parse_entry(const char *base, const char *entry_name, size_t hdr_len) {
    char out_path[256];
    char *buf = malloc(hdr_len);
    snprintf(out_path, sizeof(out_path), "%s/%s", base, entry_name);
    free(buf);
}

void safe_alloc(size_t len) {
    if (len > MAX_BUF_SIZE) return;
    char *bounded = malloc(len);
    char *fixed = malloc(sizeof(int));
    free(bounded);
    free(fixed);
}
""".strip(),
        encoding="utf-8",
    )

    findings = scan_directory(src_dir)
    rule_ids = [f.rule_id for f in findings]
    assert rule_ids == ["CWE-789", "CWE-22"]
    assert findings[0].uri == "archive_reader.c"
    assert findings[0].start_line == 6
    assert findings[1].start_line == 7


def test_emitted_sarif_passes_libcrs_validation_and_parsing(tmp_path: Path) -> None:
    """SARIF emitted by the scanner must pass libCRS.sarif.validate_sarif and parse_sarif_dir."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "parser.c").write_text(
        "void f(size_t n) { void *p = malloc(n); }\n",
        encoding="utf-8",
    )

    sarif_dir = tmp_path / "sarif_out"
    sarif_file = sarif_dir / "findings.sarif.json"
    findings = write_sarif_report(src_dir, sarif_file)
    assert len(findings) == 1

    doc = to_sarif_dict(findings)
    assert validate_sarif(doc) == []

    candidates = parse_sarif_dir(sarif_dir)
    assert len(candidates) == 1
    assert candidates[0].rule_id == "CWE-789"
    assert candidates[0].locations[0].file_path == "parser.c"
    assert candidates[0].locations[0].start_line == 1


def test_oracle_harness_detects_clean_timeout_and_path_traversal(
    tmp_path: Path,
) -> None:
    """Dynamic oracle distinguishes clean runs, timeout DoS, and canary path escapes."""
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    canary = tmp_path / "outside_canary.txt"

    clean_verdict = run_with_oracles(
        [sys.executable, "-c", "print('ok')"],
        sandbox_dir=sandbox,
        canary_path=canary,
        timeout_sec=2.0,
    )
    assert clean_verdict.violated is False
    assert clean_verdict.oracle_kind == "clean"

    dos_verdict = run_with_oracles(
        [sys.executable, "-c", "import time; time.sleep(2.0)"],
        sandbox_dir=sandbox,
        canary_path=canary,
        timeout_sec=0.1,
    )
    assert dos_verdict.violated is True
    assert dos_verdict.oracle_kind == "timeout_dos"

    traversal_verdict = run_with_oracles(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; Path('../outside_canary.txt').write_text('pwn')",
        ],
        sandbox_dir=sandbox,
        canary_path=canary,
        timeout_sec=2.0,
    )
    assert traversal_verdict.violated is True
    assert traversal_verdict.oracle_kind == "path_traversal"


def test_cli_demo_commands_against_examples(tmp_path: Path, capsys) -> None:
    """CLI validate, scan, and oracle commands execute cleanly end-to-end."""
    assert cli_main(["validate"]) == 0
    out_val = capsys.readouterr().out
    assert "Valid CRSConfig: name=crs-resource-oracle" in out_val

    sarif_out = tmp_path / "examples.sarif.json"
    assert (
        cli_main(["scan", str(POC_ROOT / "examples"), "--sarif-out", str(sarif_out)])
        == 0
    )
    out_scan = capsys.readouterr().out
    assert "Findings: 2 | SARIF 2.1.0 validation errors: 0" in out_scan
    assert "[CWE-789]" in out_scan
    assert "[CWE-22]" in out_scan
    assert sarif_out.is_file()

    assert cli_main(["oracle", "--scenario", "all"]) == 0
    out_oracle = capsys.readouterr().out
    assert "[oracle:clean] status=CLEAN" in out_oracle
    assert "[oracle:timeout] status=VIOLATION kind=timeout_dos" in out_oracle
    assert "[oracle:traversal] status=VIOLATION kind=path_traversal" in out_oracle
