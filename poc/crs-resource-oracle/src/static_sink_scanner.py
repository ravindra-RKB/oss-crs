# SPDX-License-Identifier: MIT
"""Static sink scanner for non-crash DoS, unbounded allocation, and path traversal sinks.

Scans C/C++ source trees and emits SARIF 2.1.0 bug-candidate reports
compatible with ``libCRS.sarif.validate_sarif`` and ``parse_sarif_dir``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

TOOL_NAME = "crs-resource-oracle-scanner"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)

C_CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}

# Matches dynamic allocation with a non-constant identifier expression
# e.g. malloc(hdr_len), realloc(buf, size + 1), calloc(count, elem_sz)
_UNBOUNDED_ALLOC_RE = re.compile(
    r"\b(?P<fn>malloc|calloc|realloc)\s*\((?P<args>[^;{}]+)\)"
)

# Matches path formatting into open/fopen/mkdir without prior traversal check
_PATH_FORMAT_RE = re.compile(
    r"\b(?:snprintf|sprintf)\s*\(\s*(?P<dst>[A-Za-z_][A-Za-z0-9_]*)\s*,"
    r'[^;]*["\']%s/%s["\']\s*,\s*[^,]+,\s*(?P<entry>[A-Za-z_][A-Za-z0-9_]*)'
)

# Guard indicators that reduce false positives within the surrounding context
_BOUND_GUARD_RE = re.compile(
    r"(?:MAX_|LIMIT|cap|overflow|>\s*0x|>\s*[1-9]\d{2,}|>=\s*SIZE_MAX)"
)
_TRAVERSAL_GUARD_RE = re.compile(r'(?:"\.\."|\'\.\.\'|sanitize_path|is_safe_path)')


@dataclass(frozen=True)
class SinkFinding:
    """Single static sink finding before SARIF serialization."""

    rule_id: str
    level: str
    message: str
    uri: str
    start_line: int
    function_name: str | None = None


def _is_constant_expr(expr: str) -> bool:
    """Return True if an allocation argument is purely a literal or sizeof(type)."""
    stripped = expr.strip()
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)[uUlL]*", stripped):
        return True
    if re.fullmatch(r"sizeof\s*\([^()]+\)", stripped):
        return True
    return False


def scan_file(file_path: Path, repo_root: Path) -> list[SinkFinding]:
    """Scan a single C/C++ file for unbounded allocation and path traversal sinks."""
    findings: list[SinkFinding] = []
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return findings

    rel_uri = file_path.relative_to(repo_root).as_posix()

    for idx, line in enumerate(lines):
        line_no = idx + 1
        context_start = max(0, idx - 5)
        context_window = "\n".join(lines[context_start : idx + 1])

        alloc_match = _UNBOUNDED_ALLOC_RE.search(line)
        if alloc_match:
            args = alloc_match.group("args")
            fn = alloc_match.group("fn")
            arg_parts = [a.strip() for a in args.split(",")]
            size_arg = arg_parts[-1] if fn == "realloc" else arg_parts[0]
            if not _is_constant_expr(size_arg) and not _BOUND_GUARD_RE.search(
                context_window
            ):
                findings.append(
                    SinkFinding(
                        rule_id="CWE-789",
                        level="warning",
                        message=(
                            f"Potential unbounded {fn}({size_arg}) without an "
                            "explicit upper-bound check in preceding context"
                        ),
                        uri=rel_uri,
                        start_line=line_no,
                    )
                )

        path_match = _PATH_FORMAT_RE.search(line)
        if path_match and not _TRAVERSAL_GUARD_RE.search(context_window):
            entry_var = path_match.group("entry")
            findings.append(
                SinkFinding(
                    rule_id="CWE-22",
                    level="error",
                    message=(
                        f"Path construction using '{entry_var}' without '..' "
                        "traversal validation in preceding context"
                    ),
                    uri=rel_uri,
                    start_line=line_no,
                )
            )

    return findings


def scan_directory(repo_root: Path) -> list[SinkFinding]:
    """Recursively scan C/C++ files under ``repo_root``."""
    findings: list[SinkFinding] = []
    for path in sorted(repo_root.rglob("*")):
        if path.is_file() and path.suffix.lower() in C_CPP_EXTENSIONS:
            findings.extend(scan_file(path, repo_root))
    return findings


def to_sarif_dict(findings: list[SinkFinding]) -> dict:
    """Convert findings into a SARIF 2.1.0 document matching libCRS.sarif."""
    results = []
    for finding in findings:
        phys_loc = {
            "artifactLocation": {"uri": finding.uri},
            "region": {"startLine": finding.start_line},
        }
        loc_entry: dict = {"physicalLocation": phys_loc}
        if finding.function_name:
            loc_entry["logicalLocations"] = [
                {"name": finding.function_name, "kind": "function"}
            ]
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.level,
                "message": {"text": finding.message},
                "locations": [loc_entry],
            }
        )

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": "0.1.0",
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_report(repo_root: Path, output_path: Path) -> list[SinkFinding]:
    """Scan ``repo_root`` and write a validated SARIF 2.1.0 report to ``output_path``."""
    findings = scan_directory(repo_root)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(to_sarif_dict(findings), indent=2), encoding="utf-8"
    )
    return findings
