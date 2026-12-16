# crs-resource-oracle PoC Walkthrough

This directory contains the runnable Proof-of-Concept (PoC) for **crs-resource-oracle**, demonstrating how an OSS-CRS bug-finding and auditing CRS detects non-crash resource exhaustion (CWE-789 / CWE-400) and path traversal (CWE-22) in C/C++ parsers and emits validated SARIF 2.1.0 reports via `libCRS`.

## Layout

- `oss-crs/crs.yaml`: CRS manifest validated against `oss_crs.src.config.crs.CRSConfig`.
- `oss-crs/build.hcl`, `builder.Dockerfile`, `runner.Dockerfile`: Container build and runner definitions.
- `examples/sample_parser.c`: Sample C parser fixture with intentional CWE-789 and CWE-22 sinks plus a safe bounded helper.
- `src/static_sink_scanner.py`: Static C/C++ sink scanner and SARIF 2.1.0 emitter.
- `src/oracle_harness.py`: Dynamic sandboxed execution harness checking wall-clock timeouts and canary path escapes.
- `src/cli.py`: Standalone CLI runner (`validate`, `scan`, `oracle`).
- `tests/test_poc_resource_oracle.py`: Pytest suite verifying schema, scanner, SARIF validation, dynamic oracles, and CLI output.

## Quick Verification Commands

Run from the repository root (`OSS-CRS/`):

1. Run the PoC test suite:

```powershell
python -m pytest -o pythonpath=libCRS -v poc/crs-resource-oracle/tests/
```

2. Validate the CRS manifest against the OSS-CRS schema:

```powershell
python -m pytest -o pythonpath=libCRS -q poc/crs-resource-oracle/tests/ -k validate
$env:PYTHONPATH = "libCRS;."
python poc/crs-resource-oracle/src/cli.py validate
```

3. Scan the sample C parser fixture and verify SARIF 2.1.0 output:

```powershell
python poc/crs-resource-oracle/src/cli.py scan poc/crs-resource-oracle/examples --sarif-out /tmp/poc_findings.sarif.json
```

4. Run the dynamic oracle harness across clean, timeout DoS, and path traversal scenarios:

```powershell
python poc/crs-resource-oracle/src/cli.py oracle --scenario all
```
