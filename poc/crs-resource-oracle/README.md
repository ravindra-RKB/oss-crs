# crs-resource-oracle (LFX Mentorship PoC)

Prototype CRS targeting non-crash security vulnerabilities in C/C++ parsers and network services:
- **Unbounded allocations & algorithmic complexity DoS** (CWE-789 / CWE-400)
- **Path traversal & sandbox escape** (CWE-22)

## Structure

- `oss-crs/crs.yaml`: Validated OSS-CRS manifest (`CRSConfig` compliant)
- `oss-crs/build.hcl`, `builder.Dockerfile`, `runner.Dockerfile`: Container build and runtime definitions
- `src/static_sink_scanner.py`: Static C/C++ sink scanner emitting `libCRS`-valid SARIF 2.1.0 bug candidates
- `src/oracle_harness.py`: Dynamic oracle runner detecting wall-time DoS, canary path escapes, and crashes
- `tests/test_poc_resource_oracle.py`: Automated verification suite

## Local Verification

```bash
python -m pytest -o pythonpath=libCRS -v poc/crs-resource-oracle/tests/
python -m ruff check poc/crs-resource-oracle/
```
