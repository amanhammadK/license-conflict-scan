# license-conflict-scan

SPDX dependency license scanner and compatibility matrix gate for `pyproject.toml`, `requirements*.txt`, `package.json`, `package-lock.json`, installed wheel `METADATA` / `.whl` archives, and CycloneDX or SPDX SBOM JSON files.

Built with Python 3.10+ standard library only (zero third-party runtime dependencies).

## Architecture

```text
  Local Repository / Manifest / Wheel / SBOM
  (pyproject.toml, requirements.txt, package.json,
   package-lock.json, *.dist-info/METADATA, *.whl, SBOM JSON)
                         |
                         v
              +--------------------+
              |   parsers.py       |  Extract outbound license + dependencies
              |   toml_compat.py   |  Enrich Python/npm versions & metadata
              +--------------------+
                         |
                         v
              +--------------------+
              |   spdx.py          |  Normalize aliases & Trove classifiers
              |   (AST parser)     |  Parse OR / AND / WITH SPDX expressions
              +--------------------+
                         |
                         v
              +--------------------+
              |   matrix.py        |  Evaluate inbound vs. outbound license
              |   (PolicyConfig)   |  Apply --strict-weak-copyleft, --allow/--deny
              +--------------------+
                         |
           +-------------+-------------+
           v                           v
  +------------------+       +-----------------------+
  |   reporter.py    |       |      notices.py       |
  | text / json / md |       | THIRD_PARTY_NOTICES.md|
  +------------------+       +-----------------------+
```

## Installation

```bash
pip install git+https://github.com/amanhammadK/license-conflict-scan.git
```

Or run directly from a local checkout:

```bash
pip install -e .
license-conflict-scan --help
```

## Quick Start

### Scan a repository and fail CI on conflicts

```bash
license-conflict-scan scan . --fail-on-conflict
```

Sample output:

```text
Target:           /workspace/checkout-service
Outbound license: MIT (/workspace/checkout-service/package.json)
Scanned files:    2
Summary:          3 total | 1 ok | 1 warn | 1 conflict | 0 unknown

STATUS    PACKAGE        VERSION  ECOSYSTEM  SPDX        REASON
--------  -------------  -------  ---------  ----------  ------------------------
CONFLICT  gpl-parser     2.3.1    npm        GPL-3.0     Strong copyleft GPL-3.0 conflicts with outbound MIT
WARN      mozilla-codec  1.4.0    npm        MPL-2.0     Weak copyleft MPL-2.0 under outbound MIT requires file-level or dynamic-linking compliance
OK        safe-http      4.19.2   npm        Apache-2.0  Permissive inbound Apache-2.0 is compatible with outbound MIT
```

### Generate `THIRD_PARTY_NOTICES.md`

```bash
license-conflict-scan notices . -o THIRD_PARTY_NOTICES.md
```

You can also emit notices during a CI scan:

```bash
license-conflict-scan scan . --notices THIRD_PARTY_NOTICES.md --fail-on-conflict
```

### Resolve Python dependency licenses from a virtual environment

Manifests like `pyproject.toml` and `requirements.txt` list package names without license metadata. Point `--wheel-dir` at a `site-packages` directory (or let `license-conflict-scan` automatically inspect a local `.venv` / `venv`):

```bash
license-conflict-scan scan . --wheel-dir .venv/lib/python3.12/site-packages --fail-on-conflict
```

### Check a single SPDX expression or view the matrix

```bash
license-conflict-scan check "MIT OR GPL-3.0" --outbound MIT --fail-on-conflict
license-conflict-scan check "MIT AND GPL-3.0" --outbound MIT --fail-on-conflict
license-conflict-scan matrix --outbound MIT
license-conflict-scan normalize "License :: OSI Approved :: Apache Software License"
```

## CLI Reference

| Subcommand | Description | Key Flags |
| --- | --- | --- |
| `scan [PATH]` | Scan a repository, manifest, lockfile, wheel `METADATA`, `.whl`, or SBOM JSON | `--outbound`, `--format {text,json,markdown}`, `--fail-on-conflict`, `--fail-on-unknown`, `--fail-on-warn`, `--strict-weak-copyleft`, `--include-dev`, `--allow SPDX`, `--deny SPDX`, `--wheel-dir PATH`, `--notices FILE` |
| `notices [PATH]` | Generate a deterministic `THIRD_PARTY_NOTICES.md` attribution file | `-o/--output`, `--outbound`, `--include-dev`, `--wheel-dir PATH`, `--project-name` |
| `check <INBOUND>` | Normalize and evaluate a single SPDX expression against an outbound license | `--outbound` (required), `--format {text,json}`, `--strict-weak-copyleft`, `--fail-on-conflict`, `--allow`, `--deny` |
| `matrix` | Print the built-in SPDX compatibility matrix | `--outbound`, `--format {text,json,markdown}`, `--strict-weak-copyleft` |
| `normalize <EXPR>` | Normalize a license string, alias, or PyPI Trove classifier to canonical SPDX | - |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Scan or check passed configured policy gates |
| `1` | Policy gate failed (`--fail-on-conflict`, `--fail-on-unknown`, or `--fail-on-warn`) |
| `2` | Invalid target path or CLI usage error |

## Supported Inputs

- **Python:** `pyproject.toml` (PEP 621, PEP 639, Poetry), `requirements*.txt` (including optional `# license: <SPDX>` annotations), installed `*.dist-info/METADATA` / `PKG-INFO`, and `.whl` archives.
- **JavaScript / TypeScript:** `package.json` (with `node_modules/*/package.json` and `LICENSE` inspection) and `package-lock.json` (lockfileVersion 1, 2, and 3).
- **SBOMs:** CycloneDX JSON (`bomFormat: "CycloneDX"`) and SPDX JSON (`spdxVersion`).

## Compatibility Semantics

- **Dual / disjunctive (`A OR B`):** Evaluated using the least restrictive branch (for example, `MIT OR GPL-3.0` is `OK` under outbound `MIT`).
- **Conjunctive (`A AND B`):** Evaluated using the most restrictive branch (for example, `MIT AND GPL-3.0` is `CONFLICT` under outbound `MIT`).
- **Weak copyleft (`MPL-2.0`, `LGPL-2.1`, `LGPL-3.0`, `EPL-2.0`):** Reported as `WARN` under permissive or proprietary outbound licenses by default; pass `--strict-weak-copyleft` to escalate to `CONFLICT`.
- **Strong & network copyleft (`GPL-2.0`, `GPL-3.0`, `AGPL-3.0`, `SSPL-1.0`):** Reported as `CONFLICT` against incompatible outbound licenses (including `Apache-2.0` into `GPL-2.0-only` and `AGPL-3.0` into `MIT`/`GPL-3.0`).
- **Unknown / missing licenses:** Reported as `WARN` by default; pass `--fail-on-unknown` to escalate to `CONFLICT` and fail CI.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
pytest -q
```

## License

MIT License. See [LICENSE](LICENSE).
