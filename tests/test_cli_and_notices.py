"""Tests for CLI subcommands, exit codes, reports, and THIRD_PARTY_NOTICES.md generation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from license_conflict_scan.cli import main


def _make_sample_repo(root: Path, dep_license: str = "GPL-3.0") -> None:
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "checkout-service",
                "license": "MIT",
                "dependencies": {"safe-lib": "^1.0.0", "flagged-lib": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (root / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "checkout-service",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "checkout-service", "license": "MIT"},
                    "node_modules/safe-lib": {"version": "1.0.2", "license": "Apache-2.0"},
                    "node_modules/flagged-lib": {"version": "2.3.1", "license": dep_license},
                },
            }
        ),
        encoding="utf-8",
    )


def test_cli_scan_fail_on_conflict_exit_code_and_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _make_sample_repo(tmp_path, dep_license="GPL-3.0")

    rc = main(["scan", str(tmp_path), "--format", "json", "--fail-on-conflict"])
    assert rc == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["outbound_license"] == "MIT"
    assert payload["summary"]["conflict"] == 1
    assert payload["summary"]["ok"] == 1


def test_cli_scan_passes_when_no_conflicts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _make_sample_repo(tmp_path, dep_license="BSD-3-Clause")

    rc = main(["scan", str(tmp_path), "--fail-on-conflict"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "0 conflict" in out
    assert "BSD-3-Clause" in out


def test_cli_scan_fail_on_unknown_and_markdown_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "requirements.txt").write_text("unidentified-pkg==1.0.0\n", encoding="utf-8")

    rc_warn = main(["scan", str(tmp_path), "--outbound", "MIT", "--fail-on-conflict"])
    assert rc_warn == 0
    capsys.readouterr()

    rc_unknown = main(
        ["scan", str(tmp_path), "--outbound", "MIT", "--fail-on-unknown", "--format", "markdown"]
    )
    assert rc_unknown == 1
    md = capsys.readouterr().out
    assert "# License Compatibility Scan" in md
    assert "unidentified-pkg" in md


def test_cli_notices_generates_third_party_notices_md(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _make_sample_repo(tmp_path, dep_license="MPL-2.0")
    notices_file = tmp_path / "THIRD_PARTY_NOTICES.md"

    rc = main(["notices", str(tmp_path), "-o", str(notices_file), "--project-name", "Checkout"])
    assert rc == 0
    assert notices_file.is_file()
    content = notices_file.read_text(encoding="utf-8")
    assert "# Third-Party Software Notices" in content
    assert "**Checkout**" in content
    assert "### safe-lib (1.0.2)" in content
    assert "### flagged-lib (2.3.1)" in content
    assert "`Apache-2.0`" in content
    assert "`MPL-2.0`" in content


def test_cli_scan_with_inline_notices_flag(tmp_path: Path) -> None:
    _make_sample_repo(tmp_path, dep_license="ISC")
    notices_file = tmp_path / "docs" / "THIRD_PARTY_NOTICES.md"

    rc = main(["scan", str(tmp_path), "--notices", str(notices_file)])
    assert rc == 0
    assert notices_file.is_file()


def test_cli_check_matrix_and_normalize_subcommands(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["check", "AGPL-3.0", "--outbound", "MIT", "--fail-on-conflict"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "CONFLICT" in out

    rc = main(
        ["check", "MIT OR GPL-3.0", "--outbound", "MIT", "--fail-on-conflict", "--format", "json"]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "ok"

    rc = main(["matrix", "--outbound", "MIT", "--format", "markdown"])
    assert rc == 0
    mat_out = capsys.readouterr().out
    assert "| Inbound \\ Outbound | `MIT` |" in mat_out

    rc = main(["normalize", "Apache Software License"])
    assert rc == 0
    assert capsys.readouterr().out.strip() == "Apache-2.0"


def test_cli_missing_target_returns_exit_code_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["scan", "/nonexistent/path/for/license-conflict-scan"])
    assert rc == 2
    assert "does not exist" in capsys.readouterr().err
