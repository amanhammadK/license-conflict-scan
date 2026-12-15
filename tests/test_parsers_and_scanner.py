"""Tests for manifest, lockfile, wheel METADATA, SBOM, and TOML fallback parsers."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from license_conflict_scan.models import ConflictSeverity
from license_conflict_scan.parsers import (
    parse_package_json,
    parse_package_lock_json,
    parse_pyproject_toml,
    parse_requirements_txt,
    parse_sbom_json,
    parse_wheel_archive,
    parse_wheel_metadata_file,
)
from license_conflict_scan.scanner import ScanOptions, scan_path
from license_conflict_scan.toml_compat import TomlParseError, _fallback_loads


def test_toml_fallback_parser_handles_pep621_and_multiline() -> None:
    sample = """
    # Comment line
    [project]
    name = "demo-app"
    license = {text = "Apache-2.0"}
    dependencies = [
        "requests>=2.31.0", # inline comment
        "pydantic[email]>=2.0",
    ]

    [project.optional-dependencies]
    dev = ["pytest>=8.0"]
    """
    parsed = _fallback_loads(sample)
    assert parsed["project"]["name"] == "demo-app"
    assert parsed["project"]["license"]["text"] == "Apache-2.0"
    assert parsed["project"]["dependencies"] == ["requests>=2.31.0", "pydantic[email]>=2.0"]
    assert parsed["project"]["optional-dependencies"]["dev"] == ["pytest>=8.0"]


def test_toml_fallback_raises_on_unterminated_array() -> None:
    with pytest.raises(TomlParseError):
        _fallback_loads('[project]\ndependencies = ["a", "b"\n')


def test_parse_pyproject_and_wheel_metadata_enrichment(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[project]\n"
        'name = "sample"\n'
        'license = {text = "MIT"}\n'
        'dependencies = ["httpx>=0.27", "gpl-lib>=1.0"]\n'
        "[project.optional-dependencies]\n"
        'dev = ["pytest>=8.0"]\n',
        encoding="utf-8",
    )

    wheel_dir = tmp_path / "site_packages"
    httpx_dist = wheel_dir / "httpx-0.27.2.dist-info"
    httpx_dist.mkdir(parents=True)
    (httpx_dist / "METADATA").write_text(
        "Metadata-Version: 2.1\n"
        "Name: httpx\n"
        "Version: 0.27.2\n"
        "License: BSD 3-Clause\n"
        "Author: Tom Christie\n"
        "Home-page: https://www.python-httpx.org/\n",
        encoding="utf-8",
    )

    gpl_dist = wheel_dir / "gpl_lib-1.2.0.dist-info"
    gpl_dist.mkdir(parents=True)
    (gpl_dist / "METADATA").write_text(
        "Metadata-Version: 2.3\n"
        "Name: gpl-lib\n"
        "Version: 1.2.0\n"
        "Classifier: License :: OSI Approved :: GNU General Public License v3 (GPLv3)\n",
        encoding="utf-8",
    )

    result = scan_path(tmp_path, options=ScanOptions(wheel_dirs=(wheel_dir,)))
    assert result.outbound_license == "MIT"
    by_name = {f.dependency.name: f for f in result.findings}
    assert set(by_name.keys()) == {"httpx", "gpl-lib"}
    assert by_name["httpx"].dependency.spdx_expression == "BSD-3-Clause"
    assert by_name["httpx"].status == ConflictSeverity.OK
    assert by_name["gpl-lib"].dependency.spdx_expression == "GPL-3.0"
    assert by_name["gpl-lib"].status == ConflictSeverity.CONFLICT


def test_parse_requirements_txt_with_inline_license_hints(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# Core dependencies\n"
        "-r base.txt\n"
        "fastapi==0.115.0  # license: MIT\n"
        "chardet==5.2.0  # license: LGPL-2.1\n"
        "mystery-pkg>=1.0 --hash=sha256:abcdef\n",
        encoding="utf-8",
    )
    parsed = parse_requirements_txt(req)
    by_name = {d.name: d for d in parsed.dependencies}
    assert by_name["fastapi"].spdx_expression == "MIT"
    assert by_name["chardet"].spdx_expression == "LGPL-2.1"
    assert by_name["mystery-pkg"].spdx_expression == "UNKNOWN"


def test_parse_package_json_and_lockfile_merge(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "web-app",
                "license": "Apache-2.0",
                "dependencies": {"express": "^4.19.0", "agpl-tool": "^2.0.0"},
                "devDependencies": {"vitest": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "web-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web-app", "license": "Apache-2.0"},
                    "node_modules/express": {"version": "4.19.2", "license": "MIT"},
                    "node_modules/agpl-tool": {"version": "2.1.0", "license": "AGPL-3.0"},
                    "node_modules/vitest": {"version": "2.0.1", "license": "MIT", "dev": True},
                },
            }
        ),
        encoding="utf-8",
    )

    result = scan_path(tmp_path)
    assert result.outbound_license == "Apache-2.0"
    by_name = {f.dependency.name: f for f in result.findings}
    assert "vitest" not in by_name
    assert by_name["express"].dependency.version == "4.19.2"
    assert by_name["express"].status == ConflictSeverity.OK
    assert by_name["agpl-tool"].status == ConflictSeverity.CONFLICT

    with_dev = scan_path(tmp_path, options=ScanOptions(include_dev=True))
    assert any(f.dependency.name == "vitest" for f in with_dev.findings)


def test_parse_package_json_node_modules_resolution(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "svc", "license": "MIT", "dependencies": {"mini-lib": "^1.0.0"}}),
        encoding="utf-8",
    )
    nm_pkg = tmp_path / "node_modules" / "mini-lib"
    nm_pkg.mkdir(parents=True)
    (nm_pkg / "package.json").write_text(
        json.dumps({"name": "mini-lib", "version": "1.2.3", "license": "ISC", "author": "Jane"}),
        encoding="utf-8",
    )
    (nm_pkg / "LICENSE").write_text(
        "ISC License\nCopyright (c) 2025 Jane\n"
        "Permission to use, copy, modify, and/or distribute this software.\n",
        encoding="utf-8",
    )

    parsed = parse_package_json(tmp_path / "package.json")
    assert len(parsed.dependencies) == 1
    dep = parsed.dependencies[0]
    assert dep.spdx_expression == "ISC"
    assert dep.version == "1.2.3"
    assert "Copyright (c) 2025 Jane" in dep.copyright_notice


def test_parse_wheel_archive_and_metadata_file(tmp_path: Path) -> None:
    whl_path = tmp_path / "demo_pkg-0.4.0-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr(
            "demo_pkg-0.4.0.dist-info/METADATA",
            "Metadata-Version: 2.4\nName: demo-pkg\nVersion: 0.4.0\n"
            "License-Expression: MIT OR Apache-2.0\n",
        )
        zf.writestr(
            "demo_pkg-0.4.0.dist-info/LICENSE",
            "MIT License\nCopyright (c) 2026 Demo Author\n",
        )

    parsed_whl = parse_wheel_archive(whl_path)
    assert len(parsed_whl.dependencies) == 1
    assert parsed_whl.dependencies[0].spdx_expression == "MIT OR Apache-2.0"
    assert "Demo Author" in parsed_whl.dependencies[0].copyright_notice

    meta_dir = tmp_path / "other-1.0.dist-info"
    meta_dir.mkdir()
    meta_file = meta_dir / "METADATA"
    meta_file.write_text("Metadata-Version: 2.1\nName: other\nVersion: 1.0\n", encoding="utf-8")
    (meta_dir / "LICENSE").write_text(
        "Apache License\nVersion 2.0, January 2004\n", encoding="utf-8"
    )
    parsed_meta = parse_wheel_metadata_file(meta_file)
    assert parsed_meta.dependencies[0].spdx_expression == "Apache-2.0"


def test_parse_cyclonedx_and_spdx_sbom_json(tmp_path: Path) -> None:
    cdx_path = tmp_path / "bom.cyclonedx.json"
    cdx_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {
                    "component": {"name": "api", "licenses": [{"license": {"id": "MIT"}}]}
                },
                "components": [
                    {
                        "name": "zlib-ng",
                        "version": "2.1.0",
                        "purl": "pkg:pypi/zlib-ng@2.1.0",
                        "licenses": [{"license": {"id": "Zlib"}}],
                    },
                    {
                        "name": "copyleft-core",
                        "version": "3.0.0",
                        "licenses": [{"expression": "GPL-3.0-only"}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    cdx = parse_sbom_json(cdx_path)
    assert cdx.outbound_license == "MIT"
    assert len(cdx.dependencies) == 2
    assert cdx.dependencies[1].spdx_expression == "GPL-3.0-only"

    spdx_path = tmp_path / "app.spdx.json"
    spdx_path.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "documentDescribes": ["SPDXRef-Root"],
                "packages": [
                    {
                        "SPDXID": "SPDXRef-Root",
                        "name": "my-service",
                        "licenseDeclared": "Apache-2.0",
                    },
                    {
                        "SPDXID": "SPDXRef-Dep1",
                        "name": "unlicensed-dep",
                        "versionInfo": "0.1.0",
                        "licenseConcluded": "UNLICENSED",
                        "copyrightText": "Copyright (c) 2025 Corp",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    spdx = parse_sbom_json(spdx_path)
    assert spdx.outbound_license == "Apache-2.0"
    assert len(spdx.dependencies) == 1
    assert spdx.dependencies[0].spdx_expression == "UNLICENSED"


def test_parse_malformed_json_records_error_without_crashing(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{invalid json", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "click==8.1.7 # license: BSD-3-Clause\n", encoding="utf-8"
    )
    result = scan_path(tmp_path, options=ScanOptions(outbound_license="MIT"))
    assert len(result.errors) == 1
    assert len(result.findings) == 1
    assert result.findings[0].dependency.name == "click"


def test_parse_lockfile_v1_and_pyproject_license_file_detection(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text(
        "MIT License\nPermission is hereby granted, free of charge, without restriction.\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = {file = "LICENSE"}\n', encoding="utf-8"
    )
    parsed_py = parse_pyproject_toml(tmp_path / "pyproject.toml")
    assert parsed_py.outbound_license == "MIT"

    lock_v1 = tmp_path / "package-lock.json"
    lock_v1.write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "parent-pkg": {
                        "version": "1.0.0",
                        "license": "MIT",
                        "dependencies": {"nested-pkg": {"version": "0.5.0", "license": "ISC"}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    parsed_v1 = parse_package_lock_json(lock_v1)
    assert {d.name for d in parsed_v1.dependencies} == {"parent-pkg", "nested-pkg"}
