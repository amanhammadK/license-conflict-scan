"""Tests for SPDX normalization, AST parsing, and compatibility matrix logic."""

from __future__ import annotations

import pytest

from license_conflict_scan.matrix import (
    PolicyConfig,
    build_compatibility_matrix,
    evaluate_dependency,
    evaluate_license_pair,
)
from license_conflict_scan.models import ConflictSeverity, DependencyRecord
from license_conflict_scan.spdx import (
    detect_license_from_text,
    normalize_classifiers,
    normalize_spdx_expression,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("MIT License", "MIT"),
        ("Apache Software License", "Apache-2.0"),
        ("Apache 2.0", "Apache-2.0"),
        ("New BSD License", "BSD-3-Clause"),
        ("Simplified BSD", "BSD-2-Clause"),
        ("Mozilla Public License 2.0 (MPL 2.0)", "MPL-2.0"),
        ("LGPLv3", "LGPL-3.0"),
        ("GPLv3", "GPL-3.0"),
        ("GPLv3+", "GPL-3.0-or-later"),
        ("AGPLv3", "AGPL-3.0"),
        ("All Rights Reserved", "UNLICENSED"),
        ("License :: OSI Approved :: MIT License", "MIT"),
        ("License :: OSI Approved :: GNU General Public License v3 (GPLv3)", "GPL-3.0"),
        ("MIT / Apache-2.0", "MIT OR Apache-2.0"),
        ("(MIT AND BSD-3-Clause) OR Apache-2.0", "MIT AND BSD-3-Clause OR Apache-2.0"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
        ("SEE LICENSE IN LICENSE.txt", "UNKNOWN"),
        ("", "UNKNOWN"),
    ],
)
def test_normalize_spdx_expression(raw: str, expected: str) -> None:
    assert normalize_spdx_expression(raw) == expected


def test_normalize_classifiers_dual_license() -> None:
    classifiers = [
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "License :: OSI Approved :: Apache Software License",
    ]
    assert normalize_classifiers(classifiers) == "MIT OR Apache-2.0"


def test_detect_license_from_text() -> None:
    mit_text = (
        "MIT License\nPermission is hereby granted, free of charge, to any person "
        "obtaining a copy of this software, without restriction."
    )
    assert detect_license_from_text(mit_text) == "MIT"

    agpl_text = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007"
    assert detect_license_from_text(agpl_text) == "AGPL-3.0"


def test_matrix_core_compatibility_rules() -> None:
    # Permissive into MIT -> OK
    assert evaluate_license_pair("Apache-2.0", "MIT").status == ConflictSeverity.OK
    assert evaluate_license_pair("BSD-3-Clause", "MIT").status == ConflictSeverity.OK
    # Apache-2.0 into GPL-2.0-only -> CONFLICT (FSF incompatibility)
    assert evaluate_license_pair("Apache-2.0", "GPL-2.0-only").status == ConflictSeverity.CONFLICT
    # Strong & network copyleft into MIT -> CONFLICT
    assert evaluate_license_pair("GPL-3.0", "MIT").status == ConflictSeverity.CONFLICT
    assert evaluate_license_pair("AGPL-3.0", "MIT").status == ConflictSeverity.CONFLICT
    assert evaluate_license_pair("AGPL-3.0", "GPL-3.0").status == ConflictSeverity.CONFLICT
    assert evaluate_license_pair("AGPL-3.0", "AGPL-3.0").status == ConflictSeverity.OK
    # GPL-3.0 into GPL-3.0 -> OK
    assert evaluate_license_pair("GPL-3.0", "GPL-3.0").status == ConflictSeverity.OK
    # UNLICENSED into OSS -> CONFLICT
    assert evaluate_license_pair("UNLICENSED", "MIT").status == ConflictSeverity.CONFLICT


def test_weak_copyleft_default_warn_and_strict_conflict() -> None:
    default_eval = evaluate_license_pair("LGPL-3.0", "MIT")
    assert default_eval.status == ConflictSeverity.WARN

    strict_eval = evaluate_license_pair(
        "LGPL-3.0",
        "MIT",
        policy=PolicyConfig(strict_weak_copyleft=True),
    )
    assert strict_eval.status == ConflictSeverity.CONFLICT

    # MPL-2.0 into GPL-3.0 is compatible
    assert evaluate_license_pair("MPL-2.0", "GPL-3.0").status == ConflictSeverity.OK


def test_compound_or_and_expressions() -> None:
    # Dual license: MIT OR GPL-3.0 under outbound MIT -> OK (can elect MIT)
    dual_dep = DependencyRecord(name="dual-pkg", spdx_expression="MIT OR GPL-3.0")
    dual_finding = evaluate_dependency(dual_dep, "MIT")
    assert dual_finding.status == ConflictSeverity.OK

    # Conjunctive license: MIT AND GPL-3.0 under outbound MIT -> CONFLICT
    conj_dep = DependencyRecord(name="conj-pkg", spdx_expression="MIT AND GPL-3.0")
    conj_finding = evaluate_dependency(conj_dep, "MIT")
    assert conj_finding.status == ConflictSeverity.CONFLICT

    # GPL with Classpath exception -> WARN rather than immediate CONFLICT
    exc_dep = DependencyRecord(
        name="exc-pkg", spdx_expression="GPL-2.0-only WITH Classpath-exception-2.0"
    )
    exc_finding = evaluate_dependency(exc_dep, "MIT")
    assert exc_finding.status == ConflictSeverity.WARN


def test_allow_and_deny_policy_overrides() -> None:
    policy = PolicyConfig(
        allow_licenses=frozenset({"GPL-3.0"}),
        deny_licenses=frozenset({"MIT"}),
    )
    assert (
        evaluate_license_pair("GPL-3.0", "Apache-2.0", policy=policy).status == ConflictSeverity.OK
    )
    assert (
        evaluate_license_pair("MIT", "Apache-2.0", policy=policy).status
        == ConflictSeverity.CONFLICT
    )


def test_build_compatibility_matrix_filtered() -> None:
    mat = build_compatibility_matrix(outbound_filter="MIT")
    assert mat["MIT"]["MIT"] == "ok"
    assert mat["GPL-3.0"]["MIT"] == "conflict"
    assert mat["MPL-2.0"]["MIT"] == "warn"
    assert list(mat["MIT"].keys()) == ["MIT"]
