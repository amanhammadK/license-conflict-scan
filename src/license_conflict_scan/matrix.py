"""SPDX license compatibility matrix and policy evaluation engine."""

from __future__ import annotations

from dataclasses import dataclass

from .models import CompatibilityFinding, ConflictSeverity, DependencyRecord, LicenseCategory
from .spdx import (
    SpdxAndNode,
    SpdxLicenseNode,
    SpdxNode,
    SpdxOrNode,
    SpdxWithNode,
    get_license_info,
    normalize_single_license,
    parse_spdx_expression,
)


@dataclass(frozen=True)
class PolicyConfig:
    """Evaluation policy flags for compatibility checking."""

    strict_weak_copyleft: bool = False
    fail_on_unknown: bool = False
    allow_licenses: frozenset[str] = frozenset()
    deny_licenses: frozenset[str] = frozenset()


@dataclass(frozen=True)
class PairEvaluation:
    """Compatibility outcome for a single inbound license vs outbound license."""

    status: ConflictSeverity
    reason: str
    rule_applied: str


# Outbound licenses displayed in the default compatibility matrix view.
MATRIX_OUTBOUND_LICENSES: tuple[str, ...] = (
    "MIT",
    "Apache-2.0",
    "BSD-3-Clause",
    "MPL-2.0",
    "LGPL-3.0",
    "GPL-2.0-only",
    "GPL-3.0",
    "AGPL-3.0",
    "UNLICENSED",
)

# Inbound licenses displayed in the default compatibility matrix view.
MATRIX_INBOUND_LICENSES: tuple[str, ...] = (
    "MIT",
    "Apache-2.0",
    "BSD-3-Clause",
    "BSD-2-Clause",
    "ISC",
    "MPL-2.0",
    "LGPL-3.0",
    "GPL-2.0-only",
    "GPL-3.0",
    "AGPL-3.0",
    "SSPL-1.0",
    "UNLICENSED",
)

_GPL2_FAMILY = {"GPL-2.0", "GPL-2.0-only"}
_GPL2_PLUS = {"GPL-2.0-or-later"}
_GPL3_FAMILY = {"GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later"}
_AGPL3_FAMILY = {"AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later"}
_LGPL2_FAMILY = {"LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later"}
_LGPL3_FAMILY = {"LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later"}
_PROPRIETARY_FAMILY = {"UNLICENSED", "PROPRIETARY"}


def evaluate_license_pair(
    inbound_id: str,
    outbound_id: str,
    policy: PolicyConfig | None = None,
    exception_id: str = "",
) -> PairEvaluation:
    """Evaluate whether an inbound dependency license is compatible with an outbound license."""
    cfg = policy or PolicyConfig()
    inbound = normalize_single_license(inbound_id)
    outbound = normalize_single_license(outbound_id)

    # Explicit denylist / allowlist overrides take precedence.
    if inbound in cfg.deny_licenses:
        return PairEvaluation(
            ConflictSeverity.CONFLICT,
            f"Inbound license {inbound} is explicitly blocked by --deny policy",
            "policy_deny",
        )
    if inbound in cfg.allow_licenses:
        return PairEvaluation(
            ConflictSeverity.OK,
            f"Inbound license {inbound} is explicitly permitted by --allow policy",
            "policy_allow",
        )

    in_info = get_license_info(inbound)
    out_info = get_license_info(outbound)

    # Missing or unknown inbound license.
    if inbound == "UNKNOWN" or in_info.category == LicenseCategory.UNKNOWN:
        severity = ConflictSeverity.CONFLICT if cfg.fail_on_unknown else ConflictSeverity.WARN
        return PairEvaluation(
            severity,
            f"Dependency license is unknown or unrecognized ({inbound}); manual review required",
            "unknown_inbound",
        )

    # Unknown outbound license: still flag copyleft/proprietary, warn on permissive.
    if outbound == "UNKNOWN" or out_info.category == LicenseCategory.UNKNOWN:
        if in_info.category in (
            LicenseCategory.STRONG_COPYLEFT,
            LicenseCategory.NETWORK_COPYLEFT,
            LicenseCategory.PROPRIETARY,
        ):
            return PairEvaluation(
                ConflictSeverity.CONFLICT,
                f"Outbound license is unknown, and inbound {inbound} imposes restrictive terms",
                "unknown_outbound_restrictive",
            )
        return PairEvaluation(
            ConflictSeverity.WARN,
            f"Project outbound license is not declared; cannot fully verify {inbound}",
            "unknown_outbound",
        )

    # Exact license match is always compatible (except UNLICENSED inside an OSS repo handled below).
    if inbound == outbound and inbound not in _PROPRIETARY_FAMILY:
        return PairEvaluation(
            ConflictSeverity.OK,
            f"Inbound {inbound} matches outbound {outbound}",
            "exact_match",
        )

    # Proprietary / UNLICENSED inbound dependency.
    if in_info.category == LicenseCategory.PROPRIETARY:
        if outbound in _PROPRIETARY_FAMILY:
            return PairEvaluation(
                ConflictSeverity.WARN,
                f"Inbound {inbound} requires verifying commercial/internal redistribution rights",
                "proprietary_to_proprietary",
            )
        return PairEvaluation(
            ConflictSeverity.CONFLICT,
            f"Inbound {inbound} cannot be redistributed under open-source outbound {outbound}",
            "proprietary_to_oss",
        )

    # Public domain and standard permissive licenses.
    if in_info.category == LicenseCategory.PUBLIC_DOMAIN:
        return PairEvaluation(
            ConflictSeverity.OK,
            f"Public-domain inbound {inbound} is compatible with {outbound}",
            "public_domain",
        )

    if in_info.category == LicenseCategory.PERMISSIVE:
        # Well-known FSF incompatibility: Apache-2.0 is incompatible with GPL-2.0-only.
        if inbound == "Apache-2.0" and outbound in _GPL2_FAMILY:
            return PairEvaluation(
                ConflictSeverity.CONFLICT,
                "Apache-2.0 patent/indemnification terms conflict with GPL-2.0-only",
                "apache2_gpl2_conflict",
            )
        return PairEvaluation(
            ConflictSeverity.OK,
            f"Permissive inbound {inbound} is compatible with outbound {outbound}",
            "permissive_compatible",
        )

    # Weak copyleft (MPL-2.0, LGPL-2.1/3.0, EPL-2.0, CDDL-1.0).
    if in_info.category == LicenseCategory.WEAK_COPYLEFT:
        # Compatible without conflict under GPL-3.0 / AGPL-3.0 for LGPL-3.0 and MPL-2.0.
        if inbound in _LGPL3_FAMILY and outbound in (_GPL3_FAMILY | _AGPL3_FAMILY | _LGPL3_FAMILY):
            return PairEvaluation(
                ConflictSeverity.OK,
                f"Inbound {inbound} is compatible with outbound {outbound}",
                "lgpl3_to_gpl3_family",
            )
        if inbound in _LGPL2_FAMILY and outbound in (
            _GPL2_FAMILY | _GPL2_PLUS | _GPL3_FAMILY | _AGPL3_FAMILY | _LGPL2_FAMILY
        ):
            if inbound == "LGPL-2.1-only" and outbound in (_GPL3_FAMILY | _AGPL3_FAMILY):
                return PairEvaluation(
                    ConflictSeverity.CONFLICT,
                    f"Inbound {inbound} is not upgradeable to {outbound}",
                    "lgpl21_only_gpl3_conflict",
                )
            return PairEvaluation(
                ConflictSeverity.OK,
                f"Inbound {inbound} is compatible with outbound {outbound}",
                "lgpl21_to_gpl_family",
            )
        if inbound == "MPL-2.0" and outbound in ({"MPL-2.0"} | _GPL3_FAMILY | _AGPL3_FAMILY):
            return PairEvaluation(
                ConflictSeverity.OK,
                f"Inbound MPL-2.0 is compatible with outbound {outbound}",
                "mpl2_to_copyleft",
            )
        if inbound in _LGPL3_FAMILY and outbound in _GPL2_FAMILY:
            return PairEvaluation(
                ConflictSeverity.CONFLICT,
                f"Inbound {inbound} is incompatible with outbound {outbound}",
                "lgpl3_gpl2_conflict",
            )
        # Weak copyleft under permissive or proprietary outbound: warn unless strict mode enabled.
        severity = ConflictSeverity.CONFLICT if cfg.strict_weak_copyleft else ConflictSeverity.WARN
        return PairEvaluation(
            severity,
            (
                f"Weak copyleft {inbound} under outbound {outbound} requires file-level or "
                "dynamic-linking compliance"
            ),
            "weak_copyleft_obligation",
        )

    # Strong copyleft (GPL-2.0, GPL-3.0).
    if in_info.category == LicenseCategory.STRONG_COPYLEFT:
        # Linking/classpath exceptions soften direct distribution conflict to a warning.
        if exception_id and any(
            kw in exception_id.lower() for kw in ("classpath", "gcc", "autoconf", "bison")
        ):
            return PairEvaluation(
                ConflictSeverity.WARN,
                f"Inbound {inbound} WITH {exception_id} requires verifying exception scope",
                "gpl_with_exception",
            )
        if inbound in _GPL2_FAMILY:
            if outbound in (_GPL2_FAMILY | _GPL2_PLUS):
                return PairEvaluation(
                    ConflictSeverity.OK,
                    f"Inbound {inbound} is compatible with outbound {outbound}",
                    "gpl2_match",
                )
            return PairEvaluation(
                ConflictSeverity.CONFLICT,
                f"Strong copyleft {inbound} conflicts with outbound {outbound}",
                "strong_copyleft_conflict",
            )
        if inbound in _GPL2_PLUS:
            if outbound in (_GPL2_FAMILY | _GPL2_PLUS | _GPL3_FAMILY | _AGPL3_FAMILY):
                return PairEvaluation(
                    ConflictSeverity.OK,
                    f"Inbound {inbound} is upgradeable to outbound {outbound}",
                    "gpl2_or_later_compatible",
                )
            return PairEvaluation(
                ConflictSeverity.CONFLICT,
                f"Strong copyleft {inbound} conflicts with outbound {outbound}",
                "strong_copyleft_conflict",
            )
        if inbound in _GPL3_FAMILY:
            if outbound in (_GPL3_FAMILY | _AGPL3_FAMILY):
                return PairEvaluation(
                    ConflictSeverity.OK,
                    f"Inbound {inbound} is compatible with outbound {outbound}",
                    "gpl3_compatible",
                )
            return PairEvaluation(
                ConflictSeverity.CONFLICT,
                f"Strong copyleft {inbound} conflicts with outbound {outbound}",
                "strong_copyleft_conflict",
            )

    # Network copyleft (AGPL-3.0, SSPL-1.0).
    if in_info.category == LicenseCategory.NETWORK_COPYLEFT:
        if inbound in _AGPL3_FAMILY and outbound in _AGPL3_FAMILY:
            return PairEvaluation(
                ConflictSeverity.OK,
                f"Inbound {inbound} matches network copyleft outbound {outbound}",
                "agpl3_match",
            )
        return PairEvaluation(
            ConflictSeverity.CONFLICT,
            f"Network copyleft {inbound} conflicts with outbound {outbound}",
            "network_copyleft_conflict",
        )

    return PairEvaluation(
        ConflictSeverity.WARN,
        f"No explicit matrix rule for inbound {inbound} -> outbound {outbound}",
        "fallback_review",
    )


_SEVERITY_RANK: dict[ConflictSeverity, int] = {
    ConflictSeverity.OK: 0,
    ConflictSeverity.WARN: 1,
    ConflictSeverity.CONFLICT: 2,
}


def evaluate_spdx_node(
    node: SpdxNode,
    outbound_id: str,
    policy: PolicyConfig | None = None,
) -> PairEvaluation:
    """Recursively evaluate a parsed SPDX expression AST against an outbound license.

    - ``A OR B`` succeeds with the least restrictive (best) branch.
    - ``A AND B`` requires both branches and takes the most restrictive (worst) branch.
    - ``A WITH Exc`` evaluates ``A`` while passing ``Exc`` to the rule engine.
    """
    if isinstance(node, SpdxLicenseNode):
        return evaluate_license_pair(node.spdx_id, outbound_id, policy=policy)

    if isinstance(node, SpdxWithNode):
        return evaluate_license_pair(
            node.license_id, outbound_id, policy=policy, exception_id=node.exception_id
        )

    if isinstance(node, SpdxOrNode):
        left_eval = evaluate_spdx_node(node.left, outbound_id, policy=policy)
        right_eval = evaluate_spdx_node(node.right, outbound_id, policy=policy)
        best = (
            left_eval
            if _SEVERITY_RANK[left_eval.status] <= _SEVERITY_RANK[right_eval.status]
            else right_eval
        )
        return PairEvaluation(
            status=best.status,
            reason=f"Dual/OR license ({node.render()}): {best.reason}",
            rule_applied=f"or:{best.rule_applied}",
        )

    if isinstance(node, SpdxAndNode):
        left_eval = evaluate_spdx_node(node.left, outbound_id, policy=policy)
        right_eval = evaluate_spdx_node(node.right, outbound_id, policy=policy)
        worst = (
            left_eval
            if _SEVERITY_RANK[left_eval.status] >= _SEVERITY_RANK[right_eval.status]
            else right_eval
        )
        return PairEvaluation(
            status=worst.status,
            reason=f"Conjunctive/AND license ({node.render()}): {worst.reason}",
            rule_applied=f"and:{worst.rule_applied}",
        )

    return PairEvaluation(
        ConflictSeverity.WARN,
        f"Unsupported SPDX expression node: {node.render()}",
        "unsupported_node",
    )


def evaluate_dependency(
    dep: DependencyRecord,
    outbound_license: str,
    policy: PolicyConfig | None = None,
) -> CompatibilityFinding:
    """Evaluate a DependencyRecord and return a CompatibilityFinding."""
    outbound = normalize_single_license(outbound_license)
    ast_node = parse_spdx_expression(dep.spdx_expression or dep.raw_license)
    evaluation = evaluate_spdx_node(ast_node, outbound, policy=policy)
    ids = ast_node.identifiers()
    categories = tuple(dict.fromkeys(get_license_info(lid).category for lid in ids))
    return CompatibilityFinding(
        dependency=dep,
        outbound_license=outbound,
        status=evaluation.status,
        reason=evaluation.reason,
        matched_licenses=ids,
        categories=categories,
        rule_applied=evaluation.rule_applied,
    )


def build_compatibility_matrix(
    outbound_filter: str | None = None,
    policy: PolicyConfig | None = None,
) -> dict[str, dict[str, str]]:
    """Return a dict mapping inbound SPDX ID -> {outbound SPDX ID: status}."""
    outbounds = (
        (normalize_single_license(outbound_filter),)
        if outbound_filter
        else MATRIX_OUTBOUND_LICENSES
    )
    table: dict[str, dict[str, str]] = {}
    for inbound in MATRIX_INBOUND_LICENSES:
        row: dict[str, str] = {}
        for outbound in outbounds:
            res = evaluate_license_pair(inbound, outbound, policy=policy)
            row[outbound] = res.status.value
        table[inbound] = row
    return table
